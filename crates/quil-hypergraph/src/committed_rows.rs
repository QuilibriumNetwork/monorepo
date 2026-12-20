//! The GLOBAL prover shard's vertex rows as the store last committed them,
//! kept from one GLOBAL frame to the next.
//!
//! Every GLOBAL frame reads, then rewrites, the seat and allocation of each
//! participant of each shard header it carries, and the prover of each
//! distinct member: on mainnet (2026-11-29) some 3,400 seats and as many
//! allocations a frame, each read a versioned seek of about 1.5 ms on an
//! archive, while the bytes it read were the ones the previous frame's own
//! commit had just written. The registry catch-up after the commit then read
//! the same rows again. An archive that fell behind executed a frame in about
//! 25 s while the network made one in 21 to 23, so it never caught up.
//!
//! The rows kept here are exactly what a read of the store would return. The
//! store's watched-write sequence ([`CoordinatedDb::watched_sequence`]) moves
//! with every write of these rows, by anything; the rows are valid while it
//! stands where they were known to hold. A commit of this CRDT records the
//! one batch it wrote ([`quil_forest::capture_watched_write`]): when no other
//! watched write came before it, the rows stay valid with the batch's own
//! writes applied, each row the batch touched once with a blob this commit
//! staged taking that blob and any other touched row dropped. Any other
//! write leaves a sequence the rows were not known at, and they are dropped.
//!
//! A read the rows cannot answer reads the store and keeps what it read,
//! unless a commit or another watched write came in between. A sampled share
//! of answered reads is read from the store as well; a difference disables
//! the rows for the life of the process and is logged.
//!
//! An execution branch ([`BranchRows`]) reads the rows too, while its own
//! view of them is theirs. The watched sequence can advance across proven
//! old-version deletes without changing any latest value. A child forked over
//! an executed parent reads each row its ancestors wrote from the blob their
//! commits staged, when those commits account for every watched write it
//! inherits, and stops using either at its own first watched write. A
//! publication of the branch gives
//! the rows the ones its commits wrote, as an in-place commit would
//! ([`RowsPublication`]), when every watched write the branch holds is one
//! of those commits'.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quil_forest::{CoordinatedDb, ExecutionOverlay, UncapturedWatchedWrite, WatchedCapture};

/// The phase index (0 vertex adds, 1 vertex removes) and data address of the
/// prover-shard row a watched store key writes; `None` for any other key.
pub type RowOfKey = Arc<dyn Fn(&[u8]) -> Option<(usize, [u8; 32])> + Send + Sync>;

/// The GLOBAL prover shard's application address.
pub(crate) const PROVER_SHARD: [u8; 32] = [0xff; 32];

/// Answered reads also read from the store, one in this many.
const VERIFY_ONE_IN: u64 = 256;

/// What the kept rows have done since they were enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommittedRowStats {
    /// Reads it answered.
    pub hits: u64,
    /// Reads it could not answer, which read the store.
    pub misses: u64,
    /// Reads of execution branches no kept row was looked up for, which read
    /// the store: the branch, or an ancestor, wrote the row.
    pub bypassed: u64,
    /// Rows a store read added.
    pub fills: u64,
    /// Rows a commit of this CRDT set.
    pub committed: u64,
    /// Times every row was dropped: another watched write, a batch that
    /// could not be accounted for, or a failed commit.
    pub cleared: u64,
    /// Answered reads also read from the store, and how many differed.
    pub verified: u64,
    pub mismatches: u64,
    /// Times rows were dropped because a watched write no commit of this CRDT
    /// made had landed ([`CommittedRows::emptied_by`] names the last).
    pub emptied: u64,
    /// Times a commit ended without accounting for its write and dropped
    /// nonempty rows.
    pub emptied_in_commit: u64,
    /// Sampled answers a store read contradicted once a watched write had
    /// landed since the answer, which the read may have seen: only the
    /// sampled row was dropped for it.
    pub raced: u64,
    /// Commits whose watched writes the rows could not account for (more
    /// than one batch, a range deletion, another database, a key no row
    /// names): every row was dropped.
    pub unaccounted: u64,
    /// Execution branch publications whose rows the rows took; those whose
    /// write found the store past the branch's view, which dropped every
    /// row; and those prepared with no rows to give, as the branch was
    /// forked over a watched write or holds one its commits did not make
    /// (its write then empties the rows, as any other writer's).
    pub published: u64,
    pub moved: u64,
    pub unpublished: u64,
    /// Rows and their bytes now.
    pub rows: usize,
    pub bytes: usize,
}

/// What this thread's reads of GLOBAL prover rows did, ever: the difference
/// between two calls of [`thread_row_reads`] is what it read in between.
/// [`CommittedRowStats`] counts every thread's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadRowReads {
    /// Rows the kept rows answered.
    pub answered: u64,
    /// Rows read from the store, or a branch's overlay of it: not kept,
    /// bypassed, or sampled to check an answer.
    pub stored: u64,
    /// Of these, rows a branch or its ancestor wrote, never looked up.
    pub bypassed: u64,
    pub store_time: Duration,
}

impl ThreadRowReads {
    /// What this thread read after `earlier`.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            answered: self.answered.wrapping_sub(earlier.answered),
            stored: self.stored.wrapping_sub(earlier.stored),
            bypassed: self.bypassed.wrapping_sub(earlier.bypassed),
            store_time: self.store_time.saturating_sub(earlier.store_time),
        }
    }
}

thread_local! {
    static ROW_READS: std::cell::Cell<ThreadRowReads> = const {
        std::cell::Cell::new(ThreadRowReads {
            answered: 0,
            stored: 0,
            bypassed: 0,
            store_time: Duration::ZERO,
        })
    };
}

pub fn thread_row_reads() -> ThreadRowReads {
    ROW_READS.get()
}

fn note_row_reads(note: impl FnOnce(&mut ThreadRowReads)) {
    let mut reads = ROW_READS.get();
    note(&mut reads);
    ROW_READS.set(reads);
}

/// Run `read`, which reads `rows` prover rows from the store, and count it
/// for this thread.
pub(crate) fn store_read<T>(rows: usize, read: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let result = read();
    note_row_reads(|reads| {
        reads.stored += rows as u64;
        reads.store_time += started.elapsed();
    });
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RowKey {
    phase: u8,
    address: [u8; 32],
}

struct Row {
    value: Option<Vec<u8>>,
    /// Written by a commit of this CRDT, so the newest stored version of the
    /// row: the registry may read it in place of its own fixed-row read.
    committed: bool,
}

impl Row {
    fn bytes(&self) -> usize {
        64 + self.value.as_ref().map_or(0, Vec::len)
    }
}

struct State {
    /// The watched sequence every row holds at.
    valid_at: u64,
    /// Earliest equivalent watched sequence. Only a contiguous run of
    /// deletes below retained versions can extend this interval.
    valid_since: u64,
    /// Changes whenever rows may have changed under a pending store read.
    generation: u64,
    /// A commit of this CRDT is writing: no store read may add a row.
    committing: bool,
    /// A retention batch is being accounted for. Only snapshots already
    /// covered by the old interval can use the rows during the handoff.
    pruning: bool,
    rows: HashMap<RowKey, Row>,
    bytes: usize,
    stats: CommittedRowStats,
    /// The write [`CommittedRowStats::emptied`] last counted.
    emptied_by: Option<UncapturedWatchedWrite>,
}

impl State {
    fn covers(&self, at: u64) -> bool {
        self.valid_since <= at && at <= self.valid_at
    }

    fn reset_sequence(&mut self, at: u64) {
        self.valid_since = at;
        self.valid_at = at;
    }

    fn clear(&mut self) {
        if !self.rows.is_empty() {
            self.stats.cleared += 1;
        }
        self.rows.clear();
        self.valid_since = self.valid_at;
        self.bytes = 0;
        self.generation += 1;
    }

    fn insert(&mut self, key: RowKey, row: Row, max_bytes: usize) -> bool {
        self.remove(&key);
        let bytes = row.bytes();
        if self.bytes + bytes > max_bytes {
            return false;
        }
        self.bytes += bytes;
        self.rows.insert(key, row);
        true
    }

    fn remove(&mut self, key: &RowKey) {
        if let Some(old) = self.rows.remove(key) {
            self.bytes -= old.bytes();
        }
    }
}

/// The rows' state at a lookup: a store read the rows may keep if nothing
/// changed before it lands, or the state an answer was given in.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ticket {
    generation: u64,
    valid_at: u64,
}

pub(crate) enum Lookup {
    /// The stored row (`None` when the store holds none), as the rows held
    /// it at the ticket's state.
    Hit(Option<Vec<u8>>, Ticket),
    /// Read the store; with a ticket, keep what it returns.
    Miss(Option<Ticket>),
}

pub(crate) struct CommittedRows {
    db: CoordinatedDb,
    row_of_key: RowOfKey,
    max_bytes: usize,
    disabled: AtomicBool,
    lookups: AtomicU64,
    state: Mutex<State>,
    /// The stats the last [`Self::report`] returned.
    reported: Mutex<CommittedRowStats>,
}

impl CommittedRows {
    /// `None` when `db` watches no keys: nothing would tell its rows stale.
    pub(crate) fn new(db: CoordinatedDb, row_of_key: RowOfKey, max_bytes: usize) -> Option<Self> {
        let valid_at = db.watched_sequence()?;
        Some(Self {
            db,
            row_of_key,
            max_bytes,
            disabled: AtomicBool::new(false),
            lookups: AtomicU64::new(0),
            reported: Mutex::new(CommittedRowStats::default()),
            state: Mutex::new(State {
                valid_at,
                valid_since: valid_at,
                generation: 0,
                committing: false,
                pruning: false,
                rows: HashMap::new(),
                bytes: 0,
                stats: CommittedRowStats::default(),
                emptied_by: None,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The state, its rows dropped when a watched write they do not hold
    /// has landed since; `None` once disabled.
    ///
    /// While a commit of this CRDT writes, that write is most likely its
    /// own, landed before the commit applied it. Dropping the rows then would
    /// leave the next frame to read nearly every row from the store, so only
    /// the commit's end drops them, if another write landed too. Until then
    /// they still hold at the sequences they did, for a reader whose view is
    /// one of those (`at`); any other reads the store (`None`).
    fn current(&self, at: Option<u64>) -> Option<std::sync::MutexGuard<'_, State>> {
        if self.disabled.load(Ordering::Acquire) {
            return None;
        }
        let mut state = self.lock();
        // A live read can see a newly landed batch before watched_sequence
        // advances. Until the commit finishes, only a snapshot covered by
        // the old rows can safely use them. Pruning keeps its own checks.
        if state.committing && !state.pruning && at.is_none() {
            return None;
        }
        let now = self.db.watched_sequence()?;
        if now != state.valid_at {
            if state.committing {
                return at.is_some_and(|at| state.covers(at)).then_some(state);
            }
            self.note_emptied(&mut state);
            state.clear();
            state.reset_sequence(now);
        }
        Some(state)
    }

    /// Rows about to be dropped for a watched write landed since `valid_at`:
    /// counted, with the last write no commit of this CRDT made when it
    /// landed since.
    fn note_emptied(&self, state: &mut State) {
        if state.rows.is_empty() {
            return;
        }
        state.stats.emptied += 1;
        state.emptied_by = self
            .db
            .last_uncaptured_watched_write()
            .filter(|write| write.sequence > state.valid_at);
    }

    /// The last write [`CommittedRowStats::emptied`] counted, when it was
    /// one no commit of this CRDT made.
    pub(crate) fn emptied_by(&self) -> Option<UncapturedWatchedWrite> {
        self.lock().emptied_by.clone()
    }

    pub(crate) fn lookup(&self, phase: usize, address: &[u8; 32]) -> Lookup {
        self.lookup_at(None, phase, address)
    }

    /// [`Self::lookup`] for a reader whose view holds the watched state at
    /// `at`: unanswered, with no ticket, unless the rows hold there too.
    fn lookup_at(&self, at: Option<u64>, phase: usize, address: &[u8; 32]) -> Lookup {
        let Some(mut state) = self.current(at) else {
            if !self.disabled.load(Ordering::Acquire) {
                self.lock().stats.misses += 1;
            }
            return Lookup::Miss(None);
        };
        if at.is_some_and(|at| !state.covers(at)) {
            state.stats.misses += 1;
            return Lookup::Miss(None);
        }
        let key = RowKey {
            phase: phase as u8,
            address: *address,
        };
        let ticket = Ticket {
            generation: state.generation,
            valid_at: at.unwrap_or(state.valid_at),
        };
        if let Some(row) = state.rows.get(&key) {
            let value = row.value.clone();
            state.stats.hits += 1;
            return Lookup::Hit(value, ticket);
        }
        state.stats.misses += 1;
        Lookup::Miss((!state.committing).then_some(ticket))
    }

    /// Whether to read an answered row from the store as well.
    pub(crate) fn sample(&self) -> bool {
        self.lookups.fetch_add(1, Ordering::Relaxed) % VERIFY_ONE_IN == VERIFY_ONE_IN - 1
    }

    /// Keep a row a store read returned, unless a commit or a watched write
    /// may have changed it since the ticket was issued.
    pub(crate) fn fill(
        &self,
        ticket: Ticket,
        phase: usize,
        address: &[u8; 32],
        value: Option<&[u8]>,
    ) {
        let Some(mut state) = self.current(None) else {
            return;
        };
        if state.committing
            || state.generation != ticket.generation
            || !state.covers(ticket.valid_at)
        {
            return;
        }
        let key = RowKey {
            phase: phase as u8,
            address: *address,
        };
        if state.rows.contains_key(&key) {
            return;
        }
        let row = Row {
            value: value.map(<[u8]>::to_vec),
            committed: false,
        };
        if state.insert(key, row, self.max_bytes) {
            state.stats.fills += 1;
        }
    }

    /// A sampled answer, given at `answered`, and the store disagree. While
    /// the store stands where the rows hold and they still hold at the
    /// answer's sequence (a snapshot's may lie below, in an interval only
    /// old-version deletes extended), the store read saw what the answer
    /// did: the rows were wrong, and never answer again. Otherwise a watched
    /// write landed since, which the read may have seen: no verdict. Only
    /// the sampled row is dropped, which a commit that did not write it may
    /// have kept; the others stay, as [`Self::current`] or the commit that
    /// wrote it already keeps them only where they hold.
    pub(crate) fn mismatch(&self, answered: Ticket, phase: usize, address: &[u8; 32]) {
        // Exact under the write barrier: every landed write has counted.
        let watched = self
            .db
            .lock_writes()
            .ok()
            .and_then(|guard| guard.watched_write_sequence());
        let mut state = self.lock();
        state.stats.verified += 1;
        if watched != Some(state.valid_at) || !state.covers(answered.valid_at) {
            state.stats.raced += 1;
            // The row may also be wrong: a later commit that did not write
            // it kept it. Drop it alone, so its next read refills it.
            state.remove(&RowKey {
                phase: phase as u8,
                address: *address,
            });
            return;
        }
        state.stats.mismatches += 1;
        state.clear();
        drop(state);
        self.disable(phase, address);
    }

    /// A sampled row a branch answered from its ancestors' commits differs
    /// from the branch's overlay, which nothing has written since.
    fn mismatch_inherited(&self, phase: usize, address: &[u8; 32]) {
        let mut state = self.lock();
        state.stats.verified += 1;
        state.stats.mismatches += 1;
        state.clear();
        drop(state);
        self.disable(phase, address);
    }

    fn disable(&self, phase: usize, address: &[u8; 32]) {
        if !self.disabled.swap(true, Ordering::AcqRel) {
            tracing::error!(
                phase,
                address = %hex::encode(address),
                "committed prover-shard row differs from the store; \
                 the row cache is disabled until restart: report this line"
            );
        }
    }

    pub(crate) fn verified(&self) {
        self.lock().stats.verified += 1;
    }

    /// A publication of an execution branch reading these rows was
    /// prepared with no rows to give them.
    pub(crate) fn note_unpublished(&self) {
        self.lock().stats.unpublished += 1;
    }

    /// The committed row for the registry's fixed-row read of a snapshot at
    /// `point`, when the rows hold exactly that snapshot's watched state and
    /// this CRDT's commit wrote the row. `None` reads the snapshot, as for a
    /// row the fixed read refuses: one over `max_bytes` less its 64-byte key.
    pub(crate) fn committed_for_registry(
        &self,
        point: &quil_types::store::ScanPoint,
        phase: usize,
        address: &[u8; 32],
        max_bytes: usize,
    ) -> Option<Option<Vec<u8>>> {
        if self.disabled.load(Ordering::Acquire) || point.database != self.db.instance() {
            return None;
        }
        // Exact under the write barrier: every landed write has counted.
        let watched = self.db.lock_writes().ok()?.watched_write_sequence()?;
        let mut state = self.lock();
        if state.committing || state.valid_at != watched || point.from < state.valid_at {
            return None;
        }
        let row = state.rows.get(&RowKey {
            phase: phase as u8,
            address: *address,
        })?;
        let max_value = max_bytes.checked_sub(64)?;
        if !row.committed || row.value.as_ref().is_some_and(|v| v.len() > max_value) {
            return None;
        }
        let value = row.value.clone();
        state.stats.hits += 1;
        Some(value)
    }

    /// Start a commit of this CRDT: no store read adds a row until it ends.
    pub(crate) fn begin_commit(&self) -> CommitWindow<'_> {
        self.begin_write(false)
    }

    fn begin_write(&self, pruning: bool) -> CommitWindow<'_> {
        let mut state = self.lock();
        state.committing = true;
        state.pruning = pruning;
        state.generation += 1;
        CommitWindow {
            rows: self,
            finished: false,
        }
    }

    /// Account for a retention transaction under the CRDT commit lock.
    /// A verified deletion below the retained floor leaves latest reads
    /// unchanged. Otherwise invalidate touched rows as for a regular commit.
    pub(crate) fn commit_prune<E>(&self, commit: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        let window = self.begin_write(true);
        let (result, captured) = quil_forest::capture_watched_write(commit);
        result?;
        window.finish(&captured, |_, _| None);
        Ok(())
    }

    pub(crate) fn stats(&self) -> CommittedRowStats {
        let state = self.lock();
        CommittedRowStats {
            rows: state.rows.len(),
            bytes: state.bytes,
            ..state.stats
        }
    }

    /// The stats as the last report returned them, and now: between the two
    /// is what the rows did since, whichever reader, commit or publication
    /// did it.
    pub(crate) fn report(&self) -> (CommittedRowStats, CommittedRowStats) {
        let now = self.stats();
        let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        (std::mem::replace(&mut *reported, now), now)
    }
}

/// What the kept rows answered for one batched read, looked up where its
/// snapshot is taken.
pub(crate) struct KeptBatch {
    removes: HashMap<[u8; 32], Kept>,
    adds: HashMap<[u8; 32], Kept>,
    enabled: bool,
}

enum Kept {
    Hit(Option<Vec<u8>>),
    /// Answered at the ticket's state, and read from the store to compare.
    Verify(Option<Vec<u8>>, Ticket),
    Miss(Option<Ticket>),
}

impl KeptBatch {
    /// Each candidate's removal row, and its added row unless staged.
    pub(crate) fn look_up<V>(
        rows: Option<&KeptRows>,
        candidates: &[[u8; 32]],
        staged_adds: &std::collections::BTreeMap<[u8; 32], V>,
    ) -> Self {
        let mut batch = Self {
            removes: HashMap::new(),
            adds: HashMap::new(),
            enabled: rows.is_some(),
        };
        let Some(rows) = rows else {
            return batch;
        };
        let kept = |phase, address: &[u8; 32]| match rows.lookup(phase, address) {
            Lookup::Hit(value, answered) if rows.sample() => Kept::Verify(value, answered),
            Lookup::Hit(value, _) => Kept::Hit(value),
            Lookup::Miss(ticket) => Kept::Miss(ticket),
        };
        for address in candidates {
            let removal = kept(1, address);
            // A known removal needs no added row.
            let removed = matches!(&removal, Kept::Hit(Some(_)) | Kept::Verify(Some(_), _));
            batch.removes.insert(*address, removal);
            if !removed && !staged_adds.contains_key(address) {
                batch.adds.insert(*address, kept(0, address));
            }
        }
        batch
    }

    /// Whether every row was answered, so no store read is needed.
    pub(crate) fn complete(&self) -> bool {
        self.enabled
            && self
                .removes
                .values()
                .chain(self.adds.values())
                .all(|kept| matches!(kept, Kept::Hit(_)))
    }

    /// `addresses`' rows of `phase`, in order: answered ones as kept, the
    /// rest from `read`, which the kept rows then take.
    pub(crate) fn resolve(
        &mut self,
        rows: Option<&KeptRows>,
        phase: usize,
        addresses: &[[u8; 32]],
        read: impl FnOnce(&[[u8; 32]]) -> quil_types::error::Result<Vec<Option<Vec<u8>>>>,
    ) -> quil_types::error::Result<Vec<Option<Vec<u8>>>> {
        let kept = if phase == 1 {
            &mut self.removes
        } else {
            &mut self.adds
        };
        let mut out = vec![None; addresses.len()];
        let mut needed = Vec::new();
        let mut pending = Vec::new();
        for (index, address) in addresses.iter().enumerate() {
            match kept.remove(address) {
                Some(Kept::Hit(value)) => out[index] = value,
                Some(Kept::Verify(value, answered)) => {
                    needed.push(*address);
                    pending.push((index, Some((value, answered)), None));
                }
                Some(Kept::Miss(ticket)) => {
                    needed.push(*address);
                    pending.push((index, None, ticket));
                }
                None => {
                    needed.push(*address);
                    pending.push((index, None, None));
                }
            }
        }
        if needed.is_empty() {
            return Ok(out);
        }
        let values = store_read(needed.len(), || read(&needed))?;
        if values.len() != needed.len() {
            return Err(quil_types::error::QuilError::Store(
                "incomplete vertex read batch".into(),
            ));
        }
        for ((address, value), (index, expected, ticket)) in needed.iter().zip(values).zip(pending)
        {
            if let Some(rows) = rows {
                match (expected, ticket) {
                    (Some((expected, _)), _) if expected == value => rows.verified(),
                    (Some((_, answered)), _) => rows.mismatch(answered, phase, address),
                    (None, Some(ticket)) => rows.fill(ticket, phase, address, value.as_deref()),
                    (None, None) => {}
                }
            }
            out[index] = value;
        }
        Ok(out)
    }
}

/// One commit's hold on the rows. Dropped unfinished (an error, a panic) it
/// drops every row, since the store may hold some of the commit's writes.
pub(crate) struct CommitWindow<'a> {
    rows: &'a CommittedRows,
    finished: bool,
}

impl CommitWindow<'_> {
    /// The commit wrote `captured`; `staged(phase, address)` is the blob it
    /// staged for that prover-shard row, if any.
    pub(crate) fn finish(
        self,
        captured: &WatchedCapture,
        staged: impl Fn(usize, &[u8; 32]) -> Option<Vec<u8>>,
    ) {
        self.finish_from(captured, None, staged);
    }

    /// [`Self::finish`] for a batch whose writes were made over the watched
    /// state at `base`: unless that is where the batch found the store, its
    /// rows may have been computed from another state, and every row is
    /// dropped.
    fn finish_from(
        mut self,
        captured: &WatchedCapture,
        base: Option<u64>,
        staged: impl Fn(usize, &[u8; 32]) -> Option<Vec<u8>>,
    ) {
        self.finished = true;
        let rows = self.rows;
        let mut state = rows.lock();
        let pruning = state.pruning;
        state.committing = false;
        state.pruning = false;
        state.generation += 1;
        if let (WatchedCapture::Batch(batch), Some(base)) = (captured, base) {
            if batch.before != base {
                state.stats.moved += 1;
                rows.note_emptied(&mut state);
                state.clear();
                state.reset_sequence(batch.after);
                return;
            }
        }
        // A publication counts once its batch is accounted for; one that is
        // not counts as unaccounted only.
        let publication = u64::from(base.is_some());
        let batch = match captured {
            // Nothing under the watched prefixes: the rows are as valid as
            // the store's sequence says.
            WatchedCapture::None => {
                state.stats.published += publication;
                return;
            }
            WatchedCapture::Unknown => {
                state.stats.unaccounted += 1;
                state.clear();
                return;
            }
            WatchedCapture::Batch(batch) => batch,
        };
        if batch.database != rows.db.instance() {
            state.stats.unaccounted += 1;
            state.clear();
            return;
        }
        if batch.before != state.valid_at {
            // Another watched write landed since the rows were last known.
            rows.note_emptied(&mut state);
            state.clear();
        } else if pruning && batch.older_versions_only {
            // No latest row changed since this branch's snapshot. The
            // publication guard still checks the physical write sequence.
            state.valid_at = batch.after;
            return;
        }
        state.reset_sequence(batch.after);
        let mut touched: HashMap<RowKey, u32> = HashMap::new();
        for key in &batch.keys {
            let Some((phase, address)) = (rows.row_of_key)(key) else {
                // A watched key that is no prover-shard row: unaccountable.
                state.stats.unaccounted += 1;
                state.clear();
                return;
            };
            *touched
                .entry(RowKey {
                    phase: phase as u8,
                    address,
                })
                .or_default() += 1;
        }
        state.stats.published += publication;
        for (key, writes) in touched {
            let blob = (writes == 1)
                .then(|| staged(key.phase as usize, &key.address))
                .flatten();
            match blob {
                Some(blob) => {
                    let row = Row {
                        value: Some(blob),
                        committed: true,
                    };
                    if state.insert(key, row, rows.max_bytes) {
                        state.stats.committed += 1;
                    }
                }
                None => state.remove(&key),
            }
        }
    }
}

impl Drop for CommitWindow<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut state = self.rows.lock();
            state.committing = false;
            state.pruning = false;
            if !state.rows.is_empty() {
                state.stats.emptied_in_commit += 1;
            }
            state.clear();
        }
    }
}

/// The kept rows a CRDT reads: its own, or, for an execution branch, the
/// durable CRDT's it was forked from.
#[derive(Clone)]
pub(crate) enum KeptRows {
    Own(Arc<CommittedRows>),
    Branch(Arc<BranchRows>),
}

impl KeptRows {
    /// The kept rows of a branch forked over `overlay` from a CRDT reading
    /// these.
    pub(crate) fn for_branch(&self, overlay: &Arc<ExecutionOverlay>) -> Self {
        let kept = match self {
            Self::Own(kept) => kept,
            Self::Branch(branch) => &branch.kept,
        };
        let parent = self.branch().map(Arc::as_ref);
        Self::Branch(Arc::new(BranchRows::new(
            kept.clone(),
            overlay.clone(),
            parent,
        )))
    }

    /// This CRDT's own rows, which its commits keep.
    pub(crate) fn own(&self) -> Option<&Arc<CommittedRows>> {
        match self {
            Self::Own(kept) => Some(kept),
            Self::Branch(_) => None,
        }
    }

    pub(crate) fn branch(&self) -> Option<&Arc<BranchRows>> {
        match self {
            Self::Own(_) => None,
            Self::Branch(branch) => Some(branch),
        }
    }

    fn kept(&self) -> &CommittedRows {
        match self {
            Self::Own(kept) => kept,
            Self::Branch(branch) => &branch.kept,
        }
    }

    pub(crate) fn lookup(&self, phase: usize, address: &[u8; 32]) -> Lookup {
        let found = match self {
            Self::Own(kept) => kept.lookup(phase, address),
            Self::Branch(branch) => branch.lookup(phase, address),
        };
        if matches!(found, Lookup::Hit(..)) {
            note_row_reads(|reads| reads.answered += 1);
        }
        found
    }

    pub(crate) fn sample(&self) -> bool {
        self.kept().sample()
    }

    pub(crate) fn fill(
        &self,
        ticket: Ticket,
        phase: usize,
        address: &[u8; 32],
        value: Option<&[u8]>,
    ) {
        match self {
            Self::Own(kept) => kept.fill(ticket, phase, address, value),
            Self::Branch(branch) => {
                if branch.answers(phase, address) == Some(ticket.valid_at) {
                    branch.kept.fill(ticket, phase, address, value);
                }
            }
        }
    }

    pub(crate) fn mismatch(&self, answered: Ticket, phase: usize, address: &[u8; 32]) {
        match self {
            Self::Own(kept) => kept.mismatch(answered, phase, address),
            // A branch that has written watched rows since reads its own
            // writes: no sign the rows are wrong.
            Self::Branch(branch) => {
                if branch.inherited_blob(phase, address).is_some() {
                    branch.kept.mismatch_inherited(phase, address);
                } else if branch.answers(phase, address) == Some(answered.valid_at) {
                    branch.kept.mismatch(answered, phase, address);
                }
            }
        }
    }

    pub(crate) fn verified(&self) {
        self.kept().verified();
    }

    /// The rows' stats: a branch's are the durable CRDT's, its reads
    /// included.
    pub(crate) fn stats(&self) -> CommittedRowStats {
        self.kept().stats()
    }

    pub(crate) fn emptied_by(&self) -> Option<UncapturedWatchedWrite> {
        self.kept().emptied_by()
    }

    pub(crate) fn report(&self) -> (CommittedRowStats, CommittedRowStats) {
        self.kept().report()
    }
}

/// A branch's reads of the durable CRDT's kept rows, and the prover-shard
/// rows its own commits wrote.
///
/// The rows answer when the overlay has no writes to the address and the
/// rows hold at its captured watched sequence. A read of the overlay then
/// reads its snapshot, which the rows may keep. An answer
/// leaves the publication's conflict check the dependency the read it
/// replaces would have ([`ExecutionOverlay::depend_on_watched`]).
pub(crate) struct BranchRows {
    kept: Arc<CommittedRows>,
    overlay: Arc<ExecutionOverlay>,
    /// The watched sequence the branch's view was captured at, when it held
    /// no watched write then.
    base: Option<u64>,
    /// A proposal trial can fork over an executed parent. Its untouched
    /// rows still read the pinned database, and the rows its ancestors wrote
    /// read as their commits staged them. Only reads use this evidence,
    /// never publication or the registry's staged blobs.
    inherited: Option<InheritedWrites>,
    depends: AtomicBool,
    written: Mutex<BranchWrites>,
}

struct InheritedWrites {
    seen: u64,
    /// Every row an ancestor wrote: its newest version's blob when the
    /// ancestors' commits vouch for it, else `None`, which only the overlay
    /// answers.
    rows: HashMap<RowKey, Option<Arc<[u8]>>>,
}

impl InheritedWrites {
    fn capture(
        kept: &CommittedRows,
        overlay: &ExecutionOverlay,
        parent: Option<&BranchRows>,
    ) -> Option<Self> {
        if overlay.base_capture_point()?.database != kept.db.instance() {
            return None;
        }
        let mut rows = HashMap::new();
        let seen = overlay.visit_watched_writes(|key| {
            let (phase, address) = (kept.row_of_key)(key)?;
            let phase = phase as u8;
            // Bound the per-child index. An incomplete index must fall back
            // to the overlay for all rows.
            rows.insert(RowKey { phase, address }, None);
            (rows.len() <= 32_768).then_some(())
        })?;
        if let Some(parent) = parent {
            parent.vouch(seen, &mut rows);
        }
        Some(Self { seen, rows })
    }
}

struct BranchWrites {
    /// The overlay's watched-write count after the last commit of this
    /// branch's CRDT; another count means a write those commits did not make.
    seen: u64,
    /// The overlay holds a watched write not accounted for below.
    tainted: bool,
    /// The overlay holds a watched write accounted for neither below nor by
    /// the index of what it inherited.
    unaccounted: bool,
    /// Each row the commits staged, how many times, and the last blob.
    rows: HashMap<RowKey, (u32, Arc<[u8]>)>,
}

impl BranchRows {
    fn new(
        kept: Arc<CommittedRows>,
        overlay: Arc<ExecutionOverlay>,
        parent: Option<&Self>,
    ) -> Self {
        let base = overlay
            .capture_point()
            .filter(|point| point.database == kept.db.instance())
            .map(|point| point.watched);
        let seen = overlay.watched_write_count();
        let inherited = if base.is_none() && seen != 0 {
            InheritedWrites::capture(&kept, &overlay, parent)
        } else {
            None
        };
        let indexed = inherited.as_ref().is_some_and(|i| i.seen == seen);
        Self {
            kept,
            overlay,
            base,
            inherited,
            depends: AtomicBool::new(false),
            written: Mutex::new(BranchWrites {
                seen,
                tainted: base.is_none(),
                unaccounted: base.is_none() && !indexed,
                rows: HashMap::new(),
            }),
        }
    }

    /// Check this on hits and again after a store read before a fill. Once
    /// a child writes any watched key its inherited index no longer suffices.
    fn answers(&self, phase: usize, address: &[u8; 32]) -> Option<u64> {
        if let Some(base) = self.base {
            return (self.overlay.capture_point()?.watched == base).then_some(base);
        }
        let inherited = self.inherited.as_ref()?;
        let phase = phase as u8;
        let address = *address;
        if inherited.rows.contains_key(&RowKey { phase, address }) {
            return None;
        }
        let point = self.overlay.base_capture_point()?;
        (self.overlay.watched_write_count() == inherited.seen).then_some(point.watched)
    }

    /// The blob an ancestor's commit staged as the row's newest version, and
    /// the watched sequence beneath it, while this branch has written no
    /// watched row.
    fn inherited_blob(&self, phase: usize, address: &[u8; 32]) -> Option<(Arc<[u8]>, u64)> {
        let inherited = self.inherited.as_ref()?;
        let phase = phase as u8;
        let address = *address;
        let blob = inherited.rows.get(&RowKey { phase, address })?.clone()?;
        if self.kept.disabled.load(Ordering::Acquire) {
            return None;
        }
        let point = self.overlay.base_capture_point()?;
        (self.overlay.watched_write_count() == inherited.seen).then_some((blob, point.watched))
    }

    /// Give a child that inherits `seen` watched writes the blob of each of
    /// `rows` this branch's commits, or its ancestors', staged: as for
    /// [`Self::written_row`], only when they account for every one of those
    /// writes, and only a row no second commit of one branch staged.
    fn vouch(&self, seen: u64, rows: &mut HashMap<RowKey, Option<Arc<[u8]>>>) {
        let written = self.lock();
        if written.unaccounted || written.seen != seen {
            return;
        }
        for (key, blob) in rows {
            *blob = match written.rows.get(key) {
                Some((1, staged)) => Some(staged.clone()),
                Some(_) => None,
                None => self
                    .inherited
                    .as_ref()
                    .and_then(|inherited| inherited.rows.get(key)?.clone()),
            };
        }
    }

    fn lookup(&self, phase: usize, address: &[u8; 32]) -> Lookup {
        if let Some((blob, valid_at)) = self.inherited_blob(phase, address) {
            if self.depend() {
                let mut state = self.kept.lock();
                state.stats.hits += 1;
                let generation = state.generation;
                let ticket = Ticket {
                    generation,
                    valid_at,
                };
                return Lookup::Hit(Some(blob.to_vec()), ticket);
            }
        }
        let Some(at) = self.answers(phase, address) else {
            self.kept.lock().stats.bypassed += 1;
            note_row_reads(|reads| reads.bypassed += 1);
            return Lookup::Miss(None);
        };
        match self.kept.lookup_at(Some(at), phase, address) {
            Lookup::Hit(..) if !self.depend() => Lookup::Miss(None),
            found => found,
        }
    }

    /// Whether the publication's conflict check holds the dependency a read
    /// of the watched rows would have left; an answer needs it.
    fn depend(&self) -> bool {
        if self.depends.load(Ordering::Acquire) {
            return true;
        }
        let kept = self.overlay.depend_on_watched().is_ok();
        if kept {
            self.depends.store(true, Ordering::Release);
        }
        kept
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BranchWrites> {
        self.written.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The overlay's watched-write count, read before a commit of this
    /// branch's CRDT writes it.
    pub(crate) fn before_commit(&self) -> u64 {
        self.overlay.watched_write_count()
    }

    /// A commit of this branch's CRDT that found the overlay's watched-write
    /// count at `before` wrote, and staged `rows` (phase, address, blob).
    /// The rows are accounted for when its write was the only watched write
    /// since the last such commit's.
    pub(crate) fn committed<'a>(
        &self,
        before: u64,
        rows: impl Iterator<Item = (usize, [u8; 32], &'a [u8])>,
    ) {
        let after = self.overlay.watched_write_count();
        let mut written = self.lock();
        let mut staged = 0usize;
        for (phase, address, blob) in rows {
            staged += 1;
            let row = written
                .rows
                .entry(RowKey {
                    phase: phase as u8,
                    address,
                })
                .or_insert_with(|| (0, Arc::default()));
            row.0 += 1;
            row.1 = blob.into();
        }
        let own = if staged == 0 {
            after == before
        } else {
            after == before + 1
        };
        if before != written.seen || !own {
            written.tainted = true;
            written.unaccounted = true;
        }
        written.seen = after;
    }

    /// A commit of this branch's CRDT failed: what it wrote is unknown.
    pub(crate) fn taint(&self) {
        let mut written = self.lock();
        written.tainted = true;
        written.unaccounted = true;
    }

    /// The blob one commit of this branch's CRDT staged for a row, which
    /// `overlay`, this branch's, holds as the row's newest version while
    /// every watched write in it is accounted for by those commits and no
    /// other staged the row: a commit writes a prover-shard row only as the
    /// blob it stages, at a version above every one beneath. `None` leaves
    /// the row to a read of the overlay.
    pub(crate) fn written_row(
        &self,
        overlay: &ExecutionOverlay,
        phase: usize,
        address: &[u8; 32],
    ) -> Option<Vec<u8>> {
        if !std::ptr::eq(Arc::as_ptr(&self.overlay), overlay) {
            return None;
        }
        let written = self.lock();
        if written.tainted || written.seen != self.overlay.watched_write_count() {
            return None;
        }
        match written.rows.get(&RowKey {
            phase: phase as u8,
            address: *address,
        }) {
            Some((1, blob)) => Some(blob.to_vec()),
            _ => None,
        }
    }

    /// What a publication of this branch gives the kept rows: `None` when the
    /// overlay holds a watched write its CRDT's commits did not account for.
    pub(crate) fn publication(&self) -> Option<RowsPublication> {
        let base = self.base?;
        let written = self.lock();
        if written.tainted || written.seen != self.overlay.watched_write_count() {
            return None;
        }
        Some(RowsPublication {
            kept: self.kept.clone(),
            base,
            staged: written
                .rows
                .iter()
                .filter(|(_, (writes, _))| *writes == 1)
                .map(|(key, (_, blob))| (*key, blob.clone()))
                .collect(),
        })
    }
}

/// The rows a branch's commits wrote, for the durable CRDT's kept rows to
/// take when the branch's storage publishes.
pub(crate) struct RowsPublication {
    kept: Arc<CommittedRows>,
    /// The watched sequence the branch was captured at.
    base: u64,
    /// Each row the branch's commits staged once, and its blob.
    staged: HashMap<RowKey, Arc<[u8]>>,
}

impl RowsPublication {
    /// Whether these are the kept rows of `kept`.
    pub(crate) fn for_rows(&self, kept: &Arc<CommittedRows>) -> bool {
        Arc::ptr_eq(&self.kept, kept)
    }

    /// Publish the branch's storage with `write`: the kept rows then take
    /// each row its one batch wrote once that a commit of the branch staged,
    /// and drop every other row it wrote, as for a commit of the durable
    /// CRDT ([`CommitWindow::finish`]). Unless the batch found the store at
    /// the branch's captured watched sequence, or `write` fails, every row
    /// is dropped.
    pub(crate) fn commit<T, E>(&self, write: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let window = self.kept.begin_commit();
        let (written, captured) = quil_forest::capture_watched_write(write);
        if written.is_ok() {
            window.finish_from(&captured, Some(self.base), |phase, address| {
                self.staged
                    .get(&RowKey {
                        phase: phase as u8,
                        address: *address,
                    })
                    .map(|blob| blob.to_vec())
            });
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_forest::capture_watched_write;

    const A: [u8; 32] = [0xaa; 32];
    const B: [u8; 32] = [0xbb; 32];
    const C: [u8; 32] = [0xcc; 32];

    fn key(phase: u8, address: &[u8; 32]) -> Vec<u8> {
        [&[0xa0, phase][..], address].concat()
    }

    fn rows() -> (tempfile::TempDir, CoordinatedDb, CommittedRows) {
        let dir = tempfile::tempdir().unwrap();
        let db = CoordinatedDb::with_watched_prefixes(
            rocksdb::DB::open_default(dir.path()).unwrap(),
            vec![vec![0xa0]],
        );
        let row_of_key: RowOfKey = Arc::new(|key: &[u8]| {
            let rest = key.strip_prefix(&[0xa0][..])?;
            let (&phase, address) = rest.split_first()?;
            Some((usize::from(phase), address.try_into().ok()?))
        });
        let rows = CommittedRows::new(db.clone(), row_of_key, 1 << 20).unwrap();
        (dir, db, rows)
    }

    fn ticket(rows: &CommittedRows, phase: usize, address: &[u8; 32]) -> Ticket {
        match rows.lookup(phase, address) {
            Lookup::Miss(Some(ticket)) => ticket,
            Lookup::Miss(None) => panic!("a miss without a ticket"),
            Lookup::Hit(..) => panic!("an unexpected answer"),
        }
    }

    fn answer(rows: &CommittedRows, phase: usize, address: &[u8; 32]) -> Option<Option<Vec<u8>>> {
        match rows.lookup(phase, address) {
            Lookup::Hit(value, _) => Some(value),
            Lookup::Miss(_) => None,
        }
    }

    /// A store read is kept only when no commit and no other watched write
    /// came between its ticket and its fill.
    #[test]
    fn a_store_read_is_kept_only_if_nothing_changed_under_it() {
        let (_dir, db, rows) = rows();
        let t = ticket(&rows, 0, &A);
        rows.fill(t, 0, &A, Some(b"a"));
        rows.fill(ticket(&rows, 1, &A), 1, &A, None);
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"a".to_vec())));
        assert_eq!(answer(&rows, 1, &A), Some(None));

        // A commit window refuses fills, during it and from tickets before it.
        let before = ticket(&rows, 0, &B);
        let window = rows.begin_commit();
        assert!(matches!(rows.lookup(0, &B), Lookup::Miss(None)));
        rows.fill(before, 0, &B, Some(b"stale"));
        window.finish(&WatchedCapture::None, |_, _| None);
        rows.fill(before, 0, &B, Some(b"stale"));
        assert_eq!(answer(&rows, 0, &B), None);
        // The rows it did not write still answer.
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"a".to_vec())));

        // Another watched write refuses older tickets and drops the rows.
        let before = ticket(&rows, 0, &C);
        db.put(key(0, &C), b"theirs").unwrap();
        rows.fill(before, 0, &C, Some(b"stale"));
        assert_eq!(answer(&rows, 0, &C), None);
        assert_eq!(answer(&rows, 0, &A), None);
        // An unwatched write does not.
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        db.put([0x05], b"elsewhere").unwrap();
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"a".to_vec())));
    }

    #[test]
    fn a_read_between_the_store_write_and_commit_keeps_untouched_rows() {
        let (_dir, db, rows) = rows();
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"old"));
        rows.fill(ticket(&rows, 0, &B), 0, &B, Some(b"untouched"));
        rows.fill(ticket(&rows, 1, &B), 1, &B, None);
        let pending = ticket(&rows, 0, &C);
        let before = db.watched_sequence().unwrap();
        let window = rows.begin_commit();
        assert!(matches!(rows.lookup(0, &A), Lookup::Miss(None)));
        let ((), captured) = capture_watched_write(|| db.put(key(0, &A), b"new").unwrap());
        let after = db.watched_sequence().unwrap();
        assert_ne!(before, after);

        // Force a reader into the interval between the durable write and
        // accounting for its keys. Neither a live read nor a new snapshot
        // can use the old value or obtain a ticket to populate the cache.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(matches!(rows.lookup(0, &A), Lookup::Miss(None)));
                assert!(matches!(rows.lookup(0, &B), Lookup::Miss(None)));
                assert!(matches!(
                    rows.lookup_at(Some(after), 0, &A),
                    Lookup::Miss(None)
                ));
                rows.fill(pending, 0, &C, Some(b"stale"));
            });
        });
        window.finish(&captured, |_, _| Some(b"new".to_vec()));
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"new".to_vec())));
        assert_eq!(answer(&rows, 0, &B), Some(Some(b"untouched".to_vec())));
        assert_eq!(answer(&rows, 1, &B), Some(None));
        assert_eq!(answer(&rows, 0, &C), None);
        assert!(matches!(
            rows.lookup_at(Some(before), 0, &A),
            Lookup::Miss(None)
        ));
        assert_eq!(rows.stats().cleared, 0);
    }

    #[test]
    fn pruning_with_a_racing_read_preserves_untouched_rows_and_fails_closed() {
        let (_dir, db, rows) = rows();
        for address in [&A, &B] {
            rows.fill(ticket(&rows, 0, address), 0, address, Some(b"old"));
        }
        let before = db.watched_sequence().unwrap();
        rows.commit_prune(|| {
            db.delete(key(0, &A)).unwrap();
            // The write has landed but the batch has not been accounted for.
            assert_eq!(answer(&rows, 0, &A), None);
            assert_eq!(answer(&rows, 0, &B), None);
            // The captured view still holds the old state. A new view must
            // wait for the batch to be accounted for or read its snapshot.
            assert!(matches!(
                rows.lookup_at(Some(before), 0, &A),
                Lookup::Hit(Some(old), _) if old == b"old"
            ));
            assert!(matches!(
                rows.lookup_at(db.watched_sequence(), 0, &A),
                Lookup::Miss(None)
            ));
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(answer(&rows, 0, &B), Some(Some(b"old".to_vec())));
        assert!(matches!(
            rows.lookup_at(Some(before), 0, &B),
            Lookup::Miss(None)
        ));
        assert_eq!(rows.commit_prune(|| Err(())), Err(()));
        assert_eq!(answer(&rows, 0, &B), None);
    }

    /// A commit's batch sets each row it wrote once with a staged blob, and
    /// drops every other row it touched.
    #[test]
    fn a_commit_applies_only_its_own_single_writes() {
        let (_dir, db, rows) = rows();
        for address in [&A, &B, &C] {
            rows.fill(ticket(&rows, 0, address), 0, address, Some(b"old"));
        }
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| {
            let mut batch = rocksdb::WriteBatch::default();
            batch.put(key(0, &A), b"new");
            batch.put(key(0, &B), b"twice");
            batch.delete(key(0, &B));
            batch.put(key(1, &C), b"unstaged");
            db.write(batch).unwrap();
        });
        window.finish(&captured, |phase, address| match (phase, *address) {
            (0, A) => Some(b"new".to_vec()),
            (0, B) => Some(b"twice".to_vec()),
            _ => None,
        });
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"new".to_vec())));
        assert_eq!(answer(&rows, 0, &B), None);
        assert_eq!(answer(&rows, 1, &C), None);
        // Untouched rows still answer, and A is a committed row.
        assert_eq!(answer(&rows, 0, &C), Some(Some(b"old".to_vec())));
        let point = quil_types::store::ScanPoint {
            database: db.instance(),
            from: db.latest_sequence_number(),
            to: db.latest_sequence_number(),
        };
        assert_eq!(
            rows.committed_for_registry(&point, 0, &A, 1 << 20),
            Some(Some(b"new".to_vec()))
        );
        assert_eq!(rows.committed_for_registry(&point, 0, &C, 1 << 20), None);
        assert_eq!(rows.stats().committed, 1);
    }

    /// A batch after another watched write, a batch of unknown writes, a
    /// watched key that names no row and an unfinished window drop every row.
    #[test]
    fn anything_unaccounted_for_drops_the_rows() {
        let (_dir, db, rows) = rows();
        let fill = |rows: &CommittedRows| rows.fill(ticket(rows, 0, &A), 0, &A, Some(b"a"));
        let commit = |rows: &CommittedRows, key: Vec<u8>| {
            let window = rows.begin_commit();
            let ((), captured) = capture_watched_write(|| db.put(key, b"new").unwrap());
            window.finish(&captured, |_, _| Some(b"new".to_vec()));
        };

        fill(&rows);
        db.put(key(0, &C), b"theirs").unwrap();
        commit(&rows, key(0, &B));
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(answer(&rows, 0, &B), Some(Some(b"new".to_vec())));

        fill(&rows);
        commit(&rows, vec![0xa0, 0]);
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().unaccounted, 1);

        fill(&rows);
        rows.begin_commit()
            .finish(&WatchedCapture::Unknown, |_, _| None);
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().unaccounted, 2);

        fill(&rows);
        assert_eq!(rows.stats().emptied_in_commit, 0);
        drop(rows.begin_commit());
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().emptied_in_commit, 1);
        drop(rows.begin_commit());
        assert_eq!(rows.stats().emptied_in_commit, 1, "no rows left to drop");
    }

    /// A branch publication whose batch the rows cannot account for (two
    /// batches, another database's, a watched key that names no row) counts
    /// as unaccounted only; one they take, or one that writes no watched
    /// key, counts as published.
    #[test]
    fn an_unaccounted_publication_is_not_published() {
        let (_dir, db, rows) = rows();
        let rows = Arc::new(rows);
        let other_dir = tempfile::tempdir().unwrap();
        let other = CoordinatedDb::with_watched_prefixes(
            rocksdb::DB::open_default(other_dir.path()).unwrap(),
            vec![vec![0xa0]],
        );
        let watched = |db: &CoordinatedDb| db.current_capture_point().unwrap().unwrap().watched;
        let row = RowKey {
            phase: 0,
            address: A,
        };
        let publish = |base: u64, write: &dyn Fn()| {
            RowsPublication {
                kept: rows.clone(),
                base,
                staged: HashMap::from([(row, b"new"[..].into())]),
            }
            .commit(|| -> Result<(), ()> {
                write();
                Ok(())
            })
            .unwrap();
            let stats = rows.stats();
            eprintln!(
                "REACH publication published={} unaccounted={}",
                stats.published, stats.unaccounted
            );
            (stats.published, stats.unaccounted)
        };

        let counts = publish(watched(&db), &|| {
            db.put(key(0, &A), b"new").unwrap();
            db.put(key(0, &B), b"new").unwrap();
        });
        assert_eq!(counts, (0, 1), "PUBLISHED-UNACCOUNTED: two batches");

        let counts = publish(watched(&other), &|| other.put(key(0, &A), b"new").unwrap());
        assert_eq!(
            counts,
            (0, 2),
            "PUBLISHED-UNACCOUNTED: another database's batch"
        );

        let counts = publish(watched(&db), &|| db.put(vec![0xa0, 0], b"new").unwrap());
        assert_eq!(
            counts,
            (0, 3),
            "PUBLISHED-UNACCOUNTED: a watched key that names no row"
        );

        let counts = publish(watched(&db), &|| db.put(key(0, &A), b"new").unwrap());
        assert_eq!(counts, (1, 3), "a batch the rows take");
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"new".to_vec())));

        let counts = publish(watched(&db), &|| db.put(vec![0xb0, 0], b"new").unwrap());
        assert_eq!(counts, (2, 3), "PUBLISHED-NONE: no watched write");
    }

    /// Rows dropped for a write no commit of this CRDT made are counted with
    /// that writer, whether a read or the next commit finds them stale.
    /// Dropping no rows counts nothing.
    #[test]
    fn what_empties_the_rows_is_counted_and_named() {
        let (_dir, db, rows) = rows();
        let fill = |rows: &CommittedRows| rows.fill(ticket(rows, 0, &A), 0, &A, Some(b"a"));
        db.put(key(0, &C), b"theirs").unwrap();
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().emptied, 0, "no rows were dropped");

        fill(&rows);
        db.put(key(0, &C), b"theirs again").unwrap();
        let theirs = db.last_uncaptured_watched_write().unwrap();
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().emptied, 1);
        assert_eq!(rows.emptied_by().unwrap().sequence, theirs.sequence);

        // Found by the next commit rather than a read.
        fill(&rows);
        db.put(key(0, &C), b"a third").unwrap();
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| db.put(key(0, &B), b"new").unwrap());
        window.finish(&captured, |_, _| Some(b"new".to_vec()));
        assert_eq!(rows.stats().emptied, 2);
        assert_eq!(
            rows.emptied_by().unwrap().sequence,
            db.last_uncaptured_watched_write().unwrap().sequence
        );
    }

    /// Readers between a commit's write and its end leave the rows kept:
    /// one at the state before the write is answered, any other reads the
    /// store and keeps nothing. Another's write in that time still drops
    /// every row, at the commit's end or by the first read after it.
    #[test]
    fn a_read_during_a_commit_drops_no_row() {
        let (_dir, db, rows) = rows();
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        rows.fill(ticket(&rows, 0, &B), 0, &B, Some(b"b"));
        let before = db.watched_sequence().unwrap();
        let emptied = rows.stats().emptied;
        let at = |rows: &CommittedRows, at, address: &[u8; 32]| match rows.lookup_at(
            Some(at),
            0,
            address,
        ) {
            Lookup::Hit(value, _) => Some(value),
            Lookup::Miss(ticket) => {
                assert!(ticket.is_none(), "nothing is kept during a commit");
                None
            }
        };
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| db.put(key(0, &B), b"new").unwrap());
        let after = db.watched_sequence().unwrap();
        assert!(after > before);
        assert!(matches!(rows.lookup(0, &A), Lookup::Miss(None)));
        assert_eq!(at(&rows, after, &A), None);
        assert_eq!(at(&rows, after, &B), None);
        assert_eq!(
            (at(&rows, before, &A), at(&rows, before, &B)),
            (Some(Some(b"a".to_vec())), Some(Some(b"b".to_vec()))),
            "READ-DURING-COMMIT: the state before the write still answers"
        );
        window.finish(&captured, |_, _| Some(b"new".to_vec()));
        assert_eq!(
            (answer(&rows, 0, &A), answer(&rows, 0, &B)),
            (Some(Some(b"a".to_vec())), Some(Some(b"new".to_vec()))),
            "READ-DURING-COMMIT: the rows are kept"
        );
        assert_eq!(at(&rows, before, &A), None);
        assert_eq!(rows.stats().emptied, emptied);

        // Another's write lands before the commit's, then after it.
        for (round, theirs_first) in [(1, true), (2, false)] {
            rows.fill(ticket(&rows, 0, &C), 0, &C, Some(b"c"));
            let theirs = || db.put(key(0, &C), b"theirs").unwrap();
            let window = rows.begin_commit();
            if theirs_first {
                theirs();
                assert!(matches!(rows.lookup(0, &C), Lookup::Miss(None)));
            }
            let ((), captured) = capture_watched_write(|| db.put(key(0, &B), b"newer").unwrap());
            if !theirs_first {
                theirs();
            }
            assert!(matches!(rows.lookup(0, &C), Lookup::Miss(None)));
            window.finish(&captured, |_, _| Some(b"newer".to_vec()));
            assert_eq!(
                answer(&rows, 0, &C),
                None,
                "FOREIGN-DURING-COMMIT: theirs first: {theirs_first}"
            );
            assert_eq!(rows.stats().emptied, emptied + round);
        }
    }

    /// A sampled answer the store contradicts disables the rows for good.
    #[test]
    fn a_mismatch_disables_the_rows() {
        let (_dir, db, rows) = rows();
        let answered = |rows: &CommittedRows| match rows.lookup(0, &A) {
            Lookup::Hit(_, answered) => answered,
            Lookup::Miss(_) => panic!("unanswered"),
        };
        // A write that landed after the answer explains the difference: the
        // write drops the rows, which are still kept afterwards.
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        let before = answered(&rows);
        db.put(key(0, &A), b"theirs").unwrap();
        rows.mismatch(before, 0, &A);
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().mismatches, 0);
        assert_eq!(rows.stats().raced, 1);

        // Nothing landed since: the rows were wrong, and never answer again.
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        rows.mismatch(answered(&rows), 0, &A);
        assert!(matches!(rows.lookup(0, &A), Lookup::Miss(None)));
        assert_eq!(rows.stats().mismatches, 1);
        let sampled = (0..VERIFY_ONE_IN).filter(|_| rows.sample()).count();
        assert_eq!(sampled, 1);
    }

    /// A snapshot answered below the rows' sequence, in an interval only
    /// old-version deletes extended, reads what the answer did: a difference
    /// there is a wrong row, not a race.
    #[test]
    fn a_mismatch_below_a_delete_only_interval_disables_the_rows() {
        let (_dir, db, rows) = rows();
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        let before = db.watched_sequence().unwrap();
        let window = rows.begin_write(true);
        let ((), mut captured) = capture_watched_write(|| db.delete(key(1, &C)).unwrap());
        let WatchedCapture::Batch(batch) = &mut captured else {
            panic!("no watched batch");
        };
        batch.older_versions_only = true;
        window.finish(&captured, |_, _| None);
        assert!(db.watched_sequence().unwrap() > before);
        let answered = match rows.lookup_at(Some(before), 0, &A) {
            Lookup::Hit(Some(value), answered) if value == b"a" => answered,
            _ => panic!("the delete-only interval does not answer"),
        };
        rows.mismatch(answered, 0, &A);
        assert_eq!(
            (rows.stats().mismatches, rows.stats().raced),
            (1, 0),
            "MISMATCH-IN-INTERVAL: a wrong row counted as a race"
        );
        assert!(matches!(rows.lookup(0, &A), Lookup::Miss(None)));
    }

    /// A commit of this CRDT landing between a sampled answer and its store
    /// read explains the difference: it drops only the sampled row, so the
    /// next frame reads no other row from the store.
    #[test]
    fn a_race_with_an_own_commit_keeps_the_rows() {
        let (_dir, db, rows) = rows();
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        rows.fill(ticket(&rows, 0, &B), 0, &B, Some(b"b"));
        let answered = match rows.lookup(0, &A) {
            Lookup::Hit(_, answered) => answered,
            Lookup::Miss(_) => panic!("unanswered"),
        };
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| db.put(key(0, &A), b"new").unwrap());
        window.finish(&captured, |_, _| Some(b"new".to_vec()));
        let cleared = rows.stats().cleared;
        rows.mismatch(answered, 0, &A);
        assert_eq!(
            (rows.stats().raced, rows.stats().mismatches),
            (1, 0),
            "RACE-KEEPS-ROWS: the race was not counted as one"
        );
        assert_eq!(
            rows.stats().cleared,
            cleared,
            "RACE-KEEPS-ROWS: a race dropped the rows"
        );
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(answer(&rows, 0, &B), Some(Some(b"b".to_vec())));
    }

    /// A wrong row that a later commit of this CRDT did not write, then
    /// sampled across that commit, counts as a race but must not keep
    /// answering: its next read misses and refills from the store.
    #[test]
    fn a_race_drops_the_sampled_row_a_commit_kept() {
        let (_dir, db, rows) = rows();
        db.put(key(0, &A), b"stored").unwrap();
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"wrong"));
        rows.fill(ticket(&rows, 0, &B), 0, &B, Some(b"b"));
        let answered = match rows.lookup(0, &A) {
            Lookup::Hit(Some(value), answered) if value == b"wrong" => answered,
            _ => panic!("the wrong row does not answer"),
        };
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| db.put(key(0, &C), b"c").unwrap());
        window.finish(&captured, |_, _| Some(b"c".to_vec()));
        rows.mismatch(answered, 0, &A);
        assert_eq!(rows.stats().raced, 1);
        assert_eq!(
            answer(&rows, 0, &A),
            None,
            "RACE-DROPS-ROW: the wrong row kept answering"
        );
        let refill = ticket(&rows, 0, &A);
        rows.fill(refill, 0, &A, db.get(key(0, &A)).unwrap().as_deref());
        assert_eq!(answer(&rows, 0, &A), Some(Some(b"stored".to_vec())));
        assert_eq!(answer(&rows, 0, &B), Some(Some(b"b".to_vec())));
    }
}
