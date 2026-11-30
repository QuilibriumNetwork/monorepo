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

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use quil_forest::{CoordinatedDb, UncapturedWatchedWrite, WatchedCapture};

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
    /// made had landed ([`CommittedRows::emptied_by`] names the last), and
    /// times a read found this CRDT's own write landed before its commit had
    /// applied it to the rows, which drops them too.
    pub emptied: u64,
    pub emptied_in_commit: u64,
    /// Rows and their bytes now.
    pub rows: usize,
    pub bytes: usize,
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
    /// Changes whenever rows may have changed under a pending store read.
    generation: u64,
    /// A commit of this CRDT is writing: no store read may add a row.
    committing: bool,
    rows: HashMap<RowKey, Row>,
    bytes: usize,
    stats: CommittedRowStats,
    /// The write [`CommittedRowStats::emptied`] last counted.
    emptied_by: Option<UncapturedWatchedWrite>,
}

impl State {
    fn clear(&mut self) {
        if !self.rows.is_empty() {
            self.stats.cleared += 1;
        }
        self.rows.clear();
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
            state: Mutex::new(State {
                valid_at,
                generation: 0,
                committing: false,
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
    fn current(&self) -> Option<std::sync::MutexGuard<'_, State>> {
        if self.disabled.load(Ordering::Acquire) {
            return None;
        }
        let now = self.db.watched_sequence()?;
        let mut state = self.lock();
        if now != state.valid_at {
            self.note_emptied(&mut state);
            state.clear();
            state.valid_at = now;
        }
        Some(state)
    }

    /// Rows about to be dropped for a watched write landed since `valid_at`:
    /// counted, with the last write no commit of this CRDT made when it
    /// landed since; else, while a commit of this CRDT writes, as its own
    /// write read before the commit applied it to the rows.
    fn note_emptied(&self, state: &mut State) {
        if state.rows.is_empty() {
            return;
        }
        match self.db.last_uncaptured_watched_write() {
            Some(write) if write.sequence > state.valid_at => {
                state.stats.emptied += 1;
                state.emptied_by = Some(write);
            }
            _ if state.committing => state.stats.emptied_in_commit += 1,
            _ => {
                state.stats.emptied += 1;
                state.emptied_by = None;
            }
        }
    }

    /// The last write [`CommittedRowStats::emptied`] counted, when it was
    /// one no commit of this CRDT made.
    pub(crate) fn emptied_by(&self) -> Option<UncapturedWatchedWrite> {
        self.lock().emptied_by.clone()
    }

    pub(crate) fn lookup(&self, phase: usize, address: &[u8; 32]) -> Lookup {
        let Some(mut state) = self.current() else {
            return Lookup::Miss(None);
        };
        let key = RowKey {
            phase: phase as u8,
            address: *address,
        };
        let ticket = Ticket {
            generation: state.generation,
            valid_at: state.valid_at,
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
        let Some(mut state) = self.current() else {
            return;
        };
        if state.committing
            || state.generation != ticket.generation
            || state.valid_at != ticket.valid_at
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

    /// A sampled answer, given at `answered`, and the store disagree. When
    /// a watched write had landed since the state the answer was given in,
    /// the store read saw it and the answer did not: the rows are dropped.
    /// Otherwise the rows were wrong: they never answer again.
    pub(crate) fn mismatch(&self, answered: Ticket, phase: usize, address: &[u8; 32]) {
        // Exact under the write barrier: every landed write has counted.
        let watched = self
            .db
            .lock_writes()
            .ok()
            .and_then(|guard| guard.watched_write_sequence());
        let mut state = self.lock();
        state.stats.verified += 1;
        state.clear();
        if watched != Some(answered.valid_at) {
            return;
        }
        state.stats.mismatches += 1;
        drop(state);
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
        let mut state = self.lock();
        state.committing = true;
        state.generation += 1;
        CommitWindow {
            rows: self,
            finished: false,
        }
    }

    pub(crate) fn stats(&self) -> CommittedRowStats {
        let state = self.lock();
        CommittedRowStats {
            rows: state.rows.len(),
            bytes: state.bytes,
            ..state.stats
        }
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
        rows: Option<&CommittedRows>,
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
        rows: Option<&CommittedRows>,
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
        let values = read(&needed)?;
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
        mut self,
        captured: &WatchedCapture,
        staged: impl Fn(usize, &[u8; 32]) -> Option<Vec<u8>>,
    ) {
        self.finished = true;
        let rows = self.rows;
        let mut state = rows.lock();
        state.committing = false;
        state.generation += 1;
        let batch = match captured {
            // Nothing under the watched prefixes: the rows are as valid as
            // the store's sequence says.
            WatchedCapture::None => return,
            WatchedCapture::Unknown => {
                state.clear();
                return;
            }
            WatchedCapture::Batch(batch) => batch,
        };
        if batch.database != rows.db.instance() {
            state.clear();
            return;
        }
        if batch.before != state.valid_at {
            // Another watched write landed since the rows were last known.
            rows.note_emptied(&mut state);
            state.clear();
        }
        state.valid_at = batch.after;
        let mut touched: HashMap<RowKey, u32> = HashMap::new();
        for key in &batch.keys {
            let Some((phase, address)) = (rows.row_of_key)(key) else {
                // A watched key that is no prover-shard row: unaccountable.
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
            state.clear();
        }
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

        fill(&rows);
        rows.begin_commit()
            .finish(&WatchedCapture::Unknown, |_, _| None);
        assert_eq!(answer(&rows, 0, &A), None);

        fill(&rows);
        drop(rows.begin_commit());
        assert_eq!(answer(&rows, 0, &A), None);
    }

    /// Rows dropped for a write no commit of this CRDT made are counted with
    /// that writer, whether a read or the next commit finds them stale; rows
    /// a read drops for this CRDT's own write, landed before its commit
    /// applied it, are counted apart. Dropping no rows counts nothing.
    #[test]
    fn what_empties_the_rows_is_counted_and_named() {
        let (_dir, db, rows) = rows();
        let fill = |rows: &CommittedRows| rows.fill(ticket(rows, 0, &A), 0, &A, Some(b"a"));
        let counts = |rows: &CommittedRows| {
            let stats = rows.stats();
            (stats.emptied, stats.emptied_in_commit)
        };

        db.put(key(0, &C), b"theirs").unwrap();
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(counts(&rows), (0, 0), "no rows were dropped");

        fill(&rows);
        db.put(key(0, &C), b"theirs again").unwrap();
        let theirs = db.last_uncaptured_watched_write().unwrap();
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(counts(&rows), (1, 0));
        assert_eq!(rows.emptied_by().unwrap().sequence, theirs.sequence);

        // Found by the next commit rather than a read.
        fill(&rows);
        db.put(key(0, &C), b"a third").unwrap();
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| db.put(key(0, &B), b"new").unwrap());
        window.finish(&captured, |_, _| Some(b"new".to_vec()));
        assert_eq!(counts(&rows), (2, 0));
        assert_eq!(
            rows.emptied_by().unwrap().sequence,
            db.last_uncaptured_watched_write().unwrap().sequence
        );

        // This CRDT's own write, read before its commit applied it.
        fill(&rows);
        let window = rows.begin_commit();
        let ((), captured) = capture_watched_write(|| db.put(key(0, &B), b"newer").unwrap());
        assert_eq!(answer(&rows, 0, &A), None);
        window.finish(&captured, |_, _| Some(b"newer".to_vec()));
        assert_eq!(counts(&rows), (2, 1));
        assert_eq!(answer(&rows, 0, &B), Some(Some(b"newer".to_vec())));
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
        // rows are dropped and still kept afterwards.
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        let before = answered(&rows);
        db.put(key(0, &A), b"theirs").unwrap();
        rows.mismatch(before, 0, &A);
        assert_eq!(answer(&rows, 0, &A), None);
        assert_eq!(rows.stats().mismatches, 0);

        // Nothing landed since: the rows were wrong, and never answer again.
        rows.fill(ticket(&rows, 0, &A), 0, &A, Some(b"a"));
        rows.mismatch(answered(&rows), 0, &A);
        assert!(matches!(rows.lookup(0, &A), Lookup::Miss(None)));
        assert_eq!(rows.stats().mismatches, 1);
        let sampled = (0..VERIFY_ONE_IN).filter(|_| rows.sample()).count();
        assert_eq!(sampled, 1);
    }
}
