//! An archive's index of the states GLOBAL sealed shard sessions at.
//!
//! A session's successors start from exactly its sealed state and ask archives
//! for it by its roots, however much later they first have a quorum. A seal
//! often drains: it closes the session on frames no GLOBAL frame carried a
//! header of before. So a seal is indexed at once where the archive has applied
//! its frame, and else recorded in the store and indexed as soon as it has, or
//! until the wait for it ends.

use quil_execution::global_intrinsic::handoff;
use quil_execution::hypergraph_state::HypergraphState;
use quil_hypergraph::{HypergraphCrdt, IndexedShardRoots, SealedShard};
use quil_types::consensus::{epoch_for_frame, epoch_length_frames};
use quil_types::error::{QuilError, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// The most seals recorded as not applied yet, the oldest dropped first. One
/// shard leaves one or two; far fewer shards than this run at once.
const MAX_OWED: usize = 1024;

/// Index what this archive has applied of `sealed`, the seals GLOBAL frame
/// `global_frame` carried, and of the seals recorded before, and record the
/// rest. A recorded seal is looked at again once per epoch of waiting, at the
/// first frame settled in it: it is then overdue, or its wait ends where the
/// session's successors cover other shards.
///
/// A seal whose own records cannot be read stays recorded and is tried again at
/// growing intervals, for at least one epoch, and the others are settled. Only
/// a failure of the record of them all, or of the write, is returned.
pub(crate) fn settle(
    notes: &SealNotes,
    hypergraph: &Arc<HypergraphCrdt>,
    global_frame: u64,
    sealed: Vec<SealedShard>,
) -> Result<()> {
    let recorded = hypergraph.owed_sealed_shards(&record_key())?;
    // The settling write removes a record that does not decode.
    let malformed = recorded.is_none();
    let recorded = recorded.unwrap_or_default();
    // Read before the search, so an install during it counts as a later one.
    let installs = hypergraph.app_sync_installs();
    let (mut applied, mut ended, mut awaited) = (Vec::new(), Vec::new(), Vec::new());
    let mut unread: Vec<(SealedShard, QuilError)> = Vec::new();
    for shard in &recorded {
        if !notes.of(shard, |kept| kept.is_due(global_frame)) {
            continue;
        }
        match is_applied(hypergraph, shard) {
            Ok(true) => {
                applied.push(shard.clone());
                continue;
            }
            Ok(false) => {}
            Err(error) => {
                unread.push((shard.clone(), error));
                continue;
            }
        }
        let waited = global_frame.saturating_sub(shard.recorded_at);
        if notes.of(shard, |kept| kept.is_unchecked(global_frame, waited)) {
            let state = HypergraphState::new(hypergraph.clone());
            match closed_into_other_shards(&state, &shard.filter) {
                Ok(true) => ended.push(shard.clone()),
                Ok(false) => warn_overdue(global_frame, waited, shard),
                Err(error) => {
                    unread.push((shard.clone(), error));
                    continue;
                }
            }
            notes.of(shard, |kept| kept.checked = Some((global_frame, waited)));
        }
        notes.of(shard, |kept| kept.failing = None);
    }
    // The seals of this frame to record: those awaited, and those unread.
    let mut owed = Vec::new();
    for shard in sealed {
        let mut known = recorded.iter().chain(&applied).chain(&owed);
        if known.any(|known| known.same_seal(&shard)) {
            continue;
        }
        match is_applied(hypergraph, &shard) {
            Ok(true) => applied.push(notes.without_missing(shard, installs)),
            Ok(false) => {
                owed.push(shard.clone());
                awaited.push(shard);
            }
            Err(error) => {
                owed.push(shard.clone());
                unread.push((shard, error));
            }
        }
    }
    notes.retain(recorded.iter().chain(&owed));
    if !malformed && applied.is_empty() && owed.is_empty() && ended.is_empty() {
        return settle_unread(notes, hypergraph, global_frame, unread);
    }
    let settled =
        hypergraph.settle_sealed_shards(&record_key(), MAX_OWED, &owed, &applied, &ended)?;
    for (shard, indexed) in applied.into_iter().zip(settled.indexed) {
        match indexed {
            Ok(indexed) => {
                log_indexed(&shard, &indexed);
                if !indexed.missing.is_empty() {
                    notes.note_missing(&shard, indexed.missing, installs);
                }
            }
            Err(error) => unread.push((shard, error)),
        }
    }
    for shard in &awaited {
        info!(
            frame = global_frame,
            filter = %hex::encode(&shard.filter),
            generation = shard.generation,
            sealed_frame = shard.sealed_frame,
            "a sealed shard's state is awaited: the seal closed on frames this archive has not \
             applied yet, and it is indexed once this archive applies them"
        );
    }
    for shard in &ended {
        warn!(
            frame = global_frame,
            filter = %hex::encode(&shard.filter),
            generation = shard.generation,
            sealed_frame = shard.sealed_frame,
            recorded_at = shard.recorded_at,
            bound_frames = epoch_length_frames(),
            "this archive no longer waits for a sealed shard's state: the wait ended after one \
             epoch, and the shard's successors need the state from another node"
        );
    }
    if !settled.dropped.is_empty() {
        let filters = settled.dropped.iter().map(|s| hex::encode(&s.filter));
        warn!(
            frame = global_frame,
            dropped = settled.dropped.len(),
            filters = %named(filters),
            bound = MAX_OWED,
            "too many sealed shard states are awaited; the oldest are no longer, and their \
             successors need another archive for them; check this archive's shard frame sync"
        );
    }
    settle_unread(notes, hypergraph, global_frame, unread)
}

/// Index the seals recorded for shard `filter` whose frame is at or below
/// `frame`, which this archive has just applied, also those [`settle`] could
/// not read: before the next GLOBAL frame, the shard can change past a lookup's
/// reach. One that cannot be read here stays recorded and is left to
/// [`settle`], which tries it again and reports it, as it does a record that
/// does not decode.
pub(crate) fn settle_applied(hypergraph: &HypergraphCrdt, filter: &[u8], frame: u64) -> Result<()> {
    let recorded = hypergraph.owed_sealed_shards(&record_key())?;
    let mut applied = recorded.unwrap_or_default();
    applied.retain(|shard| shard.filter == filter && shard.sealed_frame <= frame);
    if applied.is_empty() {
        return Ok(());
    }
    let settled = hypergraph.settle_sealed_shards(&record_key(), MAX_OWED, &[], &applied, &[])?;
    for (shard, indexed) in applied.iter().zip(settled.indexed) {
        if let Ok(indexed) = indexed {
            log_indexed(shard, &indexed);
        }
    }
    Ok(())
}

/// The first few of `items` as one log field, and how many more there are.
pub(crate) fn named(items: impl ExactSizeIterator<Item = String>) -> String {
    const NAMED: usize = 4;
    let more = items.len().saturating_sub(NAMED);
    let mut text = items.take(NAMED).collect::<Vec<_>>().join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// A sealed shard's filter, generation and sealed frame.
type SealKey = (Vec<u8>, u64, u64);

fn seal_key(shard: &SealedShard) -> SealKey {
    (shard.filter.clone(), shard.generation, shard.sealed_frame)
}

/// The most frames between two tries of a seal that cannot be read.
const MAX_RETRY_FRAMES: u64 = 64;

/// What an archive keeps of a recorded seal between settlings. A restart
/// forgets it, which costs one more look at the seal, and starts the epoch of
/// one that cannot be read anew.
#[derive(Default)]
struct Kept {
    /// The GLOBAL frame that last looked whether the wait ends, and the frames
    /// waited by then.
    checked: Option<(u64, u64)>,
    failing: Option<Failing>,
}

/// A seal that cannot be read.
struct Failing {
    /// The GLOBAL frame it first failed at.
    since: u64,
    /// The frames from the last try to the next.
    interval: u64,
    /// The GLOBAL frame it is tried again at.
    next: u64,
    /// The epoch it was last warned of in.
    warned: u64,
}

/// What an archive's materializer remembers of the seals it settled, with the
/// execution branches captured from it.
#[derive(Default)]
pub(crate) struct SealNotes {
    kept: Mutex<BTreeMap<SealKey, Kept>>,
    /// Of the seals settled last, at most [`MAX_OWED`], those whose sealed
    /// roots this archive does not hold.
    missing: Mutex<VecDeque<Missing>>,
}

/// A settled seal some of whose sealed roots this archive does not hold.
struct Missing {
    seal: SealKey,
    phases: Vec<usize>,
    /// The sync installs the search saw: a later one can bring the roots.
    installs: u64,
}

impl SealNotes {
    /// Run `with` on what is kept of `shard`.
    fn of<T>(&self, shard: &SealedShard, with: impl FnOnce(&mut Kept) -> T) -> T {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        with(kept.entry(seal_key(shard)).or_default())
    }

    /// Forget the seals not in `recorded`.
    fn retain<'a>(&self, recorded: impl Iterator<Item = &'a SealedShard>) {
        let recorded: BTreeSet<_> = recorded.map(seal_key).collect();
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        kept.retain(|key, _| recorded.contains(key));
    }

    /// Note that `shard`'s roots of `phases` were searched for in vain, in
    /// trees that hold `installs` sync installs.
    fn note_missing(&self, shard: &SealedShard, phases: Vec<usize>, installs: u64) {
        let seal = seal_key(shard);
        let mut missing = self.missing.lock().unwrap_or_else(|e| e.into_inner());
        missing.retain(|known| known.seal != seal);
        if missing.len() >= MAX_OWED {
            missing.pop_front();
        }
        missing.push_back(Missing {
            seal,
            phases,
            installs,
        });
    }

    /// `shard` with the roots searched for in vain left empty, so a seal that
    /// GLOBAL frames carry again is not searched for again, until a sync
    /// installs leaves: `installs` are those the archive's trees hold. The
    /// roots it holds are looked up in the index, which an execution branch
    /// that is abandoned leaves without them.
    fn without_missing(&self, mut shard: SealedShard, installs: u64) -> SealedShard {
        let key = seal_key(&shard);
        let missing = self.missing.lock().unwrap_or_else(|e| e.into_inner());
        let known = missing.iter().find(|known| known.seal == key);
        for phase in known
            .filter(|known| known.installs == installs)
            .map_or(&[][..], |known| &known.phases)
        {
            shard.roots[*phase] = [0; 32];
        }
        shard
    }
}

impl Kept {
    /// Whether the seal is to be read at `global_frame`.
    fn is_due(&self, global_frame: u64) -> bool {
        let failing = self.failing.as_ref();
        failing.is_none_or(|failing| global_frame >= failing.next)
    }

    /// Whether no look was taken yet in the epoch of waiting that `waited`
    /// frames reach. A look at this frame or a later one does not count: the
    /// frame executes again when its publication was abandoned.
    fn is_unchecked(&self, global_frame: u64, waited: u64) -> bool {
        let epochs = waited / epoch_length_frames();
        epochs > 0
            && self.checked.is_none_or(|(frame, waited)| {
                frame >= global_frame || waited / epoch_length_frames() < epochs
            })
    }
}

/// Space the next try of each seal in `unread`, all that one settling could
/// not read, and take those that have failed for an epoch, and at each interval
/// up to the longest, out of the record: GLOBAL frames can pass an epoch
/// without a try. Warn of each when it starts to fail and then once per epoch,
/// together in one line, and of each that is given up.
fn settle_unread(
    notes: &SealNotes,
    hypergraph: &HypergraphCrdt,
    global_frame: u64,
    unread: Vec<(SealedShard, QuilError)>,
) -> Result<()> {
    let epoch = epoch_for_frame(global_frame);
    let (mut due, mut ended, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    for (shard, error) in unread {
        let (since, tried, warn) = notes.of(&shard, |kept| {
            let started = kept.failing.is_none();
            let failing = kept.failing.get_or_insert(Failing {
                since: global_frame,
                interval: 0,
                next: global_frame,
                warned: epoch,
            });
            failing.interval = (failing.interval * 2).clamp(1, MAX_RETRY_FRAMES);
            failing.next = global_frame + failing.interval;
            let warn = started || failing.warned != epoch;
            failing.warned = epoch;
            let tried = failing.interval >= MAX_RETRY_FRAMES;
            (failing.since, tried, warn)
        });
        if tried && global_frame.saturating_sub(since) >= epoch_length_frames() {
            errors.push((since, error));
            ended.push(shard);
        } else if warn {
            due.push(format!("{}: {error}", hex::encode(&shard.filter)));
        }
    }
    if !due.is_empty() {
        warn!(
            frame = global_frame,
            failed = due.len(),
            shards = %named(due.into_iter()),
            bound_frames = epoch_length_frames(),
            "sealed shard states could not be read to index them; they stay recorded and are \
             tried again at growing intervals within the bound, the others are settled; check \
             this archive's store"
        );
    }
    if ended.is_empty() {
        return Ok(());
    }
    hypergraph.settle_sealed_shards(&record_key(), MAX_OWED, &[], &[], &ended)?;
    for (shard, (since, error)) in ended.iter().zip(errors) {
        warn!(
            frame = global_frame,
            filter = %hex::encode(&shard.filter),
            generation = shard.generation,
            sealed_frame = shard.sealed_frame,
            recorded_at = shard.recorded_at,
            unread_since = since,
            bound_frames = epoch_length_frames(),
            %error,
            "this archive gives up a sealed shard's state it could not read for an epoch or \
             longer: the shard's successors need the state from another node; check this archive's \
             store"
        );
    }
    Ok(())
}

fn record_key() -> Vec<u8> {
    quil_store::encoding::owed_sealed_shards_key()
}

/// Whether this archive has applied `shard`'s sealed frame. The cursor commits
/// with the state, and a shard's later sessions number on from its seal.
fn is_applied(hypergraph: &HypergraphCrdt, shard: &SealedShard) -> Result<bool> {
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(&shard.filter);
    Ok(hypergraph.read_frame_cursor(&cursor)? >= shard.sealed_frame)
}

/// Whether shard `filter`'s latest session closed with successors that cover
/// other shards.
fn closed_into_other_shards(state: &HypergraphState, filter: &[u8]) -> Result<bool> {
    let Some(latest) = handoff::head(state, filter)? else {
        return Ok(false);
    };
    Ok(handoff::closed_checkpoint(state, &latest.id()?)?.is_some()
        && handoff::split_or_merge_of(state, &latest)?.is_some())
}

fn warn_overdue(global_frame: u64, waited: u64, shard: &SealedShard) {
    if let Some(attempts) =
        crate::bounded_warn::due("sealed shard state overdue", &shard.filter, &[])
    {
        warn!(
            attempts,
            frame = global_frame,
            filter = %hex::encode(&shard.filter),
            generation = shard.generation,
            sealed_frame = shard.sealed_frame,
            recorded_at = shard.recorded_at,
            waited_frames = waited,
            bound_frames = epoch_length_frames(),
            "a sealed shard's state is overdue: no frame of the shard has brought it within the \
             bound; expected while the shard's committee has no quorum, otherwise check this \
             archive's shard frame sync"
        );
    }
}

/// Report `shard`'s state as indexed, or as not held although this archive
/// applied the sealed frame.
fn log_indexed(shard: &SealedShard, indexed: &IndexedShardRoots) {
    if indexed.added > 0 {
        info!(
            recorded_at = shard.recorded_at,
            filter = %hex::encode(&shard.filter),
            generation = shard.generation,
            sealed_frame = shard.sealed_frame,
            phases = indexed.added,
            "indexed a sealed shard's state for its successors"
        );
    }
    if indexed.missing.is_empty() {
        return;
    }
    if let Some(attempts) = crate::bounded_warn::due(
        "sealed shard state not held by this archive",
        &shard.filter,
        &[],
    ) {
        warn!(
            attempts,
            recorded_at = shard.recorded_at,
            filter = %hex::encode(&shard.filter),
            generation = shard.generation,
            sealed_frame = shard.sealed_frame,
            missing_phases = ?indexed.missing,
            "this archive applied a sealed shard's last frame but does not hold the sealed \
             state: it changed too often since or was pruned, or this archive's state differs; \
             the shard's successors need another archive for it"
        );
    }
}
