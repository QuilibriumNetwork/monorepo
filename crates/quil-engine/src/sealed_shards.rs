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
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// The most seals recorded as not applied yet, the oldest dropped first. One
/// shard leaves one or two; far fewer shards than this run at once.
const MAX_OWED: usize = 1024;

/// Index what this archive has applied of `sealed`, the seals GLOBAL frame
/// `global_frame` carried, and of the seals recorded before, and record the
/// rest. A recorded seal is looked at again each epoch: it is then overdue, or
/// its wait ends where the session's successors cover other shards.
///
/// A seal whose own records cannot be read stays recorded, for the next GLOBAL
/// frame to try again, and the others are settled. Only a failure of the
/// record of them all, or of the write, is returned.
pub(crate) fn settle(
    hypergraph: &Arc<HypergraphCrdt>,
    global_frame: u64,
    sealed: Vec<SealedShard>,
) -> Result<()> {
    let recorded = hypergraph.owed_sealed_shards(&record_key())?;
    // The settling write removes a record that does not decode.
    let malformed = recorded.is_none();
    let recorded = recorded.unwrap_or_default();
    let (mut applied, mut ended, mut awaited) = (Vec::new(), Vec::new(), Vec::new());
    let mut unread: Vec<(SealedShard, QuilError)> = Vec::new();
    for shard in &recorded {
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
        if waited > 0 && waited % epoch_length_frames() == 0 {
            let state = HypergraphState::new(hypergraph.clone());
            match closed_into_other_shards(&state, &shard.filter) {
                Ok(true) => ended.push(shard.clone()),
                Ok(false) => warn_overdue(global_frame, waited, shard),
                Err(error) => unread.push((shard.clone(), error)),
            }
        }
    }
    // The seals of this frame to record: those awaited, and those unread.
    let mut owed = Vec::new();
    for shard in sealed {
        if recorded.iter().any(|known| known.same_seal(&shard)) {
            continue;
        }
        match is_applied(hypergraph, &shard) {
            Ok(true) => applied.push(shard),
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
    if !malformed && applied.is_empty() && owed.is_empty() && ended.is_empty() {
        warn_unread(global_frame, &unread);
        return Ok(());
    }
    let settled =
        hypergraph.settle_sealed_shards(&record_key(), MAX_OWED, &owed, &applied, &ended)?;
    for (shard, indexed) in applied.into_iter().zip(settled.indexed) {
        match indexed {
            Ok(indexed) => log_indexed(&shard, &indexed),
            Err(error) => unread.push((shard, error)),
        }
    }
    warn_unread(global_frame, &unread);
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
    Ok(())
}

/// Index the seals recorded for shard `filter` whose frame is at or below
/// `frame`, which this archive has just applied. One that cannot be read stays
/// recorded, and the next GLOBAL frame's [`settle`] tries it again and reports
/// it, as it does a record that does not decode.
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

/// The seals that could not be read at the last [`settle`], with the epoch
/// they were last warned of in.
static UNREAD: Mutex<BTreeMap<SealKey, u64>> = Mutex::new(BTreeMap::new());

/// Warn of the seals in `unread`, all that one settling could not read: each
/// when it starts to fail and then once per epoch, together in one line.
fn warn_unread(global_frame: u64, unread: &[(SealedShard, QuilError)]) {
    let epoch = epoch_for_frame(global_frame);
    let mut due = Vec::new();
    let mut warned = UNREAD.lock().unwrap_or_else(|e| e.into_inner());
    let mut failing = BTreeMap::new();
    for (shard, error) in unread {
        let key = (shard.filter.clone(), shard.generation, shard.sealed_frame);
        if warned.get(&key) != Some(&epoch) {
            due.push(format!("{}: {error}", hex::encode(&shard.filter)));
        }
        failing.insert(key, epoch);
    }
    *warned = failing;
    drop(warned);
    if !due.is_empty() {
        warn!(
            frame = global_frame,
            failed = due.len(),
            shards = %named(due.into_iter()),
            "sealed shard states could not be read to index them; they stay recorded and each \
             GLOBAL frame tries again, the others are settled; reported once per epoch while it \
             lasts; check this archive's store"
        );
    }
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
