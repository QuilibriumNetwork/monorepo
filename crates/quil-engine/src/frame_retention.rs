//! The own shard frames each running app engine may still read, published
//! for the frame pruners of the stores it may read them from: its worker's
//! own store, or the master's when its worker's store could not be built
//! (a thread worker then falls back to the master's stores). Every pruner
//! keeps a shard's frames from the lowest floor any engine pins for it
//! ([`held_floor`]).
//!
//! An engine pins all its shard's frames when a consensus host start
//! begins, so the start's reads find them, and once they are done lowers
//! the pin to the session floor ([`crate::app_handoff::session_floor`], or
//! the journal genesis without a session) and its materialized cursor,
//! which only rises; a refused start keeps all. Once GLOBAL has executed
//! the running session past its base, the engine raises the pin to what
//! the session still reads ([`crate::app_handoff::executed_session_floor`]),
//! so a long session holds no more than a short one. The pin goes when the
//! engine drops or a later start or raise replaces it. A shard without a
//! pin keeps, once idle, only its latest frame: on the master's store when
//! no worker serves it, on a worker's own when none of its engines pins it,
//! there also its frames from the genesis of the legacy journal the worker
//! keeps for it, which a later start continuing that journal reads. A
//! served shard keeps its window on either store.
//!
//! A pruner checks a deletion against the pins and writes it under the
//! read side of [`deletion_barrier`]; [`pin`] takes the write side once its
//! entry is in, so it returns only after any deletion checked against the
//! pins before it has committed, and every later check sees it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};

use quil_hypergraph::HypergraphCrdt;

struct Entry {
    id: u64,
    floor: u64,
    materialized: Weak<AtomicU64>,
    global: Option<Weak<HypergraphCrdt>>,
}

/// Pins by core id and shard filter.
type Pins = HashMap<(u32, Vec<u8>), Entry>;

static PINS: LazyLock<Mutex<Pins>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static DELETION_BARRIER: RwLock<()> = RwLock::new(());

/// The barrier every frame pruner (the master's and each worker store's)
/// read-holds from checking a deletion against the pins until its write
/// commits.
pub fn deletion_barrier() -> &'static RwLock<()> {
    &DELETION_BARRIER
}

fn pins() -> std::sync::MutexGuard<'static, Pins> {
    PINS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A running engine's hold on its shard's frames; dropping it releases them
/// unless a later pin of the same core and shard replaced it.
pub struct Pin {
    core_id: u32,
    filter: Vec<u8>,
    id: u64,
    floor: u64,
}

impl Pin {
    /// The floor this pin was taken at.
    pub fn floor(&self) -> u64 {
        self.floor
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        let mut pins = pins();
        let key = (self.core_id, std::mem::take(&mut self.filter));
        if pins.get(&key).is_some_and(|entry| entry.id == self.id) {
            pins.remove(&key);
        }
    }
}

/// Pin `filter`'s frames of core `core_id` from `floor` and from the
/// materialized cursor on, for as long as the returned pin lives. `global`
/// is the engine's authenticated GLOBAL state, which says how far GLOBAL
/// committed the shard. Returns once no deletion checked against the pins
/// before this one is still to be written (one pruner batch at most).
pub fn pin(
    core_id: u32,
    filter: &[u8],
    floor: u64,
    materialized: &Arc<AtomicU64>,
    global: Option<&Arc<HypergraphCrdt>>,
) -> Pin {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    pins().insert(
        (core_id, filter.to_vec()),
        Entry {
            id,
            floor,
            materialized: Arc::downgrade(materialized),
            global: global.map(Arc::downgrade),
        },
    );
    drop(
        DELETION_BARRIER
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Pin {
        core_id,
        filter: filter.to_vec(),
        id,
        floor,
    }
}

/// A pinned shard of one core: the lowest own frame its engine may read
/// (the session floor or the materialized cursor, whichever is lower) and
/// its GLOBAL state, `None` when it has none.
pub struct Pinned {
    pub filter: Vec<u8>,
    pub floor: u64,
    pub global: Option<Arc<HypergraphCrdt>>,
}

impl Entry {
    /// The lower of the pin's floor and its materialized cursor; `None`
    /// once its engine has gone.
    fn floor(&self) -> Option<u64> {
        let materialized = self.materialized.upgrade()?.load(Ordering::Acquire);
        Some(self.floor.min(materialized))
    }
}

/// The shards core `core_id`'s engines pin; one whose engine has gone is
/// left out. Empty when no engine of the core runs a consensus host.
pub fn pinned(core_id: u32) -> Vec<Pinned> {
    pins()
        .iter()
        .filter(|((core, _), _)| *core == core_id)
        .filter_map(|((_, filter), entry)| {
            Some(Pinned {
                filter: filter.clone(),
                floor: entry.floor()?,
                global: entry.global.as_ref().and_then(Weak::upgrade),
            })
        })
        .collect()
}

/// The lowest own frame of `filter` any running engine of any core may
/// still read, `None` when none pins it. A store's pruner keeps the shard's
/// frames from it on, whichever store the engine reads.
pub fn held_floor(filter: &[u8]) -> Option<u64> {
    pins()
        .iter()
        .filter(|((_, pinned), _)| pinned.as_slice() == filter)
        .filter_map(|(_, entry)| entry.floor())
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn floors(core_id: u32) -> Vec<(Vec<u8>, u64)> {
        let mut floors: Vec<_> = pinned(core_id)
            .into_iter()
            .map(|pinned| (pinned.filter, pinned.floor))
            .collect();
        floors.sort();
        floors
    }

    /// A pin holds the lower of the session floor and the materialized
    /// cursor, per core; a later start replaces it, and only the pin in
    /// force releases the shard when it drops.
    #[test]
    fn a_pin_holds_its_shard_until_its_engine_drops() {
        let core = 90_001;
        let cursor = Arc::new(AtomicU64::new(40));
        let first = pin(core, &[1; 35], 50, &cursor, None);
        let other_core = pin(core + 1, &[1; 35], 7, &cursor, None);
        assert_eq!(
            floors(core),
            vec![(vec![1; 35], 40)],
            "the lower bound holds"
        );
        cursor.store(80, Ordering::Release);
        assert_eq!(
            floors(core),
            vec![(vec![1; 35], 50)],
            "the cursor only rises"
        );

        let replaced = pin(core, &[1; 35], 60, &cursor, None);
        drop(first);
        assert_eq!(
            floors(core),
            vec![(vec![1; 35], 60)],
            "a replaced pin does not release its successor's hold"
        );
        drop(replaced);
        assert!(floors(core).is_empty(), "no engine: no pin");
        assert_eq!(floors(core + 1), vec![(vec![1; 35], 7)]);
        drop(other_core);
    }

    /// A pin whose engine dropped its cursor without dropping the pin
    /// counts as gone: its shard is held as one no engine pins.
    #[test]
    fn a_pin_whose_cursor_has_gone_holds_nothing() {
        let core = 90_011;
        let cursor = Arc::new(AtomicU64::new(9));
        let held = pin(core, &[2; 35], 3, &cursor, None);
        drop(cursor);
        assert!(floors(core).is_empty());
        drop(held);
    }
}
