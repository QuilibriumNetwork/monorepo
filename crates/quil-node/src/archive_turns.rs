//! Which archive a repeated request starts at.
//!
//! Every request keeps its own place. With one place for all requests, those
//! retried in step each move it by the same number, and each can come back to
//! the same archive every time, whether or not that one has the answer.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Requests whose place is remembered: the latest this many at least, and
/// twice as many at most.
const REMEMBERED: usize = 4096;

/// Where the next ask of each request starts. A request not remembered
/// starts at a random archive: workers that want the same thing at once do
/// not all start at one, and a request forgotten between its asks is not
/// held to the same few.
#[derive(Default)]
pub(crate) struct ArchiveTurns {
    random: RandomState,
    places: Mutex<Places>,
}

/// Each request's place, by its hash: those asked for lately, and those
/// before them, which are forgotten once the former are [`REMEMBERED`].
#[derive(Default)]
struct Places {
    lately: HashMap<u64, ArchiveCursor>,
    before: HashMap<u64, ArchiveCursor>,
}

/// The place of one request, which all its asks share and move.
#[derive(Clone)]
pub(crate) struct ArchiveCursor(Arc<Mutex<usize>>);

impl ArchiveTurns {
    /// The place of `request`.
    pub(crate) fn of(&self, request: impl Hash) -> ArchiveCursor {
        let request = self.random.hash_one(request);
        let mut guard = self.places.lock().unwrap_or_else(PoisonError::into_inner);
        let Places { lately, before } = &mut *guard;
        let known = lately
            .get(&request)
            .cloned()
            .or_else(|| before.remove(&request));
        let cursor = known.unwrap_or_else(ArchiveCursor::random);
        lately.insert(request, cursor.clone());
        if lately.len() >= REMEMBERED {
            *before = std::mem::take(lately);
        }
        cursor
    }
}

impl ArchiveCursor {
    fn random() -> Self {
        let first = quil_engine::prover_tree_syncer::random_index(usize::MAX);
        Self(Arc::new(Mutex::new(first)))
    }

    fn lock(&self) -> MutexGuard<'_, usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first of `pool`'s archives from this place on that `take`
    /// accepts. The next ask starts just past it, so as many asks in a row
    /// as there are archives `take` accepts reach each of them.
    pub(crate) fn pick<T>(
        &self,
        pool: &quil_rpc::ArchiveEndpointPool,
        take: impl FnMut(&str) -> Option<T>,
    ) -> Option<(String, T)> {
        pool.pick_from(&mut self.lock(), take)
    }

    /// Which of `archives` archives to start at, 0 for none. The next ask
    /// starts one on.
    pub(crate) fn advance(&self, archives: usize) -> usize {
        if archives == 0 {
            return 0;
        }
        let mut next = self.lock();
        let start = *next % archives;
        *next = start + 1;
        start
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const ARCHIVES: usize = 4;

    /// Each round of asks starts at every archive once, whatever other
    /// requests are asked meanwhile.
    #[test]
    fn a_requests_own_asks_reach_every_archive() {
        let turns = ArchiveTurns::default();
        for round in 0..8 {
            let mut started = [(); ARCHIVES].map(|()| HashSet::new());
            for _ in 0..ARCHIVES {
                for (request, started) in started.iter_mut().enumerate() {
                    started.insert(turns.of(request).advance(ARCHIVES));
                }
            }
            for (request, started) in started.iter().enumerate() {
                assert_eq!(
                    started.len(),
                    ARCHIVES,
                    "OWN-TURNS: round {round}, request {request}: archives started at"
                );
            }
        }
        assert_eq!(turns.of(0).advance(0), 0);
    }

    /// A request asked again within [`REMEMBERED`] others keeps its place,
    /// and no more than twice that many are held.
    #[test]
    fn the_requests_remembered_are_bounded() {
        let turns = ArchiveTurns::default();
        let kept = turns.of("kept");
        for other in 0..3 * REMEMBERED {
            if other % (REMEMBERED / 2) == 0 {
                assert!(
                    Arc::ptr_eq(&turns.of("kept").0, &kept.0),
                    "KEPT-TURNS: the place is forgotten after {other} others"
                );
            }
            turns.of(other);
            let held = turns.places.lock().unwrap();
            assert!(
                held.lately.len() + held.before.len() <= 2 * REMEMBERED,
                "HELD-TURNS: more requests are held than the bound"
            );
        }
    }
}
