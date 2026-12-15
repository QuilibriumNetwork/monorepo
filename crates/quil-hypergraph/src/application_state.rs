//! The application state a GLOBAL execution can read, as values two reads of
//! which can be compared.

use super::*;

/// Every application's live sizes and committed roots, without the global
/// prover shard. A GLOBAL execution reads the sizes as reward basis, storage
/// gate and world size, and the content the roots commit when it runs an
/// application's own bundle.
#[derive(Debug, PartialEq, Eq)]
pub struct ApplicationState {
    /// `(leaf count, size)` by sub-shard, without the empty ones.
    sizes: BTreeMap<Vec<u8>, (u64, i128)>,
    /// The four phase roots by application.
    roots: BTreeMap<[u8; 32], Vec<Vec<u8>>>,
}

/// What differs between two [`ApplicationState`]s.
#[derive(Debug, PartialEq, Eq)]
pub struct ApplicationChange {
    /// How many sub-shards changed size.
    pub resized: usize,
    /// How many applications changed content.
    pub rewritten: usize,
    /// The first changed sub-shard, or application when no size changed.
    pub first: Vec<u8>,
    /// The size of all applications before and after.
    pub world_size: (i128, i128),
}

/// The keys of `a` and `b` that do not hold the same value in both, sorted.
fn changed_keys<'a, K: Ord, V: PartialEq>(
    a: &'a BTreeMap<K, V>,
    b: &'a BTreeMap<K, V>,
) -> std::collections::BTreeSet<&'a K> {
    let differs = |key: &&K| a.get(*key) != b.get(*key);
    a.keys().chain(b.keys()).filter(differs).collect()
}

impl ApplicationState {
    fn world_size(&self) -> i128 {
        self.sizes.values().map(|(_, size)| (*size).max(0)).sum()
    }

    /// What `later` changed, `None` when nothing.
    pub fn change(&self, later: &Self) -> Option<ApplicationChange> {
        let resized = changed_keys(&self.sizes, &later.sizes);
        let rewritten = changed_keys(&self.roots, &later.roots);
        let first = match (resized.first(), rewritten.first()) {
            (Some(shard), _) => shard.to_vec(),
            (None, Some(app)) => app.to_vec(),
            (None, None) => return None,
        };
        Some(ApplicationChange {
            resized: resized.len(),
            rewritten: rewritten.len(),
            first,
            world_size: (self.world_size(), later.world_size()),
        })
    }
}

impl HypergraphCrdt {
    /// The application state as of now. On a fork nothing has written to, the
    /// state its capture took. On a live CRDT it holds every commit that
    /// returned before this call, and the sizes of a running one's staging.
    ///
    /// The roots are read at each application's current tree versions, at most
    /// two point reads per phase and tree. `shard_metadata` does not hold
    /// them: shards of one application number their own frames, so a commit
    /// that writes nothing sets it back to the roots an earlier commit of the
    /// same number left.
    pub fn application_state(&self) -> Result<ApplicationState> {
        let poisoned =
            || QuilError::ExecutionUnavailable("application state metadata lock poisoned".into());
        let mut apps = std::collections::BTreeSet::new();
        let mut sizes = BTreeMap::new();
        for (shard, value) in self.sub_meta.read().map_err(|_| poisoned())?.iter() {
            let Some(app) = shard.first_chunk::<32>() else {
                continue;
            };
            apps.insert(*app);
            if *app != [0xff; 32] && *value != (0, 0) {
                sizes.insert(shard.clone(), *value);
            }
        }
        let metadata = self.shard_metadata.read().map_err(|_| poisoned())?;
        apps.extend(metadata.keys().map(|shard| shard.l2));
        drop(metadata);
        apps.remove(&[0xff; 32]);
        let forest = self.forest.read().map_err(|_| poisoned())?;
        let mut roots = BTreeMap::new();
        for app in apps {
            let prefixes = self.app_prefixes(&app);
            let phases = (0..PHASES.len())
                .map(|phase| self.current_app_phase_root_checked(&forest, &app, &prefixes, phase))
                .collect::<Result<Vec<_>>>()?;
            // An application without content is as one never seen.
            if phases.iter().flatten().any(|byte| *byte != 0) {
                roots.insert(app, phases);
            }
        }
        Ok(ApplicationState { sizes, roots })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{MemStore, StubProver};

    const APP: [u8; 32] = [0x31; 32];

    fn add(crdt: &HypergraphCrdt, app: [u8; 32], data: u8, value: &[u8]) {
        let location = Location {
            app_address: app,
            data_address: [data; 32],
        };
        crdt.add_vertex(&location, value).unwrap();
        crdt.commit(0).unwrap();
    }

    #[test]
    fn a_change_is_an_applications_size_or_content_not_the_provers() {
        let crdt = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        add(&crdt, APP, 1, &[1; 64]);
        // Until sizes are exact, an overwrite also counts its size again.
        assert!(crdt.activate_exact_sizes(&[APP]).unwrap().is_some());
        let before = crdt.application_state().unwrap();
        assert_eq!(before.change(&crdt.application_state().unwrap()), None);

        add(&crdt, [0xff; 32], 1, &[1; 64]);
        assert_eq!(
            before.change(&crdt.application_state().unwrap()),
            None,
            "the prover shard is GLOBAL's own"
        );

        add(&crdt, APP, 1, &[2; 64]);
        let rewritten = crdt.application_state().unwrap();
        let change = before.change(&rewritten).expect("other content");
        assert_eq!((change.resized, change.rewritten), (0, 1));
        assert_eq!(change.first, APP);
        assert_eq!(change.world_size.0, change.world_size.1);

        add(&crdt, APP, 2, &[2; 64]);
        let change = rewritten
            .change(&crdt.application_state().unwrap())
            .expect("another vertex");
        assert_eq!((change.resized, change.rewritten), (1, 1));
        assert!(change.world_size.1 > change.world_size.0);
    }
}
