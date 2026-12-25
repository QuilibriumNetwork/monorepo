//! A hash map whose copies share their entries until one of them is written.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::Arc;

/// Parts the entries are shared in. A write copies the one part its key
/// falls in, so with 100,000 entries it copies about a hundred.
const PARTS: usize = 1024;

type Part<K, V> = Option<Arc<HashMap<K, V>>>;

/// Copying one shares every entry and costs the same whatever it holds. The
/// first write to a copy copies the list of parts and the part written; the
/// other copies never see it. One entry is one key, as in a [`HashMap`].
pub(crate) struct SharedMap<K, V> {
    /// Empty until the first entry.
    parts: Arc<Vec<Part<K, V>>>,
    len: usize,
    /// Shared by the copies, so a key falls in the same part of each.
    hasher: RandomState,
}

impl<K, V> Clone for SharedMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            parts: self.parts.clone(),
            len: self.len,
            hasher: self.hasher.clone(),
        }
    }
}

impl<K, V> Default for SharedMap<K, V> {
    fn default() -> Self {
        Self {
            parts: Arc::default(),
            len: 0,
            hasher: RandomState::new(),
        }
    }
}

impl<K, V> SharedMap<K, V> {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn clear(&mut self) {
        self.parts = Arc::default();
        self.len = 0;
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.parts.iter().flatten().flat_map(|part| part.iter())
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }
}

impl<K: Eq + Hash, V> SharedMap<K, V> {
    fn part_of<Q: Hash + ?Sized>(&self, key: &Q) -> usize {
        self.hasher.hash_one(key) as usize % PARTS
    }

    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        if self.parts.is_empty() {
            return None;
        }
        self.parts[self.part_of(key)].as_ref()?.get(key)
    }

    pub(crate) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.get(key).is_some()
    }
}

impl<K: Eq + Hash + Clone, V: Clone> SharedMap<K, V> {
    fn part_mut(&mut self, at: usize) -> &mut HashMap<K, V> {
        let parts = Arc::make_mut(&mut self.parts);
        if parts.is_empty() {
            parts.resize_with(PARTS, || None);
        }
        Arc::make_mut(parts[at].get_or_insert_with(Arc::default))
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let at = self.part_of(&key);
        let previous = self.part_mut(at).insert(key, value);
        self.len += usize::from(previous.is_none());
        previous
    }

    pub(crate) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        // Absent: nothing to copy a part for.
        self.get(key)?;
        let at = self.part_of(key);
        let previous = self.part_mut(at).remove(key);
        self.len -= usize::from(previous.is_some());
        previous
    }

    /// Drop the entries whose key `keep` refuses; a part that loses none
    /// stays shared.
    pub(crate) fn retain_keys(&mut self, mut keep: impl FnMut(&K) -> bool) {
        let dropped: Vec<K> = self.keys().filter(|key| !keep(key)).cloned().collect();
        for key in &dropped {
            self.remove(key);
        }
    }
}

impl<K: Eq + Hash, V: PartialEq> SharedMap<K, V> {
    /// The entries added or changed since `base`, an earlier copy of this
    /// map. The parts neither wrote since are not read.
    pub(crate) fn changed_since<'a>(
        &'a self,
        base: &'a Self,
    ) -> impl Iterator<Item = (&'a K, &'a V)> {
        let same = Arc::ptr_eq(&self.parts, &base.parts);
        let parts: &[Part<K, V>] = if same { &[] } else { &self.parts };
        parts
            .iter()
            .enumerate()
            .filter(|(at, part)| match (part, base.parts.get(*at)) {
                (Some(part), Some(Some(before))) => !Arc::ptr_eq(part, before),
                _ => true,
            })
            .flat_map(|(_, part)| part.iter().flat_map(|part| part.iter()))
            .filter(|(key, value)| base.get(*key) != Some(*value))
    }
}

impl<K: Eq + Hash + Clone, V: Clone> Extend<(K, V)> for SharedMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, entries: I) {
        for (key, value) in entries {
            self.insert(key, value);
        }
    }
}

impl<K: Eq + Hash + Clone, V: Clone> From<HashMap<K, V>> for SharedMap<K, V> {
    fn from(entries: HashMap<K, V>) -> Self {
        let mut map = Self::default();
        map.extend(entries);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled(entries: u32) -> SharedMap<u32, u32> {
        let mut map = SharedMap::default();
        map.extend((0..entries).map(|n| (n, n)));
        map
    }

    fn changes(map: &SharedMap<u32, u32>, base: &SharedMap<u32, u32>) -> Vec<(u32, u32)> {
        let mut changes: Vec<_> = map
            .changed_since(base)
            .map(|(key, value)| (*key, *value))
            .collect();
        changes.sort_unstable();
        changes
    }

    #[test]
    fn a_copy_is_isolated_and_shares_every_part_it_did_not_write() {
        let source = filled(10_000);
        let (mut one, mut other) = (source.clone(), source.clone());
        assert!(Arc::ptr_eq(&source.parts, &one.parts));
        one.insert(3, 30);
        one.insert(20_000, 1);
        assert_eq!(other.remove(&4), Some(4));
        assert_eq!(other.remove(&20_000), None);
        assert_eq!((source.get(&3), source.get(&4)), (Some(&3), Some(&4)));
        assert_eq!((one.get(&3), one.get(&4)), (Some(&30), Some(&4)));
        assert_eq!((other.get(&3), other.get(&4)), (Some(&3), None));
        assert_eq!(
            (source.len(), one.len(), other.len()),
            (10_000, 10_001, 9_999)
        );
        let copied = |map: &SharedMap<u32, u32>| {
            map.parts
                .iter()
                .zip(source.parts.iter())
                .filter(|(part, before)| match (part, before) {
                    (Some(part), Some(before)) => !Arc::ptr_eq(part, before),
                    _ => part.is_some(),
                })
                .count()
        };
        assert!((1..=2).contains(&copied(&one)));
        assert_eq!(copied(&other), 1);
    }

    #[test]
    fn changes_are_what_was_added_or_rewritten_to_another_value() {
        let base = filled(5_000);
        let mut map = base.clone();
        assert_eq!(changes(&map, &base), []);
        map.insert(7, 7);
        assert_eq!(changes(&map, &base), [], "the value it had");
        map.insert(7, 8);
        map.insert(9_000, 1);
        map.remove(&11);
        assert_eq!(changes(&map, &base), [(7, 8), (9_000, 1)]);
        map.clear();
        assert_eq!(changes(&map, &base), []);
        assert!(map.len() == 0 && map.get(&7).is_none());
        map.insert(1, 1);
        assert_eq!(changes(&map, &SharedMap::default()), [(1, 1)]);
    }

    #[test]
    fn keys_are_dropped_and_counted_as_in_a_plain_map() {
        let mut map = filled(1_000);
        map.retain_keys(|key| key % 2 == 0);
        assert_eq!(map.len(), 500);
        assert_eq!(map.keys().count(), 500);
        assert!(map.contains_key(&2) && !map.contains_key(&3));
        assert_eq!(
            map.values().map(|value| u64::from(*value)).sum::<u64>(),
            249_500
        );
        assert_eq!(SharedMap::from(HashMap::from([(1, 2)])).get(&1), Some(&2));
    }
}
