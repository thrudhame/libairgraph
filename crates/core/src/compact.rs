//! Sorted storage for nested receive collections that usually own one row.

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SortedMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for SortedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SortedMap<K, V> {
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.0.iter().map(|(key, value)| (key, value))
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.0.iter_mut().map(|(key, value)| (&*key, value))
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.iter_mut().map(|(_, value)| value)
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.0.retain_mut(|(key, value)| keep(key, value));
    }
}

impl<K: Ord, V> SortedMap<K, V> {
    fn search(&self, key: &K) -> Result<usize, usize> {
        self.0.binary_search_by(|(candidate, _)| candidate.cmp(key))
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        Some(&self.0[self.search(key).ok()?].1)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let index = self.search(key).ok()?;
        Some(&mut self.0[index].1)
    }

    pub(crate) fn first_at_or_after_mut(&mut self, key: &K) -> Option<(&K, &mut V)> {
        let index = self.search(key).unwrap_or_else(|index| index);
        self.0.get_mut(index).map(|(key, value)| (&*key, value))
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.search(&key) {
            Ok(index) => Some(std::mem::replace(&mut self.0[index].1, value)),
            Err(index) => {
                if self.0.capacity() == 0 {
                    self.0.reserve_exact(1);
                }
                self.0.insert(index, (key, value));
                None
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let index = self.search(key).ok()?;
        Some(self.0.remove(index).1)
    }
}

pub(crate) fn sorted_unique<T: Ord>(mut rows: Vec<T>) -> Box<[T]> {
    rows.sort_unstable();
    rows.dedup();
    rows.into_boxed_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_map_keeps_sorted_keys_without_reallocating_for_a_singleton() {
        let mut map = SortedMap::new();
        assert_eq!(map.insert(9, 'a'), None);
        assert_eq!(map.0.capacity(), 1);
        assert_eq!(map.insert(2, 'b'), None);
        assert_eq!(map.insert(9, 'c'), Some('a'));
        assert_eq!(
            map.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>(),
            [(2, 'b'), (9, 'c')]
        );
        assert_eq!(
            map.first_at_or_after_mut(&3)
                .map(|(&key, value)| (key, *value)),
            Some((9, 'c')),
        );
        assert_eq!(map.remove(&2), Some('b'));
        map.retain(|_, value| *value != 'c');
        assert!(map.is_empty());
    }

    #[test]
    fn immutable_rows_are_sorted_and_unique() {
        assert_eq!(*sorted_unique(vec![9, 2, 9, 1]), [1, 2, 9]);
    }
}
