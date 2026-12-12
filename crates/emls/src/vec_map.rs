//! A map kept as a vector sorted by key, for maps of a few entries.
//!
//! A `BTreeMap` allocates a whole leaf node, with room for 11 entries, for
//! its first entry: 320 bytes for a map from a node index to a secret. A
//! group keeps several such maps that hold one entry or a handful, so
//! [`VecMap`] stores those as a vector of entries instead. Lookups are
//! binary searches, and an insertion or removal shifts the entries after
//! it, so the type suits maps that stay small, or that grow at their end.

use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::ops::{Bound, Index, RangeBounds};

/// A map stored as a vector of entries sorted by key, with no key twice.
///
/// It has the parts of the `BTreeMap` interface the crate uses, with the
/// same meaning: iteration is in key order, inserting a key that is
/// present replaces its value, and two maps are equal when they hold the
/// same entries.
#[derive(Clone, PartialEq, Eq)]
pub struct VecMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for VecMap<K, V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

/// The number of entries up to which a map grows by one entry at a time,
/// so that a map of one or two entries holds no spare room. Past it, the
/// vector's usual doubling keeps insertion amortized.
const EXACT_UP_TO: usize = 4;

impl<K: Ord, V> VecMap<K, V> {
    /// Returns an empty map, which does not allocate.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Returns where `key` is: `Ok` with its entry's position if present,
    /// `Err` with the position it would be inserted at if not.
    fn position<Q: Ord + ?Sized>(&self, key: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
    {
        self.0.binary_search_by(|(k, _)| k.borrow().cmp(key))
    }

    /// Returns the value of `key`, if present.
    #[must_use]
    pub fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.position(key).ok().map(|i| &self.0[i].1)
    }

    /// Returns the value of `key` to change, if present.
    pub fn get_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.position(key).ok().map(|i| &mut self.0[i].1)
    }

    /// Returns whether `key` is present.
    #[must_use]
    pub fn contains_key<Q: Ord + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.position(key).is_ok()
    }

    /// Sets the value of `key` to `value`; returns the value it replaced,
    /// if `key` was present.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.position(&key) {
            Ok(i) => Some(core::mem::replace(&mut self.0[i].1, value)),
            Err(i) => {
                if self.0.len() == self.0.capacity() && self.0.len() < EXACT_UP_TO {
                    self.0.reserve_exact(1);
                }
                self.0.insert(i, (key, value));
                None
            }
        }
    }

    /// Removes `key`; returns its value, if it was present.
    pub fn remove<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        self.position(key).ok().map(|i| self.0.remove(i).1)
    }

    /// Keeps only the entries for which `keep` returns `true`.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.0.retain_mut(|(k, v)| keep(k, v));
    }

    /// Returns the entries in key order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&K, &V)> + ExactSizeIterator {
        self.0.iter().map(|(k, v)| (k, v))
    }

    /// Returns the entries whose keys fall in `range`, in key order.
    pub fn range(
        &self,
        range: impl RangeBounds<K>,
    ) -> impl DoubleEndedIterator<Item = (&K, &V)> + ExactSizeIterator {
        let start = match range.start_bound() {
            Bound::Included(s) => self.0.partition_point(|(k, _)| k < s),
            Bound::Excluded(s) => self.0.partition_point(|(k, _)| k <= s),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(e) => self.0.partition_point(|(k, _)| k <= e),
            Bound::Excluded(e) => self.0.partition_point(|(k, _)| k < e),
            Bound::Unbounded => self.0.len(),
        };
        self.0[start..end.max(start)].iter().map(|(k, v)| (k, v))
    }

    /// Returns the keys in order.
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &K> + ExactSizeIterator {
        self.0.iter().map(|(k, _)| k)
    }

    /// Returns the values in key order.
    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> + ExactSizeIterator {
        self.0.iter().map(|(_, v)| v)
    }

    /// Returns the number of entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the map has no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Returns the value of a key, as [`VecMap::get`] does.
///
/// # Panics
///
/// Panics if the key is not present, as indexing a `BTreeMap` does.
impl<K: Ord + Borrow<Q>, Q: Ord + ?Sized, V> Index<&Q> for VecMap<K, V> {
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("the key is in the map")
    }
}

/// Moves out the entries in key order.
impl<K, V> IntoIterator for VecMap<K, V> {
    type Item = (K, V);
    type IntoIter = alloc::vec::IntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Iterates over the entries in key order, as [`VecMap::iter`] does.
impl<'a, K, V> IntoIterator for &'a VecMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter =
        core::iter::Map<core::slice::Iter<'a, (K, V)>, fn(&'a (K, V)) -> (&'a K, &'a V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(k, v)| (k, v))
    }
}

/// Inserts each entry in turn, as [`VecMap::insert`] does: a later entry
/// for a key replaces an earlier one.
impl<K: Ord, V> Extend<(K, V)> for VecMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, entries: I) {
        for (k, v) in entries {
            self.insert(k, v);
        }
    }
}

/// Collects entries as [`Extend`] does.
impl<K: Ord, V> FromIterator<(K, V)> for VecMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
        let mut map = Self::new();
        map.extend(entries);
        map
    }
}

/// Builds a map from entries as [`Extend`] does, allocating room for
/// exactly `N` entries.
impl<K: Ord, V, const N: usize> From<[(K, V); N]> for VecMap<K, V> {
    fn from(entries: [(K, V); N]) -> Self {
        let mut map = Self(Vec::with_capacity(N));
        map.extend(entries);
        map
    }
}

/// Formats as a map, as a `BTreeMap` does.
impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for VecMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(k, v)| (k, v)))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::{format, vec};
    use proptest::prelude::*;

    /// One operation on a map, for comparing with a `BTreeMap`.
    #[derive(Debug, Clone)]
    enum Op {
        /// Insert the key and value.
        Insert(u8, u8),
        /// Remove the key.
        Remove(u8),
        /// Keep only the entries with even values.
        RetainEven,
    }

    /// Any operation, on keys from a small range so that they collide.
    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (0u8..16, any::<u8>()).prop_map(|(k, v)| Op::Insert(k, v)),
            (0u8..16).prop_map(Op::Remove),
            Just(Op::RetainEven),
        ]
    }

    proptest! {
        /// Any sequence of operations leaves a `VecMap` with the entries,
        /// order and results a `BTreeMap` has after the same sequence.
        #[test]
        fn behaves_as_a_btree_map(ops in proptest::collection::vec(op(), 0..64)) {
            let mut ours = VecMap::new();
            let mut model = BTreeMap::new();
            for op in ops {
                match op {
                    Op::Insert(k, v) => prop_assert_eq!(ours.insert(k, v), model.insert(k, v)),
                    Op::Remove(k) => prop_assert_eq!(ours.remove(&k), model.remove(&k)),
                    Op::RetainEven => {
                        ours.retain(|_, v| *v % 2 == 0);
                        model.retain(|_, v| *v % 2 == 0);
                    }
                }
                prop_assert!(ours.iter().eq(model.iter()));
                prop_assert_eq!(ours.len(), model.len());
                for k in 0..16 {
                    prop_assert_eq!(ours.get(&k), model.get(&k));
                    prop_assert_eq!(ours.contains_key(&k), model.contains_key(&k));
                }
                prop_assert!(ours.keys().eq(model.keys()));
                prop_assert!(ours.values().eq(model.values()));
                for (a, b) in [(0, 16), (3, 9), (9, 12), (5, 5)] {
                    prop_assert!(ours.range(a..b).eq(model.range(a..b)));
                    prop_assert!(ours.range(a..=b).eq(model.range(a..=b)));
                    prop_assert!(ours.range(..b).eq(model.range(..b)));
                    prop_assert!(ours.range(a..).eq(model.range(a..)));
                }
                prop_assert_eq!(format!("{ours:?}"), format!("{model:?}"));
            }
        }
    }

    /// Collecting, extending and building from an array keep the last
    /// value given for a key, as a `BTreeMap` does.
    #[test]
    fn a_later_entry_replaces_an_earlier_one() {
        let entries = [(2, 'a'), (1, 'b'), (2, 'c')];
        let expected: Vec<_> = BTreeMap::from(entries).into_iter().collect();
        let collected: VecMap<_, _> = entries.into_iter().collect();
        assert!(collected.iter().map(|(k, v)| (*k, *v)).eq(expected.clone()));
        assert!(
            VecMap::from(entries)
                .iter()
                .map(|(k, v)| (*k, *v))
                .eq(expected)
        );
    }

    /// A map changes values in place, and finds keys by a borrowed form.
    #[test]
    fn values_change_in_place_and_keys_borrow() {
        let mut map = VecMap::new();
        map.insert(vec![1u8], 10);
        *map.get_mut([1u8].as_slice()).expect("present") += 1;
        assert_eq!(map[[1u8].as_slice()], 11);
        assert!(map.contains_key([1u8].as_slice()));
        assert_eq!(map.remove([1u8].as_slice()), Some(11));
        assert!(map.is_empty());
    }

    /// A small map grows one entry at a time, so that it holds no spare
    /// room, and a larger one by doubling.
    #[test]
    fn a_small_map_holds_no_spare_room() {
        let mut map = VecMap::new();
        for k in 0..EXACT_UP_TO {
            map.insert(k, ());
            assert_eq!(map.0.capacity(), k + 1);
        }
        map.insert(EXACT_UP_TO, ());
        assert!(map.0.capacity() >= 2 * EXACT_UP_TO);
    }

    /// A map built from an array holds exactly that many entries' room.
    #[test]
    fn from_an_array_allocates_exactly() {
        let map = VecMap::from([(1u16, 0u64)]);
        assert_eq!(map.0.capacity(), 1);
    }
}
