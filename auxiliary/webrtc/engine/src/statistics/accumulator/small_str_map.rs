//! Compact linear-scanned map keyed by `String` for small stats collections
//! (ICE candidate pairs, local/remote candidates, certificates, codecs).
//!
//! A typical WebRTC peer connection holds 1–4 entries in each of these maps.
//! `std::collections::HashMap` allocates a minimum 7-slot bucket table + control
//! bytes (~800–1,050 B for a single entry) and runs SipHash-1-3 on every lookup.
//! `SmallStrMap` reserves exact capacity 1 on first insertion and exposes a
//! generation-stamped slot index for O(1), hash-free hot-path updates.

use std::ops::Index;

#[derive(Debug, Clone)]
pub(crate) struct SmallStrMap<V> {
  entries: Vec<(String, V)>,
  /// Incremented whenever removal/retain can invalidate cached slot indices.
  generation: u64,
}

impl<V> Default for SmallStrMap<V> {
  fn default() -> Self {
    Self {
      entries: Vec::new(),
      generation: 0,
    }
  }
}

impl<V> SmallStrMap<V> {
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.entries.len()
  }

  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  #[inline]
  pub(crate) fn generation(&self) -> u64 {
    self.generation
  }

  #[inline]
  pub(crate) fn index_of(&self, key: &str) -> Option<usize> {
    self.entries.iter().position(|(k, _)| k == key)
  }

  #[inline]
  pub(crate) fn get(&self, key: &str) -> Option<&V> {
    self
      .entries
      .iter()
      .find_map(|(k, v)| (k == key).then_some(v))
  }

  #[inline]
  pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut V> {
    self
      .entries
      .iter_mut()
      .find_map(|(k, v)| (k == key).then_some(v))
  }

  #[inline]
  pub(crate) fn get_index_mut(
    &mut self,
    generation: u64,
    index: usize,
  ) -> Option<&mut V> {
    if self.generation == generation {
      self.entries.get_mut(index).map(|(_, v)| v)
    } else {
      None
    }
  }

  #[inline]
  pub(crate) fn contains_key(&self, key: &str) -> bool {
    self.index_of(key).is_some()
  }

  pub(crate) fn insert(&mut self, key: String, value: V) -> Option<V> {
    if let Some((_, existing)) =
      self.entries.iter_mut().find(|(k, _)| k == &key)
    {
      return Some(std::mem::replace(existing, value));
    }
    if self.entries.len() == self.entries.capacity() && self.entries.len() < 4 {
      self.entries.reserve_exact(1);
    }
    self.entries.push((key, value));
    None
  }

  pub(crate) fn get_or_insert_with(
    &mut self,
    key: String,
    f: impl FnOnce() -> V,
  ) -> &mut V {
    if let Some(idx) = self.index_of(&key) {
      return &mut self.entries[idx].1;
    }
    if self.entries.len() == self.entries.capacity() && self.entries.len() < 4 {
      self.entries.reserve_exact(1);
    }
    self.entries.push((key, f()));
    &mut self.entries.last_mut().expect("just pushed").1
  }

  pub(crate) fn retain(&mut self, mut f: impl FnMut(&String, &mut V) -> bool) {
    let before = self.entries.len();
    self.entries.retain_mut(|(k, v)| f(k, v));
    if self.entries.len() != before {
      self.generation = self.generation.wrapping_add(1);
    }
  }

  #[inline]
  pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
    self.entries.iter().map(|(k, v)| (k, v))
  }

  #[inline]
  pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&String, &mut V)> {
    self.entries.iter_mut().map(|(k, v)| (&*k, v))
  }

  #[inline]
  pub(crate) fn keys(&self) -> impl Iterator<Item = &String> {
    self.entries.iter().map(|(k, _)| k)
  }

  #[inline]
  pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
    self.entries.iter().map(|(_, v)| v)
  }

  #[inline]
  pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
    self.entries.iter_mut().map(|(_, v)| v)
  }
}

impl<V> Index<&str> for SmallStrMap<V> {
  type Output = V;

  fn index(&self, key: &str) -> &Self::Output {
    self.get(key).expect("no entry found for key")
  }
}

impl<'a, V> IntoIterator for &'a SmallStrMap<V> {
  type Item = (&'a String, &'a V);
  type IntoIter = std::iter::Map<
    std::slice::Iter<'a, (String, V)>,
    fn(&'a (String, V)) -> (&'a String, &'a V),
  >;

  fn into_iter(self) -> Self::IntoIter {
    self.entries.iter().map(|(k, v)| (k, v))
  }
}

/// Compact sorted-`Vec` map keyed by `usize` for small stats collections (data channels).
///
/// Reserves exact capacity 1 on first insertion so a single-channel peer connection allocates
/// one entry instead of a 4-slot hashbrown table (~272 B saved per peer).
#[derive(Debug, Clone)]
pub(crate) struct SmallUsizeMap<V> {
  entries: Vec<(usize, V)>,
}

impl<V> Default for SmallUsizeMap<V> {
  fn default() -> Self {
    Self {
      entries: Vec::new(),
    }
  }
}

impl<V> SmallUsizeMap<V> {
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.entries.len()
  }

  #[inline]
  pub(crate) fn get(&self, key: &usize) -> Option<&V> {
    self
      .entries
      .binary_search_by_key(key, |(k, _)| *k)
      .ok()
      .map(|idx| &self.entries[idx].1)
  }

  #[inline]
  pub(crate) fn get_mut(&mut self, key: &usize) -> Option<&mut V> {
    self
      .entries
      .binary_search_by_key(key, |(k, _)| *k)
      .ok()
      .map(|idx| &mut self.entries[idx].1)
  }

  #[inline]
  pub(crate) fn contains_key(&self, key: &usize) -> bool {
    self.entries.binary_search_by_key(key, |(k, _)| *k).is_ok()
  }

  pub(crate) fn get_or_insert_with(
    &mut self,
    key: usize,
    f: impl FnOnce() -> V,
  ) -> &mut V {
    match self.entries.binary_search_by_key(&key, |(k, _)| *k) {
      Ok(idx) => &mut self.entries[idx].1,
      Err(idx) => {
        if self.entries.len() == self.entries.capacity()
          && self.entries.len() < 4
        {
          self.entries.reserve_exact(1);
        }
        self.entries.insert(idx, (key, f()));
        &mut self.entries[idx].1
      }
    }
  }

  pub(crate) fn remove(&mut self, key: &usize) -> Option<V> {
    self
      .entries
      .binary_search_by_key(key, |(k, _)| *k)
      .ok()
      .map(|idx| self.entries.remove(idx).1)
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
    self.entries.iter().map(|(_, v)| v)
  }
}

impl<V> Index<&usize> for SmallUsizeMap<V> {
  type Output = V;

  fn index(&self, key: &usize) -> &Self::Output {
    self.get(key).expect("no entry found for key")
  }
}

impl<'a, V> IntoIterator for &'a SmallUsizeMap<V> {
  type Item = (&'a usize, &'a V);
  type IntoIter = std::iter::Map<
    std::slice::Iter<'a, (usize, V)>,
    fn(&'a (usize, V)) -> (&'a usize, &'a V),
  >;

  fn into_iter(self) -> Self::IntoIter {
    self.entries.iter().map(|(k, v)| (k, v))
  }
}
