//! A set of TSNs kept as its runs of consecutive TSNs (perf-1). The payload queue held its TSNs
//! in a sorted `VecDeque`: a TSN arriving below others was put in its place by shifting those
//! after it (a peer sending TSNs so that each lands in the middle moved half of those held, per
//! DATA chunk), and each SACK walked every TSN held to build its Gap Ack Blocks. Here a TSN is
//! put in, or taken out, in O(log n), and the Gap Ack Blocks are the first runs, read without
//! walking the TSNs in them.
//!
//! TSNs are serial numbers (RFC 9260 1.6); they are kept by their extension to 64 bits
//! ([`SerialKeys`]), which orders the set as `sna32lt` ordered the sorted list as long as every
//! TSN held is within 2^31 of the others (the receive window is 2^16, the TSNs in flight fewer
//! than the chunks a sender holds).

use std::collections::BTreeMap;

use crate::queue::reassembly_queue::SerialKeys;

#[cfg(test)]
thread_local! {
    /// Runs and TSNs visited by [`TsnRanges`] on this thread; see [`steps`].
    static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `n` units of work: a TSN put in or taken out, a run read, a TSN listed.
fn step(n: usize) {
  #[cfg(test)]
  STEPS.with(|s| s.set(s.get() + n));
  let _ = n;
}

/// Units of work done so far on this thread by every [`TsnRanges`]: one per TSN put in or
/// taken out (each O(log n)), one per run read for Gap Ack Blocks, one per TSN listed by
/// [`TsnRanges::iter`]. The cost tests bound it per chunk and per SACK.
#[cfg(test)]
pub(crate) fn steps() -> usize {
  STEPS.with(|s| s.get())
}

/// Storage for disjoint runs of extended TSN keys.
///
/// Steady-state in-order traffic (both single-packet RTT and contiguous bulk windows) always
/// forms at most one run, so storing a single `(start, end)` inline avoids all `BTreeMap`
/// lookups and root-node allocations/frees while keeping the exact same 24-byte footprint.
#[derive(Default, Debug)]
enum Runs {
  #[default]
  Empty,
  Single(u64, u64),
  #[allow(clippy::box_collection)]
  Many(Box<BTreeMap<u64, u64>>),
}

enum RawRunsIter<'a> {
  Empty,
  Single(Option<(u64, u64)>),
  Many(std::collections::btree_map::Iter<'a, u64, u64>),
}

impl Iterator for RawRunsIter<'_> {
  type Item = (u64, u64);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Empty => None,
      Self::Single(slot) => slot.take(),
      Self::Many(it) => it.next().map(|(&s, &e)| (s, e)),
    }
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    match self {
      Self::Empty => (0, Some(0)),
      Self::Single(slot) => {
        let n = usize::from(slot.is_some());
        (n, Some(n))
      }
      Self::Many(it) => it.size_hint(),
    }
  }

  #[inline]
  fn fold<B, F>(self, init: B, mut f: F) -> B
  where
    F: FnMut(B, Self::Item) -> B,
  {
    match self {
      Self::Empty => init,
      Self::Single(Some(pair)) => f(init, pair),
      Self::Single(None) => init,
      Self::Many(it) => it.fold(init, |acc, (&s, &e)| f(acc, (s, e))),
    }
  }
}

impl ExactSizeIterator for RawRunsIter<'_> {}

/// The TSNs held, as disjoint, non-adjacent runs `start -> end` (inclusive) of their serial
/// extensions.
#[derive(Default, Debug)]
pub(crate) struct TsnRanges {
  runs: Runs,
  keys: SerialKeys,
}

impl TsnRanges {
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    matches!(self.runs, Runs::Empty)
  }

  pub(crate) fn shrink_idle(&mut self) {
    if let Runs::Many(map) = &self.runs
      && map.is_empty()
    {
      self.runs = Runs::Empty;
    }
  }

  /// The run holding `key`, if any.
  #[inline]
  fn run_at(&self, key: u64) -> Option<(u64, u64)> {
    match &self.runs {
      Runs::Empty => None,
      &Runs::Single(start, end) => {
        (key >= start && key <= end).then_some((start, end))
      }
      Runs::Many(map) => map
        .range(..=key)
        .next_back()
        .filter(|&(_, &end)| end >= key)
        .map(|(&start, &end)| (start, end)),
    }
  }

  fn raw_runs(&self) -> RawRunsIter<'_> {
    match &self.runs {
      Runs::Empty => RawRunsIter::Empty,
      &Runs::Single(s, e) => RawRunsIter::Single(Some((s, e))),
      Runs::Many(map) => RawRunsIter::Many(map.iter()),
    }
  }

  /// Maps up to `max` runs in order into a pre-sized `Vec` without per-element enum dispatch.
  #[inline]
  pub(crate) fn collect_runs_mapped<T>(
    &self,
    max: usize,
    mut f: impl FnMut(u32, u32) -> T,
  ) -> Vec<T> {
    if max == 0 {
      return Vec::new();
    }
    match &self.runs {
      Runs::Empty => Vec::new(),
      &Runs::Single(s, e) => vec![f(s as u32, e as u32)],
      Runs::Many(map) => {
        let mut out = Vec::with_capacity(map.len().min(max));
        for (&s, &e) in map.iter().take(max) {
          out.push(f(s as u32, e as u32));
        }
        out
      }
    }
  }

  /// Puts `tsn` in. Returns false when it was there already.
  #[inline]
  pub(crate) fn insert(&mut self, tsn: u32) -> bool {
    step(1);
    let key = self.keys.key32(tsn);
    match &mut self.runs {
      Runs::Empty => {
        self.keys.note(key);
        self.runs = Runs::Single(key, key);
        true
      }
      Runs::Single(s, e) => {
        if key >= *s && key <= *e {
          return false;
        }
        self.keys.note(key);
        if key == *e + 1 {
          *e = key;
        } else if key + 1 == *s {
          *s = key;
        } else {
          let (old_s, old_e) = (*s, *e);
          let mut map = Box::new(BTreeMap::new());
          map.insert(old_s, old_e);
          map.insert(key, key);
          self.runs = Runs::Many(map);
        }
        true
      }
      Runs::Many(map) => {
        let before = map.range(..=key).next_back().map(|(&s, &e)| (s, e));
        if before.is_some_and(|(_, end)| end >= key) {
          return false;
        }
        self.keys.note(key);
        let joins_before =
          before.filter(|&(_, end)| end + 1 == key).map(|(s, _)| s);
        let after_end = map.remove(&(key + 1));
        match (joins_before, after_end) {
          (Some(start), after_end) => {
            if let Some(end) = map.get_mut(&start) {
              *end = after_end.unwrap_or(key);
            }
          }
          (None, after_end) => {
            map.insert(key, after_end.unwrap_or(key));
          }
        }
        true
      }
    }
  }

  /// Takes `tsn` out. Returns false when it was not there.
  #[inline]
  pub(crate) fn remove(&mut self, tsn: u32) -> bool {
    if matches!(self.runs, Runs::Empty) {
      return false;
    }
    step(1);
    let key = self.keys.key32(tsn);
    match &mut self.runs {
      Runs::Empty => unreachable!(),
      Runs::Single(s, e) => {
        if key < *s || key > *e {
          return false;
        }
        if *s == *e {
          self.runs = Runs::Empty;
          self.keys = SerialKeys::default();
        } else if key == *s {
          *s += 1;
        } else if key == *e {
          *e -= 1;
        } else {
          let (old_s, old_e) = (*s, *e);
          let mut map = Box::new(BTreeMap::new());
          map.insert(old_s, key - 1);
          map.insert(key + 1, old_e);
          self.runs = Runs::Many(map);
        }
        true
      }
      Runs::Many(map) => {
        let Some((start, end)) = map
          .range(..=key)
          .next_back()
          .filter(|&(_, &end)| end >= key)
          .map(|(&start, &end)| (start, end))
        else {
          return false;
        };
        if start == key {
          map.remove(&start);
        } else if let Some(run_end) = map.get_mut(&start) {
          *run_end = key - 1;
        }
        if key < end {
          map.insert(key + 1, end);
        }
        if map.is_empty() {
          self.runs = Runs::Empty;
          self.keys = SerialKeys::default();
        }
        true
      }
    }
  }

  /// The lowest TSN held.
  #[inline]
  pub(crate) fn first(&self) -> Option<u32> {
    match &self.runs {
      Runs::Empty => None,
      &Runs::Single(start, _) => Some(start as u32),
      Runs::Many(map) => map.first_key_value().map(|(&start, _)| start as u32),
    }
  }

  /// The highest TSN held.
  #[inline]
  pub(crate) fn last(&self) -> Option<u32> {
    match &self.runs {
      Runs::Empty => None,
      &Runs::Single(_, end) => Some(end as u32),
      Runs::Many(map) => map.last_key_value().map(|(_, &end)| end as u32),
    }
  }

  /// The TSNs held, lowest first.
  pub(crate) fn iter(&self) -> impl Iterator<Item = u32> + '_ {
    self
      .raw_runs()
      .flat_map(|(start, end)| start..=end)
      .map(|key| {
        step(1);
        key as u32
      })
  }

  /// The runs of consecutive TSNs held, `(first, last)`, lowest first.
  pub(crate) fn runs(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
    self.raw_runs().map(|(start, end)| {
      step(1);
      (start as u32, end as u32)
    })
  }

  /// The keys `first ..= first + len - 1` (`len` > 0) of the TSNs from `first` on.
  fn key_span(&self, first: u32, len: u64) -> (u64, u64) {
    let low = self.keys.key32(first);
    (low, low + len - 1)
  }

  /// The TSNs held among the `len` TSNs from `first` on, lowest first: O(log n) and one step
  /// per run touched and per TSN listed.
  pub(crate) fn in_range(&self, first: u32, len: u64) -> Vec<u32> {
    let mut out = vec![];
    if len == 0 {
      return out;
    }
    match &self.runs {
      Runs::Empty => out,
      &Runs::Single(start, end) => {
        let (low, high) = self.key_span(first, len);
        if end >= low && start <= high {
          step(1);
          for key in start.max(low)..=end.min(high) {
            step(1);
            out.push(key as u32);
          }
        }
        out
      }
      Runs::Many(map) => {
        let (low, high) = self.key_span(first, len);
        let before = map
          .range(..low)
          .next_back()
          .filter(|&(_, &end)| end >= low)
          .map(|(&start, &end)| (start, end));
        for (start, end) in before
          .into_iter()
          .chain(map.range(low..=high).map(|(&s, &e)| (s, e)))
        {
          step(1);
          for key in start.max(low)..=end.min(high) {
            step(1);
            out.push(key as u32);
          }
        }
        out
      }
    }
  }

  /// The lowest TSN held at or after `tsn` (in serial order, within 2^31 after it).
  pub(crate) fn next_from(&self, tsn: u32) -> Option<u32> {
    if matches!(self.runs, Runs::Empty) {
      return None;
    }
    step(1);
    let key = self.keys.key32(tsn);
    match &self.runs {
      Runs::Empty => unreachable!(),
      &Runs::Single(start, end) => {
        if key >= start && key <= end {
          Some(tsn)
        } else if start >= key && start < key + (1 << 31) {
          Some(start as u32)
        } else {
          None
        }
      }
      Runs::Many(map) => {
        if map
          .range(..=key)
          .next_back()
          .is_some_and(|(_, &end)| end >= key)
        {
          return Some(tsn);
        }
        map
          .range(key..key + (1 << 31))
          .next()
          .map(|(&start, _)| start as u32)
      }
    }
  }

  /// The first of the `len` TSNs from `first` on that is not held, if any.
  pub(crate) fn first_missing(&self, first: u32, len: u64) -> Option<u32> {
    if len == 0 {
      return None;
    }
    step(1);
    if matches!(self.runs, Runs::Empty) {
      return Some(first);
    }
    let (low, high) = self.key_span(first, len);
    match self.run_at(low) {
      None => Some(first),
      Some((_, end)) if end < high => Some((end + 1) as u32),
      Some(_) => None,
    }
  }

  /// Whether `tsn` is held.
  #[inline]
  pub(crate) fn contains(&self, tsn: u32) -> bool {
    !self.is_empty() && self.run_at(self.keys.key32(tsn)).is_some()
  }

  /// Empties the set.
  pub(crate) fn clear(&mut self) {
    self.runs = Runs::Empty;
    self.keys = SerialKeys::default();
  }
}

#[cfg(test)]
mod tests {
  use std::collections::VecDeque;

  use super::*;
  use crate::util::sna32lt;

  /// The sorted list the set replaces, with its operations as the payload queue had them.
  #[derive(Default)]
  struct Model(VecDeque<u32>);

  impl Model {
    fn insert(&mut self, tsn: u32) -> bool {
      if self.0.contains(&tsn) {
        return false;
      }
      let idx = self.0.partition_point(|&x| sna32lt(x, tsn));
      self.0.insert(idx, tsn);
      true
    }

    fn remove(&mut self, tsn: u32) -> bool {
      let idx = self.0.partition_point(|&x| sna32lt(x, tsn));
      if self.0.get(idx) != Some(&tsn) {
        return false;
      }
      self.0.remove(idx);
      true
    }

    fn runs(&self) -> Vec<(u32, u32)> {
      let mut runs: Vec<(u32, u32)> = vec![];
      for &tsn in &self.0 {
        match runs.last_mut() {
          Some(run) if run.1.wrapping_add(1) == tsn => run.1 = tsn,
          _ => runs.push((tsn, tsn)),
        }
      }
      runs
    }
  }

  /// Random insertions and removals in a window that moves across the wrap of the TSN space:
  /// after each, the TSNs in order, the first and last and the runs are the sorted list's.
  #[test]
  fn the_runs_answer_what_the_sorted_list_answered() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u32| {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      (seed % u64::from(bound)) as u32
    };
    for case in 0..200u32 {
      let mut set = TsnRanges::default();
      let mut model = Model::default();
      // Near the wrap for most cases, so that the window crosses it.
      let mut base = if case % 4 == 0 {
        next(u32::MAX)
      } else {
        u32::MAX - 300 + next(200)
      };
      let span = 8 + next(120);
      for op in 0..400u32 {
        let tsn = base.wrapping_add(next(span));
        match next(10) {
          0..=5 => assert_eq!(
            model.insert(tsn),
            set.insert(tsn),
            "case {case} op {op}"
          ),
          6..=7 => assert_eq!(
            model.remove(tsn),
            set.remove(tsn),
            "case {case} op {op}"
          ),
          8 => {
            // The cumulative TSN moves: everything below the new base leaves,
            // lowest first, as `pop` takes it.
            base = base.wrapping_add(next(span / 2 + 1));
            while let Some(first) = model.0.front().copied() {
              if !sna32lt(first, base) {
                break;
              }
              assert_eq!(Some(first), set.first(), "case {case} op {op}");
              assert!(model.remove(first) && set.remove(first));
            }
          }
          _ => {
            if next(20) == 0 {
              model.0.clear();
              set.clear();
            }
          }
        }
        let listed: Vec<u32> = set.iter().collect();
        assert_eq!(Vec::from(model.0.clone()), listed, "case {case} op {op}");
        assert_eq!(
          model.0.front().copied(),
          set.first(),
          "case {case} op {op}"
        );
        assert_eq!(model.0.back().copied(), set.last(), "case {case} op {op}");
        assert_eq!(
          model.runs(),
          set.runs().collect::<Vec<_>>(),
          "case {case} op {op}"
        );
        assert_eq!(model.0.is_empty(), set.is_empty());
        // Range queries against the sorted list.
        let first = base.wrapping_add(next(span + 4)).wrapping_sub(2);
        let len = u64::from(next(span + 4));
        let want: Vec<u32> = model
          .0
          .iter()
          .copied()
          .filter(|t| u64::from(t.wrapping_sub(first)) < len)
          .collect();
        assert_eq!(want, set.in_range(first, len), "case {case} op {op}");
        let missing = (0..len)
          .map(|i| first.wrapping_add(i as u32))
          .find(|t| !model.0.contains(t));
        assert_eq!(
          missing,
          set.first_missing(first, len),
          "case {case} op {op}"
        );
        let after = model
          .0
          .iter()
          .copied()
          .filter(|t| t.wrapping_sub(first) < 1 << 31)
          .min_by_key(|t| t.wrapping_sub(first));
        assert_eq!(after, set.next_from(first), "case {case} op {op}");
        assert_eq!(model.0.contains(&first), set.contains(first));
      }
    }
  }
}
