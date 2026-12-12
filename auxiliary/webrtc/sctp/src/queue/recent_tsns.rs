//! The TSNs a sender remembers in arrival order up to a fixed number (`RecentTsns`), each taken
//! out by its TSN in O(1): what a SACK's Duplicate TSNs are looked up in, once per duplicate
//! (perf-1: each was a pass over up to 512 and 4096 remembered TSNs, about 4,600 steps for every
//! one of the up to 4,000 duplicates a SACK can list).

use std::collections::VecDeque;

use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;

#[derive(Debug, Clone)]
enum TsnEntries<V> {
  One(u64, V),
  Many(VecDeque<(u64, V)>),
}

impl<V: Copy> TsnEntries<V> {
  fn push_back(&mut self, seq: u64, value: V) {
    match self {
      TsnEntries::One(first_seq, first_val) => {
        let mut q = VecDeque::with_capacity(2);
        q.push_back((*first_seq, *first_val));
        q.push_back((seq, value));
        *self = TsnEntries::Many(q);
      }
      TsnEntries::Many(q) => q.push_back((seq, value)),
    }
  }

  /// Pops the oldest entry, returning `(entry, is_now_empty)`.
  fn pop_front(&mut self) -> ((u64, V), bool) {
    match self {
      TsnEntries::One(seq, val) => ((*seq, *val), true),
      TsnEntries::Many(q) => {
        let item = q.pop_front().expect("TsnEntries::Many is never empty");
        let empty = q.is_empty();
        (item, empty)
      }
    }
  }
}

/// General-purpose backing store used when TSNs arrive non-consecutively, repeat, or an
/// interior entry is taken out via [`RecentTsns::take`].
#[derive(Debug, Clone)]
struct RecentTsnsGeneral<V, const CAP: usize> {
  order: VecDeque<(u32, u64)>,
  /// Direct-mapped fast ring (allocated lazily when `CAP.is_power_of_two()`) storing unique
  /// entries at `(tsn as usize) & (CAP - 1)` with O(1) array indexing and zero hashing.
  ring: Vec<Option<(u32, u64, V)>>,
  /// Overflow map used only when two live entries collide on the same ring slot (e.g.
  /// duplicate TSNs or non-power-of-two CAP).
  live: FxHashMap<u32, TsnEntries<V>>,
  dead: FxHashSet<u64>,
  next: u64,
  len: usize,
}

impl<V: Copy, const CAP: usize> RecentTsnsGeneral<V, CAP> {
  fn new() -> Self {
    Self {
      order: VecDeque::new(),
      ring: Vec::new(),
      live: FxHashMap::default(),
      dead: FxHashSet::default(),
      next: 0,
      len: 0,
    }
  }

  fn shrink_idle(&mut self) {
    if self.dead.is_empty() && self.dead.capacity() > 0 {
      self.dead = FxHashSet::default();
    }
    if self.live.is_empty() && self.live.capacity() > 0 {
      self.live = FxHashMap::default();
    }
    if self.order.capacity() > self.order.len() {
      self.order.shrink_to_fit();
    }
  }

  fn push(&mut self, tsn: u32, value: V) {
    if self.len >= CAP {
      self.evict_oldest();
    }
    let seq = self.next;
    self.next += 1;
    self.order.push_back((tsn, seq));
    if CAP.is_power_of_two() {
      if self.ring.is_empty() {
        self.ring = vec![None; CAP.min(2)];
      }
      let mut slot = (tsn as usize) & (self.ring.len() - 1);
      if let Some((r_tsn, _, _)) = self.ring[slot]
        && r_tsn != tsn
        && self.ring.len() < CAP
      {
        let new_len = (self.ring.len() * 2).min(CAP);
        let new_mask = new_len - 1;
        let mut grown = vec![None; new_len];
        for entry in self.ring.drain(..).flatten() {
          grown[(entry.0 as usize) & new_mask] = Some(entry);
        }
        self.ring = grown;
        slot = (tsn as usize) & new_mask;
      }
      if self.ring[slot].is_none()
        && (self.live.is_empty() || !self.live.contains_key(&tsn))
      {
        self.ring[slot] = Some((tsn, seq, value));
      } else {
        match self.live.get_mut(&tsn) {
          Some(entries) => entries.push_back(seq, value),
          None => {
            self.live.insert(tsn, TsnEntries::One(seq, value));
          }
        }
      }
    } else {
      match self.live.get_mut(&tsn) {
        Some(entries) => entries.push_back(seq, value),
        None => {
          self.live.insert(tsn, TsnEntries::One(seq, value));
        }
      }
    }
    self.len += 1;
    if self.order.len() > 2 * CAP + 16 {
      // Entries taken out stay in `order` until they reach its front; compact.
      let dead = std::mem::take(&mut self.dead);
      self.order.retain(|(_, seq)| !dead.contains(seq));
    }
  }

  fn evict_oldest(&mut self) {
    while let Some((tsn, seq)) = self.order.pop_front() {
      if !self.dead.is_empty() && self.dead.remove(&seq) {
        continue;
      }
      if !self.ring.is_empty() {
        let slot = (tsn as usize) & (self.ring.len() - 1);
        if let Some((r_tsn, r_seq, _)) = self.ring[slot]
          && r_tsn == tsn
          && r_seq == seq
        {
          self.ring[slot] = None;
          self.len -= 1;
          return;
        }
      }
      let remove = if let Some(entries) = self.live.get_mut(&tsn) {
        let (_, empty) = entries.pop_front();
        empty
      } else {
        false
      };
      if remove {
        self.live.remove(&tsn);
      }
      self.len -= 1;
      return;
    }
  }

  #[inline]
  fn take(&mut self, tsn: u32) -> Option<V> {
    if self.len == 0 {
      return None;
    }
    if !self.ring.is_empty() {
      let slot = (tsn as usize) & (self.ring.len() - 1);
      if let Some((r_tsn, r_seq, r_val)) = self.ring[slot]
        && r_tsn == tsn
      {
        // The ring always holds an entry pushed earlier than any `live` overflow entry
        // for the same `tsn` (since `push` only inserts into `ring` when `live` has none
        // for `tsn`), EXCEPT if a previous `take` emptied `ring[slot]` while `live` still
        // had entries (prevented because `push` checks `!self.live.contains_key(&tsn)`).
        self.ring[slot] = None;
        self.dead.insert(r_seq);
        self.len -= 1;
        return Some(r_val);
      }
    }
    if self.live.is_empty() {
      return None;
    }
    let ((seq, value), empty) = self.live.get_mut(&tsn)?.pop_front();
    if empty {
      self.live.remove(&tsn);
    }
    self.dead.insert(seq);
    self.len -= 1;
    Some(value)
  }
}

#[derive(Debug, Clone)]
enum RecentTsnsInner<V, const CAP: usize> {
  /// Fast path for strictly consecutive TSNs (`[head_tsn, head_tsn + len)`): compact
  /// power-of-two ring of values (`4 * CAP` bytes vs `40 * CAP` bytes for `order + ring`)
  /// with O(1) push+evict in a single store and no separate `order` queue.
  Seq {
    head_tsn: u32,
    len: u32,
    values: Vec<V>,
  },
  /// Boxed fallback for non-consecutive TSNs, duplicates, or interior removals.
  General(Box<RecentTsnsGeneral<V, CAP>>),
}

/// A FIFO of `(tsn, value)` holding at most `cap` entries (the oldest goes when a new one comes
/// with it full), from which the oldest entry of a TSN is taken out by TSN. A TSN may be in it
/// more than once. What a `VecDeque` with `iter().position()` and `remove()` gave, without the
/// pass.
#[derive(Debug, Clone)]
pub(crate) struct RecentTsns<V, const CAP: usize> {
  inner: RecentTsnsInner<V, CAP>,
}

impl<V: Copy, const CAP: usize> RecentTsns<V, CAP> {
  pub(crate) fn new() -> Self {
    RecentTsns {
      inner: RecentTsnsInner::Seq {
        head_tsn: 0,
        len: 0,
        values: Vec::new(),
      },
    }
  }

  #[inline]
  pub(crate) fn len(&self) -> usize {
    match &self.inner {
      RecentTsnsInner::Seq { len, .. } => *len as usize,
      RecentTsnsInner::General(g) => g.len,
    }
  }

  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }

  pub(crate) fn shrink_idle(&mut self) {
    match &mut self.inner {
      RecentTsnsInner::Seq { len, values, .. } => {
        if *len == 0 && values.capacity() > 0 {
          *values = Vec::new();
        }
      }
      RecentTsnsInner::General(g) => {
        if g.len == 0 {
          self.inner = RecentTsnsInner::Seq {
            head_tsn: 0,
            len: 0,
            values: Vec::new(),
          };
        } else {
          g.shrink_idle();
        }
      }
    }
  }

  #[cold]
  fn promote_to_general(&mut self) -> &mut RecentTsnsGeneral<V, CAP> {
    if let RecentTsnsInner::Seq {
      head_tsn,
      len,
      values,
    } = &mut self.inner
    {
      let mut g = Box::new(RecentTsnsGeneral::new());
      if *len > 0 {
        let mask = values.len() - 1;
        let head = *head_tsn;
        for i in 0..*len {
          let t = head.wrapping_add(i);
          g.push(t, values[(t as usize) & mask]);
        }
      }
      self.inner = RecentTsnsInner::General(g);
    }
    match &mut self.inner {
      RecentTsnsInner::General(g) => g,
      RecentTsnsInner::Seq { .. } => unreachable!(),
    }
  }

  /// Remembers `tsn`, dropping the oldest entry first when full.
  #[inline]
  pub(crate) fn push(&mut self, tsn: u32, value: V) {
    if CAP == 0 {
      return;
    }
    match &mut self.inner {
      RecentTsnsInner::Seq {
        head_tsn,
        len,
        values,
      } => {
        if !CAP.is_power_of_two() || CAP > u32::MAX as usize {
          self.promote_to_general().push(tsn, value);
          return;
        }
        let cur_len = *len;
        if cur_len == 0 {
          if values.is_empty() {
            *values = vec![value; CAP.min(2)];
          }
          let mask = values.len() - 1;
          values[(tsn as usize) & mask] = value;
          *head_tsn = tsn;
          *len = 1;
          return;
        }
        if tsn == head_tsn.wrapping_add(cur_len) {
          if cur_len as usize == CAP {
            // Full sequential ring: since CAP is a power of two, `tsn & (CAP - 1)`
            // is the exact slot of `head_tsn`, so one write evicts the oldest
            // entry and stores the new one simultaneously.
            values[(tsn as usize) & (CAP - 1)] = value;
            *head_tsn = head_tsn.wrapping_add(1);
            return;
          }
          if cur_len as usize == values.len() {
            let old_mask = values.len() - 1;
            let new_len = (values.len() * 2).min(CAP);
            let new_mask = new_len - 1;
            let mut grown = vec![value; new_len];
            let head = *head_tsn;
            for i in 0..cur_len {
              let t = head.wrapping_add(i);
              grown[(t as usize) & new_mask] = values[(t as usize) & old_mask];
            }
            *values = grown;
          }
          let mask = values.len() - 1;
          values[(tsn as usize) & mask] = value;
          *len = cur_len + 1;
          return;
        }
        self.promote_to_general().push(tsn, value);
      }
      RecentTsnsInner::General(g) => g.push(tsn, value),
    }
  }

  /// Takes out the oldest entry of `tsn`, if one is held, and gives its value.
  #[inline]
  pub(crate) fn take(&mut self, tsn: u32) -> Option<V> {
    match &mut self.inner {
      RecentTsnsInner::Seq {
        head_tsn,
        len,
        values,
      } => {
        let cur_len = *len;
        if cur_len == 0 {
          return None;
        }
        let offset = tsn.wrapping_sub(*head_tsn);
        if offset >= cur_len {
          return None;
        }
        let mask = values.len() - 1;
        if offset == 0 {
          let val = values[(*head_tsn as usize) & mask];
          *head_tsn = head_tsn.wrapping_add(1);
          *len = cur_len - 1;
          return Some(val);
        }
        if offset + 1 == cur_len {
          let val = values[(tsn as usize) & mask];
          *len = cur_len - 1;
          return Some(val);
        }
        self.promote_to_general().take(tsn)
      }
      RecentTsnsInner::General(g) => g.take(tsn),
    }
  }
}

impl<V: Copy, const CAP: usize> Default for RecentTsns<V, CAP> {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Against a `VecDeque` used as the code used it (push with the oldest dropped at the cap,
  /// take the first occurrence by `position` and `remove`), through random pushes of TSNs that
  /// repeat and takes.
  #[test]
  fn answers_as_the_deque_with_a_pass_did() {
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = |bound: u64| {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed % bound
    };
    let cap = 16;
    let mut fast: RecentTsns<u32, 16> = RecentTsns::new();
    let mut plain: VecDeque<(u32, u32)> = VecDeque::new();
    for step in 0..50_000u32 {
      let tsn = next(40) as u32;
      if next(2) == 0 {
        if plain.len() >= cap {
          plain.pop_front();
        }
        plain.push_back((tsn, step));
        fast.push(tsn, step);
      } else {
        let expected = plain
          .iter()
          .position(|(t, _)| *t == tsn)
          .and_then(|at| plain.remove(at))
          .map(|(_, v)| v);
        assert_eq!(expected, fast.take(tsn), "step {step}");
      }
      assert_eq!(plain.len(), fast.len(), "step {step}");
    }
  }
}
