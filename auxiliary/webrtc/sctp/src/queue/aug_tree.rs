//! An ordered map from `u64` keys to a weight and a value, in which every subtree knows how many
//! entries it holds, the sum of their weights and the least of their values: the reassembly
//! queue's sums of bytes over a range of fragments and its "first message after this one whose
//! lowest TSN is below that one", each in O(log n), however a peer orders what it sends
//! (perf-1). A treap: each entry gets a random priority from a per-process random hasher, so its
//! shape does not follow the order keys are put in.

use std::hash::BuildHasher;
use std::hash::RandomState;

#[cfg(test)]
thread_local! {
    /// Nodes entered by the trees' operations on this thread; see [`visits`].
    static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts one node entered: what the cost tests bound per fragment.
fn visit() {
  #[cfg(test)]
  VISITS.with(|v| v.set(v.get() + 1));
}

/// Nodes entered so far on this thread by every tree's insertions, removals, splits, joins and
/// lookups. An insertion enters about the depth of the tree (2 ln n expected); replacing it by a
/// removal and a split and two joins entered about four times as many (the treap as e48f3c76
/// put it in).
#[cfg(test)]
pub(crate) fn visits() -> usize {
  VISITS.with(|v| v.get())
}

#[derive(Debug, Clone)]
struct Node {
  key: u64,
  weight: u64,
  value: u64,
  priority: u64,
  left: Option<usize>,
  right: Option<usize>,
  count: usize,
  sum: u64,
  min: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct AugTree {
  nodes: Vec<Node>,
  free: Vec<usize>,
  root: Option<usize>,
  hasher: RandomState,
  drawn: u64,
}

impl Default for AugTree {
  fn default() -> Self {
    AugTree {
      nodes: Vec::new(),
      free: Vec::new(),
      root: None,
      hasher: RandomState::new(),
      drawn: 0,
    }
  }
}

impl AugTree {
  pub(crate) fn len(&self) -> usize {
    self.root.map_or(0, |r| self.nodes[r].count)
  }

  pub(crate) fn clear(&mut self) {
    self.nodes.clear();
    self.free.clear();
    self.root = None;
  }

  fn count(&self, n: Option<usize>) -> usize {
    n.map_or(0, |n| self.nodes[n].count)
  }

  fn sum(&self, n: Option<usize>) -> u64 {
    n.map_or(0, |n| self.nodes[n].sum)
  }

  fn min(&self, n: Option<usize>) -> u64 {
    n.map_or(u64::MAX, |n| self.nodes[n].min)
  }

  fn update(&mut self, n: usize) {
    let (l, r) = (self.nodes[n].left, self.nodes[n].right);
    let count = 1 + self.count(l) + self.count(r);
    let sum = self.nodes[n].weight + self.sum(l) + self.sum(r);
    let min = self.nodes[n].value.min(self.min(l)).min(self.min(r));
    let node = &mut self.nodes[n];
    node.count = count;
    node.sum = sum;
    node.min = min;
  }

  /// Splits `n` into the keys below `key` and those at or above it.
  fn split(
    &mut self,
    n: Option<usize>,
    key: u64,
  ) -> (Option<usize>, Option<usize>) {
    let Some(n) = n else {
      return (None, None);
    };
    visit();
    if self.nodes[n].key < key {
      let (l, r) = self.split(self.nodes[n].right, key);
      self.nodes[n].right = l;
      self.update(n);
      (Some(n), r)
    } else {
      let (l, r) = self.split(self.nodes[n].left, key);
      self.nodes[n].left = r;
      self.update(n);
      (l, Some(n))
    }
  }

  /// Joins `a` and `b`, every key of `a` below every key of `b`.
  fn merge(&mut self, a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
      (None, b) => b,
      (a, None) => a,
      (Some(a), Some(b)) => {
        visit();
        if self.nodes[a].priority > self.nodes[b].priority {
          let right = self.merge(self.nodes[a].right, Some(b));
          self.nodes[a].right = right;
          self.update(a);
          Some(a)
        } else {
          let left = self.merge(Some(a), self.nodes[b].left);
          self.nodes[b].left = left;
          self.update(b);
          Some(b)
        }
      }
    }
  }

  /// Sets `key`'s weight and value (inserting it, or replacing what it had).
  pub(crate) fn insert(&mut self, key: u64, weight: u64, value: u64) {
    if !self.set_held(self.root, key, weight, value) {
      self.insert_new(key, weight, value);
    }
  }

  /// Puts in `key`, which is not held: one descent to where its priority places it and a
  /// split of what lies below there (perf-1 regression fix: a removal first, then a split and
  /// two joins over the whole tree, entered about four times as many nodes per fragment).
  pub(crate) fn insert_new(&mut self, key: u64, weight: u64, value: u64) {
    self.drawn += 1;
    let priority = self.hasher.hash_one(self.drawn);
    let node = Node {
      key,
      weight,
      value,
      priority,
      left: None,
      right: None,
      count: 1,
      sum: weight,
      min: value,
    };
    let n = match self.free.pop() {
      Some(n) => {
        self.nodes[n] = node;
        n
      }
      None => {
        self.nodes.push(node);
        self.nodes.len() - 1
      }
    };
    self.root = Some(self.insert_node(self.root, n));
  }

  /// Puts node `n` (not linked) into the subtree `t`; the subtree's new root.
  fn insert_node(&mut self, t: Option<usize>, n: usize) -> usize {
    let Some(t) = t else {
      return n;
    };
    visit();
    if self.nodes[n].priority > self.nodes[t].priority {
      let (l, r) = self.split(Some(t), self.nodes[n].key);
      self.nodes[n].left = l;
      self.nodes[n].right = r;
      self.update(n);
      return n;
    }
    if self.nodes[n].key < self.nodes[t].key {
      let l = self.insert_node(self.nodes[t].left, n);
      self.nodes[t].left = Some(l);
    } else {
      let r = self.insert_node(self.nodes[t].right, n);
      self.nodes[t].right = Some(r);
    }
    self.update(t);
    t
  }

  /// Sets the weight and value of `key` if the subtree `t` holds it, the sums on the way
  /// redone; whether it held it.
  fn set_held(
    &mut self,
    t: Option<usize>,
    key: u64,
    weight: u64,
    value: u64,
  ) -> bool {
    let Some(t) = t else {
      return false;
    };
    visit();
    let (l, r) = (self.nodes[t].left, self.nodes[t].right);
    let held = match key.cmp(&self.nodes[t].key) {
      std::cmp::Ordering::Equal => {
        self.nodes[t].weight = weight;
        self.nodes[t].value = value;
        true
      }
      std::cmp::Ordering::Less => self.set_held(l, key, weight, value),
      std::cmp::Ordering::Greater => self.set_held(r, key, weight, value),
    };
    if held {
      self.update(t);
    }
    held
  }

  /// Takes `key` out; whether it was there.
  pub(crate) fn remove(&mut self, key: u64) -> bool {
    let (root, found) = self.remove_node(self.root, key);
    self.root = root;
    found
  }

  /// Takes `key` out of the subtree `t` (its children joined in its place); the subtree's
  /// new root and whether `key` was there.
  fn remove_node(
    &mut self,
    t: Option<usize>,
    key: u64,
  ) -> (Option<usize>, bool) {
    let Some(t) = t else {
      return (None, false);
    };
    visit();
    let (l, r) = (self.nodes[t].left, self.nodes[t].right);
    match key.cmp(&self.nodes[t].key) {
      std::cmp::Ordering::Equal => {
        self.free.push(t);
        (self.merge(l, r), true)
      }
      std::cmp::Ordering::Less => {
        let (l, found) = self.remove_node(l, key);
        self.nodes[t].left = l;
        if found {
          self.update(t);
        }
        (Some(t), found)
      }
      std::cmp::Ordering::Greater => {
        let (r, found) = self.remove_node(r, key);
        self.nodes[t].right = r;
        if found {
          self.update(t);
        }
        (Some(t), found)
      }
    }
  }

  /// How many keys lie below `key`, and the sum of their weights.
  fn below(&self, key: u64) -> (usize, u64) {
    let (mut count, mut sum) = (0, 0);
    let mut n = self.root;
    while let Some(i) = n {
      visit();
      let node = &self.nodes[i];
      if node.key < key {
        count += 1 + self.count(node.left);
        sum += node.weight + self.sum(node.left);
        n = node.right;
      } else {
        n = node.left;
      }
    }
    (count, sum)
  }

  /// How many keys lie in `low..=high`, and the sum of their weights.
  pub(crate) fn range(&self, low: u64, high: u64) -> (usize, u64) {
    if high < low {
      return (0, 0);
    }
    let (c1, s1) = self.below(low);
    let (c2, s2) = match high.checked_add(1) {
      Some(next) => self.below(next),
      None => (self.len(), self.sum(self.root)),
    };
    (c2 - c1, s2 - s1)
  }

  /// The least key above `key` whose value is below `limit`.
  pub(crate) fn first_after_below(
    &mut self,
    key: u64,
    limit: u64,
  ) -> Option<u64> {
    let next = key.checked_add(1)?;
    let (l, r) = self.split(self.root, next);
    let mut found = None;
    let mut n = r;
    while let Some(i) = n {
      visit();
      if self.min(Some(i)) >= limit {
        break;
      }
      let node = &self.nodes[i];
      if self.min(node.left) < limit {
        n = node.left;
      } else if node.value < limit {
        found = Some(node.key);
        break;
      } else {
        n = node.right;
      }
    }
    self.root = self.merge(l, r);
    found
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use super::*;

  /// Against a plain map, through random inserts, replacements and removals: the counts and
  /// sums of ranges, the first key past another with a value below a limit, and the subtree
  /// sums and least values (checked at every node after every step).
  #[test]
  fn answers_as_a_plain_map_does() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u64| {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed % bound
    };
    let mut tree = AugTree::default();
    let mut plain: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for step in 0..20_000 {
      let key = next(200);
      if next(3) == 0 {
        assert_eq!(
          plain.remove(&key).is_some(),
          tree.remove(key),
          "step {step}"
        );
      } else {
        let (weight, value) = (next(10), next(1000));
        // A key not held goes in through either entry point.
        if !plain.contains_key(&key) && next(2) == 0 {
          tree.insert_new(key, weight, value);
        } else {
          tree.insert(key, weight, value);
        }
        plain.insert(key, (weight, value));
      }
      assert_eq!(plain.len(), tree.len());
      check_sums(&tree, tree.root);
      let (low, high) = (next(220), next(220));
      let expected = plain
        .range(low..=high.max(low))
        .fold((0, 0), |(c, s), (_, (w, _))| (c + 1, s + w));
      let got = if high < low {
        (0, 0)
      } else {
        tree.range(low, high)
      };
      assert_eq!(
        if high < low { (0, 0) } else { expected },
        got,
        "step {step}"
      );
      let limit = next(1000);
      let expected = plain
        .range(low.saturating_add(1)..)
        .find(|(_, (_, v))| *v < limit)
        .map(|(k, _)| *k);
      assert_eq!(expected, tree.first_after_below(low, limit), "step {step}");
    }
  }

  /// Every node's count, sum and least value are those of its subtree, its keys in order,
  /// and its priority at least its children's (a treap). Returns the count, sum and least
  /// value, and the lowest and highest key.
  fn check_sums(
    t: &AugTree,
    n: Option<usize>,
  ) -> (usize, u64, u64, Option<(u64, u64)>) {
    let Some(i) = n else {
      return (0, 0, u64::MAX, None);
    };
    let node = &t.nodes[i];
    let (lc, ls, lm, lk) = check_sums(t, node.left);
    let (rc, rs, rm, rk) = check_sums(t, node.right);
    for child in [node.left, node.right].into_iter().flatten() {
      assert!(t.nodes[child].priority <= node.priority, "heap order");
    }
    if let Some((_, high)) = lk {
      assert!(high < node.key, "keys in order");
    }
    if let Some((low, _)) = rk {
      assert!(low > node.key, "keys in order");
    }
    assert_eq!(node.count, 1 + lc + rc);
    assert_eq!(node.sum, node.weight + ls + rs);
    assert_eq!(node.min, node.value.min(lm).min(rm));
    let low = lk.map_or(node.key, |(low, _)| low);
    let high = rk.map_or(node.key, |(_, high)| high);
    (node.count, node.sum, node.min, Some((low, high)))
  }

  /// Keys put in increasing order (as a peer chooses) leave the tree shallow.
  #[test]
  fn keys_in_order_leave_it_shallow() {
    let mut tree = AugTree::default();
    for key in 0..100_000u64 {
      tree.insert(key, 1, key);
    }
    fn depth(t: &AugTree, n: Option<usize>) -> usize {
      n.map_or(0, |n| {
        1 + depth(t, t.nodes[n].left).max(depth(t, t.nodes[n].right))
      })
    }
    let d = depth(&tree, tree.root);
    assert!(d < 60, "depth {d} for 100,000 keys");
    assert_eq!((100_000, 100_000), tree.range(0, u64::MAX));
  }
}
