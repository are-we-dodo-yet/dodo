//! DATA held for a reset that is not performed yet (RFC 6525 5.2.2 E2), by stream and TSN
//! (perf-1). Each time a peer's reset was performed, every held chunk was sorted and checked
//! against every stored request, whether or not anything could be released: a peer holding
//! data back behind one request and sending other requests that are performed at once (each
//! a small RE-CONFIG chunk) made each cost a pass over all it held. Now a stream's held
//! chunks are ordered by TSN, the TSNs a stream may release are one arc of the TSN circle (the
//! TSNs no request covering the stream holds: [`TsnArc::released_by`]), and a release looks
//! only at the streams whose requests changed, taking out the chunks in the arc.
//!
//! When the arc of the every-stream requests widens (one of them is performed later), the
//! chunks it may release lie in the TSNs it gained, and of each stream only those that no
//! request naming the stream holds. Each stream keeps, of those chunks still outside the
//! arc, the first after the arc's end and the last before its start (its `reps`); the
//! widening looks up the reps in the TSNs gained, so it visits only streams it releases a
//! chunk of (perf-1: every stream holding held DATA was visited, with every stored request).

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use rustc_hash::FxHashMap;

use crate::association::stream::StreamId;
use crate::chunk::chunk_payload_data::ChunkPayloadData;

/// The number of TSNs.
const CIRCLE: u64 = 1 << 32;

/// A set of consecutive TSNs on the circle of 32-bit serial numbers: `len` TSNs from `start`
/// upwards, wrapping past `u32::MAX`; `len` is at most 2^32 (every TSN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TsnArc {
  start: u32,
  len: u64,
}

impl TsnArc {
  /// Every TSN.
  pub(crate) const ALL: TsnArc = TsnArc {
    start: 0,
    len: CIRCLE,
  };

  /// The TSNs a request with Sender's Last Assigned TSN `slt` does not hold: those `t` with
  /// `!sna32gt(t, slt)`. `sna32gt(t, slt)` is `t - slt` (mod 2^32) in 1..=2^31, so these
  /// are the 2^31 TSNs from `slt + 2^31 + 1` up to `slt`.
  pub(crate) fn released_by(slt: u32) -> TsnArc {
    TsnArc {
      start: slt.wrapping_add((1 << 31) + 1),
      len: 1 << 31,
    }
  }

  pub(crate) fn is_empty(self) -> bool {
    self.len == 0
  }

  #[cfg(test)]
  fn contains(self, tsn: u32) -> bool {
    u64::from(tsn.wrapping_sub(self.start)) < self.len
  }

  /// The TSNs not in the arc.
  fn complement(self) -> TsnArc {
    TsnArc {
      start: self.start.wrapping_add(self.len as u32),
      len: CIRCLE - self.len,
    }
  }

  /// The TSNs in both arcs, of any lengths: at most two arcs, in the order they come in
  /// going round from `self`'s start.
  fn meet(self, other: TsnArc) -> Vec<TsnArc> {
    if self.len == 0 || other.len == 0 {
      return vec![];
    }
    // Offsets from `self.start`: `self` is [0, self.len), `other` [d, d + other.len)
    // taken round the circle, which is at most two intervals below CIRCLE.
    let d = u64::from(other.start.wrapping_sub(self.start));
    let end = d + other.len;
    let mut parts = vec![];
    if end > CIRCLE {
      parts.push((0, end - CIRCLE));
    }
    parts.push((d, end.min(CIRCLE)));
    parts
      .into_iter()
      .filter_map(|(low, high)| {
        let high = high.min(self.len);
        (low < high).then(|| TsnArc {
          start: self.start.wrapping_add(low as u32),
          len: high - low,
        })
      })
      .collect()
  }

  /// The TSNs `self` has and `narrower` has not, `narrower` within `self`, at most two
  /// arcs. Every TSN when `narrower` is empty.
  pub(crate) fn gained_over(self, narrower: TsnArc) -> Vec<TsnArc> {
    if narrower.len == 0 {
      return vec![self];
    }
    narrower.complement().meet(self)
  }

  /// The TSNs in both. Two arcs of at most 2^31 TSNs (or one of them every TSN) meet in
  /// one arc at most.
  pub(crate) fn intersect(self, other: TsnArc) -> TsnArc {
    if self.len == CIRCLE {
      return other;
    }
    if other.len == CIRCLE {
      return self;
    }
    let d = u64::from(other.start.wrapping_sub(self.start));
    if d < self.len {
      return TsnArc {
        start: other.start,
        len: (self.len - d).min(other.len),
      };
    }
    let d = u64::from(self.start.wrapping_sub(other.start));
    if d < other.len {
      return TsnArc {
        start: self.start,
        len: (other.len - d).min(self.len),
      };
    }
    TsnArc { start: 0, len: 0 }
  }

  /// The arc as at most two ranges of raw TSNs, lowest first.
  fn ranges(self) -> Vec<(u32, u32)> {
    if self.len == 0 {
      return vec![];
    }
    let end = u64::from(self.start) + self.len - 1;
    if end < CIRCLE {
      vec![(self.start, end as u32)]
    } else {
      vec![(self.start, u32::MAX), (0, (end - CIRCLE) as u32)]
    }
  }
}

/// The first chunk of `held` in `arc`, going round from the arc's start.
fn first_in(
  held: &BTreeMap<(u32, u64), ChunkPayloadData>,
  arc: TsnArc,
) -> Option<u32> {
  arc.ranges().into_iter().find_map(|(low, high)| {
    held
      .range((low, 0)..=(high, u64::MAX))
      .next()
      .map(|(&(tsn, _), _)| tsn)
  })
}

/// The last chunk of `held` in `arc`, going round from the arc's start.
fn last_in(
  held: &BTreeMap<(u32, u64), ChunkPayloadData>,
  arc: TsnArc,
) -> Option<u32> {
  arc.ranges().into_iter().rev().find_map(|(low, high)| {
    held
      .range((low, 0)..=(high, u64::MAX))
      .next_back()
      .map(|(&(tsn, _), _)| tsn)
  })
}

/// The held DATA chunks, per stream, keyed by (TSN, arrival), lazily boxed so associations
/// with no deferred RFC 6525 stream resets pay 8 bytes instead of ~136 bytes.
#[derive(Debug, Default)]
pub(crate) struct HeldResetData {
  inner: Option<Box<HeldResetDataInner>>,
}

#[derive(Debug, Default)]
struct HeldResetDataInner {
  by_stream: FxHashMap<StreamId, BTreeMap<(u32, u64), ChunkPayloadData>>,
  /// Of each stream, among its chunks that no request naming it holds (in its named arc)
  /// and that the every-stream arc does not release, the first after the every-stream
  /// arc's end and the last before its start (the same chunk when there is one). See
  /// [`HeldResetData::set_reps`].
  reps: FxHashMap<StreamId, (u32, u32)>,
  /// The reps, by TSN.
  rep_index: BTreeSet<(u32, StreamId)>,
  next: u64,
  len: usize,
}

impl HeldResetData {
  pub(crate) fn is_empty(&self) -> bool {
    self.inner.as_deref().is_none_or(|i| i.len == 0)
  }

  pub(crate) fn len(&self) -> usize {
    self.inner.as_deref().map_or(0, |i| i.len)
  }

  pub(crate) fn push(&mut self, d: ChunkPayloadData) {
    let inner = self.inner.get_or_insert_with(Default::default);
    let seq = inner.next;
    inner.next += 1;
    inner.len += 1;
    inner
      .by_stream
      .entry(d.stream_identifier)
      .or_default()
      .insert((d.tsn, seq), d);
  }

  /// The streams holding a chunk.
  pub(crate) fn streams(&self) -> Vec<StreamId> {
    self
      .inner
      .as_deref()
      .map(|i| i.by_stream.keys().copied().collect())
      .unwrap_or_default()
  }

  /// The number of streams holding a chunk.
  pub(crate) fn stream_count(&self) -> usize {
    self.inner.as_deref().map_or(0, |i| i.by_stream.len())
  }

  pub(crate) fn holds_stream(&self, stream: StreamId) -> bool {
    self
      .inner
      .as_deref()
      .is_some_and(|i| i.by_stream.contains_key(&stream))
  }

  /// Brings the reps of `stream` up to date: `every` is the arc the every-stream requests
  /// leave released (neither empty nor every TSN for a stream to have reps), `named` the
  /// arc the requests naming the stream leave released. The chunks a widening of `every`
  /// can release are those in `named` outside `every`; a widening adds TSNs at the arc's
  /// ends, so the first of them it reaches is the one after the end, or the one before the
  /// start. Called after every change of the stream's chunks or of `named`, and after a
  /// widening for each stream it released chunks of; narrowing `every` changes no rep,
  /// since the chunks it gives up were released (none of them is held).
  pub(crate) fn set_reps(
    &mut self,
    stream: StreamId,
    every: TsnArc,
    named: TsnArc,
  ) {
    let Some(inner) = self.inner.as_deref_mut() else {
      return;
    };
    if let Some((first, last)) = inner.reps.remove(&stream) {
      inner.rep_index.remove(&(first, stream));
      inner.rep_index.remove(&(last, stream));
    }
    if every.len == 0 || every.len == CIRCLE {
      return;
    }
    let Some(held) = inner.by_stream.get(&stream) else {
      return;
    };
    let parts = every.complement().meet(named);
    let first = parts.iter().find_map(|arc| first_in(held, *arc));
    let last = parts.iter().rev().find_map(|arc| last_in(held, *arc));
    if let (Some(first), Some(last)) = (first, last) {
      inner.reps.insert(stream, (first, last));
      inner.rep_index.insert((first, stream));
      inner.rep_index.insert((last, stream));
    }
  }

  /// The streams with a rep in one of `arcs`; `visit` is called once per range looked up
  /// and once per rep found.
  pub(crate) fn streams_with_reps_in(
    &self,
    arcs: &[TsnArc],
    mut visit: impl FnMut(),
  ) -> Vec<StreamId> {
    let Some(inner) = self.inner.as_deref() else {
      return vec![];
    };
    let mut found = vec![];
    let mut seen = rustc_hash::FxHashSet::default();
    for arc in arcs {
      for (low, high) in arc.ranges() {
        visit();
        for &(_, stream) in
          inner.rep_index.range((low, 0)..=(high, StreamId::MAX))
        {
          visit();
          if seen.insert(stream) {
            found.push(stream);
          }
        }
      }
    }
    found
  }

  /// Whether `stream` holds a chunk in `arc`.
  #[cfg(test)]
  pub(crate) fn holds_in(&self, stream: StreamId, arc: TsnArc) -> bool {
    self.inner.as_deref().is_some_and(|i| {
      i.by_stream
        .get(&stream)
        .is_some_and(|held| first_in(held, arc).is_some())
    })
  }

  /// Takes out every chunk (in no particular order).
  pub(crate) fn take_all(&mut self) -> Vec<ChunkPayloadData> {
    let Some(inner) = self.inner.take() else {
      return vec![];
    };
    inner
      .by_stream
      .into_values()
      .flat_map(BTreeMap::into_values)
      .collect()
  }

  /// Takes out the chunks of `stream` whose TSN is in `arc`; `visit` is called once per
  /// range looked up and once per chunk taken.
  pub(crate) fn take_in(
    &mut self,
    stream: StreamId,
    arc: TsnArc,
    mut visit: impl FnMut(),
  ) -> Vec<ChunkPayloadData> {
    let Some(inner) = self.inner.as_deref_mut() else {
      return vec![];
    };
    let Some(held) = inner.by_stream.get_mut(&stream) else {
      return vec![];
    };
    let mut taken = vec![];
    for (low, high) in arc.ranges() {
      visit();
      let keys: Vec<(u32, u64)> = held
        .range((low, 0)..=(high, u64::MAX))
        .map(|(&key, _)| key)
        .collect();
      for key in keys {
        visit();
        if let Some(d) = held.remove(&key) {
          taken.push(d);
        }
      }
    }
    if held.is_empty() {
      inner.by_stream.remove(&stream);
    }
    inner.len -= taken.len();
    taken
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::util::sna32gt;

  fn next(seed: &mut u64) -> u32 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed as u32
  }

  /// `released_by(slt)` is exactly the TSNs `sna32gt` does not put after `slt`, and the
  /// intersection of such arcs is exactly the TSNs none of their requests holds; both
  /// checked at the arcs' ends and at random TSNs.
  #[test]
  fn the_arcs_are_what_sna32gt_releases() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for case in 0..2_000 {
      let slts: Vec<u32> = (0..1 + case % 4)
        .map(|i| {
          let x = next(&mut seed);
          // Near one another now and then, so that the arcs overlap in every way.
          if i > 0 && case % 3 == 0 { x % 64 } else { x }
        })
        .collect();
      let arc = slts.iter().fold(TsnArc::ALL, |arc, &slt| {
        arc.intersect(TsnArc::released_by(slt))
      });
      let mut probes: Vec<u32> = (0..64).map(|_| next(&mut seed)).collect();
      for &slt in &slts {
        for delta in
          [0u32, 1, 2, (1 << 31) - 1, 1 << 31, (1 << 31) + 1, u32::MAX]
        {
          probes.push(slt.wrapping_add(delta));
        }
      }
      for tsn in probes {
        let released = slts.iter().all(|&slt| !sna32gt(tsn, slt));
        assert_eq!(
          released,
          arc.contains(tsn),
          "case {case}: {slts:?} at {tsn}"
        );
        let in_ranges = arc
          .ranges()
          .iter()
          .any(|&(low, high)| low <= tsn && tsn <= high);
        assert_eq!(
          released, in_ranges,
          "case {case}: ranges of {arc:?} at {tsn}"
        );
      }
    }
  }

  #[test]
  fn chunks_in_the_arc_are_taken_out_by_stream() {
    let mut held = HeldResetData::default();
    for (tsn, stream) in [(10u32, 1u16), (u32::MAX, 1), (5, 2), (11, 1), (0, 1)]
    {
      held.push(ChunkPayloadData {
        tsn,
        stream_identifier: stream,
        ..Default::default()
      });
    }
    assert_eq!(5, held.len());
    // Up to TSN 10: u32::MAX, 0 and 10 of stream 1.
    let mut taken: Vec<u32> = held
      .take_in(1, TsnArc::released_by(10), || {})
      .iter()
      .map(|d| d.tsn)
      .collect();
    taken.sort_unstable();
    assert_eq!(vec![0, 10, u32::MAX], taken);
    assert_eq!(2, held.len());
    assert!(held.holds_stream(1) && held.holds_stream(2));
    assert_eq!(1, held.take_in(1, TsnArc::ALL, || {}).len());
    assert!(!held.holds_stream(1));
    assert_eq!(1, held.take_all().len());
    assert!(held.is_empty());
  }
}
