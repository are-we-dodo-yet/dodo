use std::collections::VecDeque;
use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;

use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_payload_data::MessageId;
use crate::chunk::chunk_selective_ack::GapAckBlock;
use crate::queue::tsn_ranges::TsnRanges;
use crate::util::*;

/// How far past the cumulative TSN a received DATA chunk may be. A SACK's gap blocks carry
/// 16-bit offsets from the cumulative TSN, so a chunk further ahead cannot be reported (its
/// offset would wrap); such chunks are dropped, as chunks outside the receive window are.
pub(crate) const MAX_RECEIVE_TSN_WINDOW: u32 = u16::MAX as u32;

/// Repeats kept between SACKs, as Chrome's dcSCTP and usrsctp keep.
pub(crate) const MAX_DUPLICATE_TSNS: usize = 20;

/// A fragmented message may have only one retained DATA chunk. Store that TSN
/// inline until another fragment is queued.
#[derive(Debug)]
enum MessageTsns {
  One(u32),
  Fragmented(VecDeque<u32>),
}

impl MessageTsns {
  fn insert(&mut self, tsn: u32) {
    match self {
      Self::One(first) => {
        let pair = if sna32lt(tsn, *first) {
          [tsn, *first]
        } else {
          [*first, tsn]
        };
        *self = Self::Fragmented(VecDeque::from(pair));
      }
      Self::Fragmented(tsns) => {
        if tsns.back().is_none_or(|last| sna32lt(*last, tsn)) {
          tsns.push_back(tsn);
        } else {
          let index = tsns.partition_point(|&item| sna32lt(item, tsn));
          tsns.insert(index, tsn);
        }
      }
    }
  }

  /// Cumulative acknowledgment removes only a prefix of a message's TSNs.
  /// Returns None without mutation if the expected prefix is missing, or
  /// Some(true) when the whole index entry can be removed.
  fn pop(&mut self, tsn: u32) -> Option<bool> {
    match self {
      Self::One(first) if *first == tsn => Some(true),
      Self::Fragmented(tsns) if tsns.front() == Some(&tsn) => {
        tsns.pop_front();
        Some(tsns.is_empty())
      }
      _ => None,
    }
  }

  /// Removes `tsn` wherever it is. Returns whether the entry is left empty.
  fn remove(&mut self, tsn: u32) -> bool {
    match self {
      Self::One(first) => *first == tsn,
      Self::Fragmented(tsns) => {
        if let Some(index) = tsns.iter().position(|&item| item == tsn) {
          tsns.remove(index);
        }
        tsns.is_empty()
      }
    }
  }

  fn to_vec(&self) -> Vec<u32> {
    match self {
      Self::One(tsn) => vec![*tsn],
      Self::Fragmented(tsns) => tsns.iter().copied().collect(),
    }
  }
}

/// What the indexes of a queue of sent chunks ([`SendIndex`]) say of one chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkState {
  outstanding: bool,
  gap_acked: bool,
  abandoned_unacked: bool,
  miss_open: bool,
  fast_candidate: bool,
  retransmit: bool,
  retransmit_bytes: usize,
}

impl ChunkState {
  fn of(c: &ChunkPayloadData) -> Self {
    ChunkState {
      outstanding: c.is_outstanding(),
      gap_acked: c.acknowledged && !c.abandoned(),
      abandoned_unacked: !c.acknowledged && c.abandoned(),
      miss_open: c.is_outstanding() && c.miss_indicator < 3,
      fast_candidate: c.is_fast_retransmit_candidate(),
      retransmit: c.retransmit,
      retransmit_bytes: if c.retransmit { c.user_data.len() } else { 0 },
    }
  }
}

/// The TSNs of a queue of sent chunks by the state of their chunk, so that a SACK and a
/// retransmission find the chunks they act on without a pass over everything in flight
/// (perf-1, Batch C): each a set of runs of TSNs, kept up to date on every change of a chunk
/// (through [`ChunkMut`]).
#[derive(Default, Debug)]
pub(crate) struct SendIndex {
  /// Neither acknowledged nor abandoned.
  outstanding: TsnRanges,
  /// Acknowledged by a Gap Ack Block (above the Cumulative TSN Ack) and not abandoned: what
  /// a SACK may renege on.
  gap_acked: TsnRanges,
  /// Abandoned and not acknowledged.
  abandoned_unacked: TsnRanges,
  /// Outstanding with fewer than three miss indications.
  miss_open: TsnRanges,
  /// [`ChunkPayloadData::is_fast_retransmit_candidate`].
  fast_candidate: TsnRanges,
  /// Marked for retransmission.
  retransmit: TsnRanges,
  retransmit_bytes: usize,
}

/// Whether a chunk in a [`ChunkState`] belongs to one set of a [`SendIndex`].
type Membership = fn(&ChunkState) -> bool;

impl SendIndex {
  fn apply(
    &mut self,
    tsn: u32,
    before: Option<ChunkState>,
    after: Option<ChunkState>,
  ) {
    if before == after {
      return;
    }
    let sets: [(&mut TsnRanges, Membership); 6] = [
      (&mut self.outstanding, |s| s.outstanding),
      (&mut self.gap_acked, |s| s.gap_acked),
      (&mut self.abandoned_unacked, |s| s.abandoned_unacked),
      (&mut self.miss_open, |s| s.miss_open),
      (&mut self.fast_candidate, |s| s.fast_candidate),
      (&mut self.retransmit, |s| s.retransmit),
    ];
    for (set, member) in sets {
      let was = before.as_ref().is_some_and(member);
      let is = after.as_ref().is_some_and(member);
      if was && !is {
        set.remove(tsn);
      } else if is && !was {
        set.insert(tsn);
      }
    }
    self.retransmit_bytes = self.retransmit_bytes
      - before.map_or(0, |s| s.retransmit_bytes)
      + after.map_or(0, |s| s.retransmit_bytes);
  }

  fn shrink_idle(&mut self) {
    self.outstanding.shrink_idle();
    self.gap_acked.shrink_idle();
    self.abandoned_unacked.shrink_idle();
    self.miss_open.shrink_idle();
    self.fast_candidate.shrink_idle();
    self.retransmit.shrink_idle();
  }
}

/// A chunk of the queue to change; the queue's indexes follow the change when this goes.
pub(crate) struct ChunkMut<'a> {
  chunk: &'a mut ChunkPayloadData,
  index: Option<(&'a mut SendIndex, ChunkState)>,
}

impl std::ops::Deref for ChunkMut<'_> {
  type Target = ChunkPayloadData;
  fn deref(&self) -> &ChunkPayloadData {
    self.chunk
  }
}

impl std::ops::DerefMut for ChunkMut<'_> {
  fn deref_mut(&mut self) -> &mut ChunkPayloadData {
    self.chunk
  }
}

impl Drop for ChunkMut<'_> {
  fn drop(&mut self) {
    if let Some((index, before)) = self.index.as_mut() {
      index.apply(
        self.chunk.tsn,
        Some(*before),
        Some(ChunkState::of(self.chunk)),
      );
    }
  }
}

#[derive(Default, Debug)]
pub(crate) struct PayloadQueue {
  // length: usize,
  /// Keyed by TSN; per-chunk lookups on both the send (in-flight) and
  /// receive paths. TSNs are window-bounded, so the faster non-SipHash
  /// hasher is safe.
  chunk_map: FxHashMap<u32, ChunkPayloadData>,
  /// The TSNs held, in serial-number order, as runs of consecutive TSNs: one put in or
  /// taken out anywhere in O(log n), and a SACK's Gap Ack Blocks read from the first runs
  /// (perf-1; a sorted `VecDeque` shifted the TSNs after each one put in, and each SACK
  /// walked every TSN held).
  tsns: TsnRanges,
  dup_tsn: Vec<u32>,
  n_bytes: usize,
  /// The outstanding chunks' size on the wire (header and padding included), which the
  /// congestion control counts (RFC 9260 7.2: "the length of the DATA chunk, including the
  /// padding, SHOULD be used"). `n_bytes` is user data, which rwnd counts (6.2.1).
  n_wire_bytes: usize,
  /// Sent fragments of messages eligible for abandonment. A whole message
  /// uses its candidate TSN directly; only fragmented messages need a group.
  #[allow(clippy::box_collection)]
  message_tsns: Option<Box<FxHashMap<MessageId, MessageTsns>>>,
  /// The chunks by state, for a queue of sent chunks ([`PayloadQueue::for_sending`]).
  /// Boxed and allocated lazily so receive queues and idle associations pay 8 B instead of ~240 B.
  send_index: Option<Box<SendIndex>>,
  /// Whether this queue maintains a [`SendIndex`] when chunks are present.
  indexed: bool,
  #[cfg(test)]
  pub(crate) track_lookups: bool,
  #[cfg(test)]
  pub(crate) lookups: std::cell::Cell<usize>,
}

impl PayloadQueue {
  pub(crate) fn new() -> Self {
    PayloadQueue::default()
  }

  /// A queue of sent chunks (the in-flight queue), with its chunks indexed by state.
  pub(crate) fn for_sending() -> Self {
    PayloadQueue {
      send_index: None,
      indexed: true,
      ..PayloadQueue::default()
    }
  }

  #[inline]
  pub(crate) fn has_gap_acknowledged(&self) -> bool {
    self
      .send_index
      .as_deref()
      .is_some_and(|index| !index.gap_acked.is_empty())
  }

  /// Releases idle capacity when the queue holds no chunks.
  pub(crate) fn shrink_idle(&mut self) {
    if self.chunk_map.is_empty() {
      if self.chunk_map.capacity() > 0 {
        self.chunk_map = FxHashMap::default();
      }
      if self.message_tsns.as_ref().is_some_and(|m| m.is_empty()) {
        self.message_tsns = None;
      }
      if self.dup_tsn.is_empty() && self.dup_tsn.capacity() > 0 {
        self.dup_tsn = Vec::new();
      }
      self.tsns.shrink_idle();
      self.send_index = None;
    }
  }

  fn note(
    &mut self,
    tsn: u32,
    before: Option<ChunkState>,
    after: Option<ChunkState>,
  ) {
    if !self.indexed {
      return;
    }
    if after.is_none() && self.send_index.is_none() {
      return;
    }
    let index = self
      .send_index
      .get_or_insert_with(|| Box::new(SendIndex::default()));
    index.apply(tsn, before, after);
  }

  /// The chunk with `tsn`, to change (the indexes follow).
  fn chunk_mut(&mut self, tsn: u32) -> Option<ChunkMut<'_>> {
    let chunk = self.chunk_map.get_mut(&tsn)?;
    let index = self.send_index.as_deref_mut().map(|index| {
      let before = ChunkState::of(chunk);
      (index, before)
    });
    Some(ChunkMut { chunk, index })
  }

  pub(crate) fn can_push(
    &self,
    p: &ChunkPayloadData,
    cumulative_tsn: u32,
  ) -> bool {
    !(self.chunk_map.contains_key(&p.tsn)
      || sna32lte(p.tsn, cumulative_tsn)
      || p.tsn.wrapping_sub(cumulative_tsn) > MAX_RECEIVE_TSN_WINDOW)
  }

  fn abandonment_id(p: &ChunkPayloadData) -> Option<MessageId> {
    if p.beginning_fragment && p.ending_fragment {
      return None;
    }
    // A message of the priority policy (RFC 7496 3.2) is never abandoned once sent.
    if p.reliability.limits_retransmission() {
      p.message_id
    } else {
      None
    }
  }

  pub(crate) fn push_no_check(&mut self, p: ChunkPayloadData) {
    if let Some(id) = Self::abandonment_id(&p) {
      self
        .message_tsns
        .get_or_insert_with(Box::default)
        .entry(id)
        .and_modify(|tsns| tsns.insert(p.tsn))
        .or_insert(MessageTsns::One(p.tsn));
    }
    self.n_bytes += p.user_data.len();
    self.n_wire_bytes += counted_wire_size(&p);
    self.tsns.insert(p.tsn);
    if self.indexed {
      self.note(p.tsn, None, Some(ChunkState::of(&p)));
    }
    self.chunk_map.insert(p.tsn, p);
    //self.length += 1;
  }

  /// push pushes a payload data. If the payload data is already in our queue or
  /// older than our cumulative_tsn marker, it will be recored as duplications,
  /// which can later be retrieved using popDuplicates.
  pub(crate) fn push(
    &mut self,
    p: ChunkPayloadData,
    cumulative_tsn: u32,
  ) -> bool {
    let ok = self.chunk_map.contains_key(&p.tsn);
    if ok || sna32lte(p.tsn, cumulative_tsn) {
      self.record_duplicate(p.tsn);
      return false;
    }

    self.push_no_check(p);

    true
  }

  /// pop pops only if the oldest chunk's TSN matches the given TSN.
  pub(crate) fn pop(&mut self, tsn: u32) -> Option<ChunkPayloadData> {
    if self.tsns.first() != Some(tsn) {
      return None;
    }
    let Entry::Occupied(entry) = self.chunk_map.entry(tsn) else {
      return None;
    };
    // Validate the message index before removing DATA or updating accounting.
    if let Some(id) = Self::abandonment_id(entry.get()) {
      let map = self.message_tsns.as_mut()?;
      let tsns = map.get_mut(&id)?;
      if tsns.pop(tsn)? {
        map.remove(&id);
      }
    }
    let c = entry.remove();
    self.tsns.remove(tsn);
    if self.send_index.is_some() {
      self.note(tsn, Some(ChunkState::of(&c)), None);
    }
    if !c.payload_held {
      self.n_bytes -= c.user_data.len();
      self.n_wire_bytes -= counted_wire_size(&c);
    }
    Some(c)
  }

  /// Removes the chunk with `tsn` wherever it is in the queue: a receiver dropping a chunk
  /// it holds above its cumulative TSN (RFC 9260 6.2, the zero window renege). Its TSN is
  /// then neither held nor reported.
  pub(crate) fn remove(&mut self, tsn: u32) -> Option<ChunkPayloadData> {
    if !self.chunk_map.contains_key(&tsn) || !self.tsns.remove(tsn) {
      return None;
    }
    let c = self.chunk_map.remove(&tsn)?;
    if self.send_index.is_some() {
      self.note(tsn, Some(ChunkState::of(&c)), None);
    }
    if let Some(id) = Self::abandonment_id(&c)
      && let Some(map) = self.message_tsns.as_mut()
      && let Some(tsns) = map.get_mut(&id)
      && tsns.remove(tsn)
    {
      map.remove(&id);
    }
    if !c.payload_held {
      self.n_bytes -= c.user_data.len();
      self.n_wire_bytes -= counted_wire_size(&c);
    }
    Some(c)
  }

  pub(crate) fn message_tsns(&self, id: MessageId) -> Vec<u32> {
    self
      .message_tsns
      .as_ref()
      .and_then(|m| m.get(&id))
      .map_or_else(Vec::new, MessageTsns::to_vec)
  }

  /// get returns reference to chunkPayloadData with the given TSN value.
  pub(crate) fn get(&self, tsn: u32) -> Option<&ChunkPayloadData> {
    #[cfg(test)]
    if self.track_lookups {
      self.lookups.set(self.lookups.get() + 1);
    }
    self.chunk_map.get(&tsn)
  }
  pub(crate) fn get_mut(&mut self, tsn: u32) -> Option<ChunkMut<'_>> {
    #[cfg(test)]
    if self.track_lookups {
      self.lookups.set(self.lookups.get() + 1);
    }
    self.chunk_mut(tsn)
  }

  /// Lists a TSN received again for the next SACK, once per repeat (RFC 9260 section 3.3.4).
  pub(crate) fn record_duplicate(&mut self, tsn: u32) {
    if self.dup_tsn.len() < MAX_DUPLICATE_TSNS {
      self.dup_tsn.push(tsn);
    }
  }

  /// popDuplicates returns an array of TSN values that were found duplicate.
  pub(crate) fn pop_duplicates(&mut self) -> Vec<u32> {
    std::mem::take(&mut self.dup_tsn)
  }

  /// The first `max` Gap Ack Blocks (RFC 9260 3.3.4) of the TSNs held, lowest first: one per
  /// run of consecutive TSNs, read without walking the TSNs in it. Their offsets are from the
  /// Cumulative TSN Ack, in serial number arithmetic (the TSNs held may have wrapped past
  /// zero while the cumulative TSN has not). A received TSN is held only within
  /// `MAX_RECEIVE_TSN_WINDOW` above the cumulative TSN, so each offset fits its 16 bits and
  /// two runs are never adjacent in them: the blocks are those a walk of every TSN held made.
  pub(crate) fn get_gap_ack_blocks(
    &self,
    cumulative_tsn: u32,
    max: usize,
  ) -> Vec<GapAckBlock> {
    self
      .tsns
      .collect_runs_mapped(max, |first, last| GapAckBlock {
        start: first.wrapping_sub(cumulative_tsn) as u16,
        end: last.wrapping_sub(cumulative_tsn) as u16,
      })
  }

  /// Whether any TSN is held, so that a SACK would carry a Gap Ack Block.
  pub(crate) fn has_gap_ack_blocks(&self) -> bool {
    !self.tsns.is_empty()
  }

  /// The first `max` Gap Ack Blocks as text, for the log.
  pub(crate) fn get_gap_ack_blocks_string(
    &self,
    cumulative_tsn: u32,
    max: usize,
  ) -> String {
    let mut s = format!("cumTSN={}", cumulative_tsn);
    for b in self.get_gap_ack_blocks(cumulative_tsn, max) {
      s += format!(",{}-{}", b.start, b.end).as_str();
    }
    s
  }

  /// The TSNs held, in serial-number order.
  pub(crate) fn tsns(&self) -> impl Iterator<Item = u32> + '_ {
    self.tsns.iter()
  }

  /// The lowest TSN held.
  pub(crate) fn front(&self) -> Option<u32> {
    self.tsns.first()
  }

  pub(crate) fn acknowledge(&mut self, tsn: u32) -> bool {
    self.chunk_mut(tsn).is_some_and(|mut c| c.acknowledge())
  }

  /// Release each payload byte once, preserving its acknowledgment state. A held payload
  /// ([`Self::hold_acknowledged`]) is dropped now; its bytes were counted out already.
  pub(crate) fn release_payload(&mut self, tsn: u32) -> usize {
    let (mut n_bytes, mut n_wire_bytes) = (self.n_bytes, self.n_wire_bytes);
    let released = if let Some(mut c) = self.chunk_mut(tsn) {
      let n = c.user_data.len();
      if c.payload_held {
        c.user_data.clear();
        0
      } else {
        n_bytes -= n;
        n_wire_bytes -= counted_wire_size(&c);
        c.user_data.clear();
        n
      }
    } else {
      0
    };
    (self.n_bytes, self.n_wire_bytes) = (n_bytes, n_wire_bytes);
    released
  }

  /// Marks the chunk with `tsn` abandoned (RFC 3758 A2/A3).
  pub(crate) fn mark_abandoned(&mut self, tsn: u32) {
    if let Some(mut c) = self.chunk_mut(tsn) {
      c.mark_abandoned();
    }
  }

  /// A chunk a Gap Ack Block acknowledged: its bytes leave the outstanding count, once, and
  /// its payload stays until the Cumulative TSN Ack covers the chunk, so that it can be
  /// sent again if the receiver reneges (RFC 9260 6.2.1). Returns the bytes counted out.
  pub(crate) fn hold_acknowledged(&mut self, tsn: u32) -> usize {
    // `payload_held` is in no index.
    match self.chunk_map.get_mut(&tsn) {
      Some(c) if !c.payload_held => {
        let n = c.user_data.len();
        self.n_bytes -= n;
        self.n_wire_bytes -= counted_wire_size(c);
        c.payload_held = true;
        n
      }
      _ => 0,
    }
  }

  /// The receiver reneged on `tsn` (RFC 9260 6.2.1 D iii): it is outstanding again, its
  /// bytes with it. Returns whether it was a gap-acknowledged chunk.
  pub(crate) fn renege(&mut self, tsn: u32) -> bool {
    let (mut n_bytes, mut n_wire_bytes) = (self.n_bytes, self.n_wire_bytes);
    let reneged = match self.chunk_mut(tsn) {
      Some(mut c) if c.acknowledged && !c.abandoned() => {
        c.renege();
        if c.payload_held {
          c.payload_held = false;
          n_bytes += c.user_data.len();
          n_wire_bytes += counted_wire_size(&c);
        }
        true
      }
      _ => false,
    };
    (self.n_bytes, self.n_wire_bytes) = (n_bytes, n_wire_bytes);
    reneged
  }

  /// The TSNs a Gap Ack Block acknowledged and that are still here (above the Cumulative
  /// TSN Ack).
  pub(crate) fn gap_acknowledged(&self) -> Vec<u32> {
    if let Some(index) = &self.send_index {
      return index.gap_acked.iter().collect();
    }
    self
      .tsns
      .iter()
      .filter(|tsn| {
        self
          .chunk_map
          .get(tsn)
          .is_some_and(|c| c.acknowledged && !c.abandoned())
      })
      .collect()
  }

  /// The TSNs a Gap Ack Block acknowledged (and not abandoned) that are after
  /// `cumulative_tsn` (`sna32gt`) at an offset from it that `coverage` (sorted, disjoint
  /// ranges of offsets) does not hold: what a SACK with that coverage reneges on, lowest
  /// first. Looks only at the offsets between the ranges: O((ranges + 1) log n) and one step
  /// per TSN found.
  pub(crate) fn gap_acknowledged_outside(
    &self,
    cumulative_tsn: u32,
    coverage: &[(u16, u16)],
  ) -> Vec<u32> {
    let Some(index) = &self.send_index else {
      return vec![];
    };
    if index.gap_acked.is_empty() {
      return vec![];
    }
    // `sna32gt(t, cum)`: offsets 1 ..= 2^31.
    const LAST: u64 = 1 << 31;
    let mut out = vec![];
    let mut next: u64 = 1;
    for &(start, end) in coverage {
      let (start, end) = (u64::from(start), u64::from(end));
      if start > next {
        out.extend(
          index
            .gap_acked
            .in_range(cumulative_tsn.wrapping_add(next as u32), start - next),
        );
      }
      next = next.max(end + 1);
    }
    if next <= LAST {
      out.extend(
        index
          .gap_acked
          .in_range(cumulative_tsn.wrapping_add(next as u32), LAST - next + 1),
      );
    }
    out
  }

  /// The lowest outstanding TSN (neither acknowledged nor abandoned).
  pub(crate) fn first_outstanding(&self) -> Option<u32> {
    match &self.send_index {
      Some(index) => index.outstanding.first(),
      None => self.tsns.iter().find(|tsn| {
        self.chunk_map.get(tsn).is_some_and(|c| c.is_outstanding())
      }),
    }
  }

  /// The TSNs not acknowledged among the `len` TSNs from `first` on, lowest first.
  pub(crate) fn unacknowledged_in(&self, first: u32, len: u64) -> Vec<u32> {
    let Some(index) = &self.send_index else {
      return (0..len)
        .map(|i| first.wrapping_add(i as u32))
        .filter(|tsn| self.chunk_map.get(tsn).is_some_and(|c| !c.acknowledged))
        .collect();
    };
    let mut out = index.outstanding.in_range(first, len);
    let abandoned = index.abandoned_unacked.in_range(first, len);
    if !abandoned.is_empty() {
      out.extend(abandoned);
      out.sort_unstable_by_key(|tsn| tsn.wrapping_sub(first));
    }
    out
  }

  /// The outstanding TSNs with fewer than three miss indications among the `len` TSNs
  /// from `first` on, lowest first.
  pub(crate) fn miss_open_in(&self, first: u32, len: u64) -> Vec<u32> {
    match &self.send_index {
      Some(index) => index.miss_open.in_range(first, len),
      None => (0..len)
        .map(|i| first.wrapping_add(i as u32))
        .filter(|tsn| {
          self
            .chunk_map
            .get(tsn)
            .is_some_and(|c| c.is_outstanding() && c.miss_indicator < 3)
        })
        .collect(),
    }
  }

  /// The first of the `len` TSNs from `first` on that is not held.
  pub(crate) fn first_missing(&self, first: u32, len: u64) -> Option<u32> {
    self.tsns.first_missing(first, len)
  }

  /// The lowest fast retransmit candidate at or after `tsn`.
  pub(crate) fn next_fast_candidate(&self, tsn: u32) -> Option<u32> {
    match &self.send_index {
      Some(index) => index.fast_candidate.next_from(tsn),
      None => {
        self.next_with(tsn, ChunkPayloadData::is_fast_retransmit_candidate)
      }
    }
  }

  /// The lowest TSN marked for retransmission at or after `tsn`.
  pub(crate) fn next_marked_for_retransmission(&self, tsn: u32) -> Option<u32> {
    match &self.send_index {
      Some(index) => index.retransmit.next_from(tsn),
      None => self.next_with(tsn, |c| c.retransmit),
    }
  }

  fn next_with(
    &self,
    tsn: u32,
    f: impl Fn(&ChunkPayloadData) -> bool,
  ) -> Option<u32> {
    self
      .tsns
      .iter()
      .filter(|t| t.wrapping_sub(tsn) < 1 << 31)
      .filter(|t| self.chunk_map.get(t).is_some_and(&f))
      .min_by_key(|t| t.wrapping_sub(tsn))
  }

  /// Takes every chunk, in TSN order, leaving the queue empty: the sent chunks of an
  /// association that ended, which were not cumulatively acknowledged.
  pub(crate) fn take_all(&mut self) -> Vec<ChunkPayloadData> {
    let sorted: Vec<u32> = self.tsns.iter().collect();
    self.tsns.clear();
    if self.send_index.is_some() {
      self.send_index = None;
    }
    let mut chunks = std::mem::take(&mut self.chunk_map);
    self.message_tsns = None;
    self.n_bytes = 0;
    sorted
      .into_iter()
      .filter_map(|tsn| chunks.remove(&tsn))
      .collect()
  }

  pub(crate) fn get_last_tsn_received(&self) -> Option<u32> {
    self.tsns.last()
  }

  /// A pass over every chunk (per T3-rtx expiry, RFC 9260 6.3.3 E3: every outstanding chunk
  /// is marked).
  pub(crate) fn mark_all_to_retrasmit(&mut self) {
    let index = &mut self.send_index;
    for (tsn, c) in self.chunk_map.iter_mut() {
      if !c.is_outstanding() {
        continue;
      }
      let before = ChunkState::of(c);
      c.retransmit = true;
      if let Some(index) = index.as_mut() {
        index.apply(*tsn, Some(before), Some(ChunkState::of(c)));
      }
    }
  }

  /// The bytes of the chunks marked for retransmission: taken as lost, they are outstanding
  /// but not in flight (RFC 9260 6.1, 7.2.3).
  pub(crate) fn marked_for_retransmission_bytes(&self) -> usize {
    if let Some(index) = &self.send_index {
      return index.retransmit_bytes;
    }
    self
      .chunk_map
      .values()
      .filter(|c| c.retransmit)
      .map(|c| c.user_data.len())
      .sum()
  }

  pub(crate) fn get_num_bytes(&self) -> usize {
    self.n_bytes
  }

  /// The outstanding chunks' size on the wire, header and padding included: the flight size
  /// the congestion control compares with cwnd (RFC 9260 7.2).
  pub(crate) fn get_num_wire_bytes(&self) -> usize {
    self.n_wire_bytes
  }

  /// Marks every outstanding chunk for retransmission (RFC 9260 6.3.3 E3). Returns the
  /// bytes of user data newly marked, which go back to the peer's rwnd (6.2.1 C).
  pub(crate) fn mark_all_for_retransmission(&mut self) -> usize {
    let mut newly = 0;
    let index = &mut self.send_index;
    for (tsn, c) in self.chunk_map.iter_mut() {
      if !c.is_outstanding() || c.retransmit {
        continue;
      }
      let before = ChunkState::of(c);
      c.retransmit = true;
      newly += c.user_data.len();
      if let Some(index) = index.as_mut() {
        index.apply(*tsn, Some(before), Some(ChunkState::of(c)));
      }
    }
    newly
  }

  pub(crate) fn len(&self) -> usize {
    //assert_eq!(self.chunk_map.len(), self.length);
    self.chunk_map.len()
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }
}

/// The bytes a chunk counts for in the flight size: its size on the wire, or nothing once its
/// payload was released (a DATA chunk carries at least one byte, RFC 9260 3.3.1, so an empty
/// one is a released one, already counted out).
pub(crate) fn counted_wire_size(c: &ChunkPayloadData) -> usize {
  if c.user_data.is_empty() {
    0
  } else {
    c.wire_size()
  }
}

#[cfg(test)]
mod tests {
  use bytes::Bytes;

  use super::*;
  use crate::chunk::chunk_payload_data::MessageReliability;

  #[test]
  fn inconsistent_message_index_preserves_data_and_accounting() {
    let id = MessageId::new(0).unwrap();
    for invalid_index in [
      None,
      Some(MessageTsns::One(101)),
      Some(MessageTsns::Fragmented(VecDeque::from([101, 100]))),
    ] {
      let mut queue = PayloadQueue::new();
      for tsn in [100, 101] {
        queue.push_no_check(ChunkPayloadData {
          tsn,
          message_id: Some(id),
          reliability: MessageReliability::Rexmit { max_retransmits: 1 },
          beginning_fragment: tsn == 100,
          ending_fragment: tsn == 101,
          user_data: Bytes::from_static(b"data"),
          ..Default::default()
        });
      }
      if let Some(index) = invalid_index {
        queue
          .message_tsns
          .get_or_insert_with(Box::default)
          .insert(id, index);
      } else if let Some(map) = queue.message_tsns.as_mut() {
        map.remove(&id);
      }
      let before = queue.message_tsns(id);
      assert!(queue.pop(100).is_none());
      assert_eq!(vec![100, 101], queue.tsns().collect::<Vec<_>>());
      assert_eq!(2, queue.len());
      assert_eq!(8, queue.get_num_bytes());
      for tsn in [100, 101] {
        assert_eq!(
          Bytes::from_static(b"data"),
          queue.get(tsn).unwrap().user_data
        );
      }
      assert_eq!(before, queue.message_tsns(id));

      // Repairing only the index must leave both DATA chunks removable.
      queue
        .message_tsns
        .get_or_insert_with(Box::default)
        .insert(id, MessageTsns::Fragmented(VecDeque::from([100, 101])));
      assert!(queue.pop(100).is_some());
      assert!(queue.pop(101).is_some());
      assert!(queue.is_empty());
      assert!(queue.message_tsns(id).is_empty());
      assert_eq!(0, queue.get_num_bytes());
    }
  }
}
