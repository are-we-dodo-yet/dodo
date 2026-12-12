use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use bytes::Bytes;
use bytes::BytesMut;
use rustc_hash::FxHashMap;
use shared::error::Error;
use shared::error::Result;

use super::aug_tree::AugTree;
use crate::StreamId;
use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
use crate::util::*;

/// A chunk of data from the stream
#[derive(Debug, PartialEq)]
pub struct Chunk {
  /// The contents of the chunk
  pub bytes: Bytes,
}

/// Chunks is a set of chunks that share the same SSN
#[derive(Debug, Clone)]
pub struct Chunks {
  /// used only with the ordered chunks
  pub ssn: u16,
  /// The Message Identifier, when the message came in I-DATA chunks (RFC 8260): counted
  /// per stream, separately for ordered and unordered messages. Zero otherwise.
  pub mid: u32,
  /// The payload protocol identifier shared by every fragment of this message.
  pub ppi: PayloadProtocolIdentifier,
  /// The Payload Protocol Identifier as the number the peer sent (RFC 9260 3.3.1): the
  /// value of `ppi` when that has a name for it, and the only way to tell apart the values
  /// it calls `Unknown`.
  pub ppid: u32,
  /// The fragments, in order, that make up one complete message.
  pub chunks: Vec<ChunkPayloadData>,
  offset: usize,
  index: usize,
  /// Arrival order, used only to decide which of two ready messages came first.
  /// A counter rather than an instant: this is sequencing, not time.
  arrival: u64,
}

impl Chunks {
  /// Whether the reassembled message carries no bytes.
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// The total length in bytes of the reassembled message.
  pub fn len(&self) -> usize {
    let mut l = 0;
    for c in &self.chunks {
      l += c.user_data.len();
    }
    l
  }

  /// Reassemble all fragments into a single freshly-allocated, exactly-sized
  /// buffer with one copy.
  ///
  /// Unlike [`read`](Self::read), this does not round-trip through a
  /// caller-provided scratch buffer, eliminating one full-payload copy on the
  /// receive path (the reassembled message would otherwise be copied into the
  /// scratch buffer and then again into the delivered `BytesMut`). Returns
  /// [`Error::ErrShortBuffer`] when the message exceeds `max_len`, mirroring
  /// `read`'s bound so oversized inbound messages are still rejected.
  pub fn to_payload(&self, max_len: usize) -> Result<BytesMut> {
    let total = self.len();
    if total > max_len {
      return Err(Error::ErrShortBuffer);
    }
    let mut buf = BytesMut::with_capacity(total);
    for c in &self.chunks {
      buf.extend_from_slice(&c.user_data);
    }
    Ok(buf)
  }

  /// Consumes `self` and returns the reassembled payload as a `BytesMut`, avoiding any copy
  /// or allocation when the message arrived as a single chunk whose buffer is uniquely owned.
  pub fn into_payload(mut self, max_len: usize) -> Result<BytesMut> {
    let total = self.len();
    if total > max_len {
      return Err(Error::ErrShortBuffer);
    }
    if self.chunks.len() == 1 {
      let data = self.chunks.pop().unwrap().user_data;
      return Ok(match data.try_into_mut() {
        Ok(buf) => buf,
        Err(shared) => {
          let mut buf = BytesMut::with_capacity(shared.len());
          buf.extend_from_slice(&shared);
          buf
        }
      });
    }
    let mut buf = BytesMut::with_capacity(total);
    for c in &self.chunks {
      buf.extend_from_slice(&c.user_data);
    }
    Ok(buf)
  }

  /// Concatenates every fragment into `buf`, returning the number of bytes written.
  ///
  /// # Errors
  ///
  /// Returns [`Error::ErrShortBuffer`](shared::error::Error::ErrShortBuffer) if `buf` cannot
  /// hold the whole message; the partial copy is left in place.
  pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
    let mut n_written = 0;
    for c in &self.chunks {
      let to_copy = c.user_data.len();
      let n = std::cmp::min(to_copy, buf.len() - n_written);
      buf[n_written..n_written + n].copy_from_slice(&c.user_data[..n]);
      n_written += n;
      if n < to_copy {
        return Err(Error::ErrShortBuffer);
      }
    }
    Ok(n_written)
  }

  /// Yields the next slice of the reassembled message, up to `max_length` bytes.
  ///
  /// Advances an internal cursor, so repeated calls walk the message; returns `None` once it is
  /// exhausted.
  pub fn next(&mut self, max_length: usize) -> Option<Chunk> {
    if self.index >= self.chunks.len() {
      return None;
    }

    let mut buf = BytesMut::with_capacity(max_length);

    let mut n_written = 0;
    while self.index < self.chunks.len() {
      let to_copy = self.chunks[self.index].user_data[self.offset..].len();
      let n = std::cmp::min(to_copy, max_length - n_written);
      buf.extend_from_slice(
        &self.chunks[self.index].user_data[self.offset..self.offset + n],
      );
      n_written += n;
      if n < to_copy {
        self.offset += n;
        return Some(Chunk {
          bytes: buf.freeze(),
        });
      }
      self.index += 1;
      self.offset = 0;
    }

    Some(Chunk {
      bytes: buf.freeze(),
    })
  }

  pub(crate) fn new(
    arrival: u64,
    ssn: u16,
    ppi: PayloadProtocolIdentifier,
    chunks: Vec<ChunkPayloadData>,
  ) -> Self {
    Chunks {
      ssn,
      mid: 0,
      ppi,
      ppid: chunks.first().map_or(ppi.number(), ChunkPayloadData::ppid),
      chunks,
      offset: 0,
      index: 0,
      arrival,
    }
  }
}

/// Extends serial numbers (RFC 1982) to 64 bits, so that a sorted map orders them as serial
/// number arithmetic does: each value is taken as the one nearest to the last value extended.
/// What a reassembly queue holds together lies within half the number space (the TSN window,
/// the sequence numbers it accepts), which serial order needs as well. A map empty again starts
/// afresh ([`SerialKeys::reset`]).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SerialKeys {
  last: Option<u64>,
}

/// Where the first value extended goes: far from either end of the 64-bit space, at a multiple
/// of 2^32.
const SERIAL_KEY_ORIGIN: u64 = 1 << 62;

impl SerialKeys {
  fn last_or(&self, origin: u64) -> u64 {
    self.last.unwrap_or(origin)
  }

  /// The 32-bit `value` extended (not remembered: see [`SerialKeys::note`]).
  pub(crate) fn key32(&self, value: u32) -> u64 {
    let last = self.last_or(SERIAL_KEY_ORIGIN + u64::from(value));
    let delta = i64::from(value.wrapping_sub(last as u32) as i32);
    last.wrapping_add_signed(delta)
  }

  /// The 16-bit `value` extended.
  fn key16(&self, value: u16) -> u64 {
    let last = self.last_or(SERIAL_KEY_ORIGIN + u64::from(value));
    let delta = i64::from(value.wrapping_sub(last as u16) as i16);
    last.wrapping_add_signed(delta)
  }

  /// `key` was inserted: the next values are extended near it.
  pub(crate) fn note(&mut self, key: u64) {
    self.last = Some(key);
  }

  fn reset(&mut self) {
    self.last = None;
  }
}

#[cfg(test)]
thread_local! {
    /// Fragments (and messages) walked by the reassembly queue's bookkeeping on this thread;
    /// see [`fragments_walked`].
    static WALKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `n` fragments or messages walked: what the cost tests bound.
fn walked(n: usize) {
  #[cfg(test)]
  WALKED.with(|w| w.set(w.get() + n));
  let _ = n;
}

#[cfg(test)]
thread_local! {
    /// Index entries written on this thread; see [`index_writes`].
    static INDEXED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `n` entries written to (or taken out of) the indexes the queue keeps besides the
/// fragments themselves: a message's TSN map (I-DATA), and the per-message facts
/// ([`ReassemblyQueue::note_ordered`], [`ReassemblyQueue::note_partial`]).
fn indexed(n: usize) {
  #[cfg(test)]
  INDEXED.with(|w| w.set(w.get() + n));
  let _ = n;
}

/// Index entries written so far on this thread (see `indexed`): with the trees' node visits
/// (`aug_tree::visits`), the constant a fragment pays besides its own insertion. Tests bound it
/// per fragment.
#[cfg(test)]
pub(crate) fn index_writes() -> usize {
  INDEXED.with(|w| w.get())
}

/// Fragments and messages walked so far on this thread by the queue's bookkeeping: the
/// recomputation of a leading run, the split of a run of unordered fragments, a look through
/// the messages for one that can start delivering in parts. Tests bound it per chunk.
#[cfg(test)]
pub(crate) fn fragments_walked() -> usize {
  WALKED.with(|w| w.get())
}

/// A run of consecutive fragments with a beginning fragment only at its start and an ending one
/// only at its end: what [`Assembly::leading_run`] reports for the run at the first fragment, and
/// what an unordered DATA message can hand on in parts. Kept per run ([`Runs`]), never walked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Chain {
  count: usize,
  bytes: usize,
  ends: bool,
}

/// One run of [`Runs`], under its first key.
#[derive(Debug, Clone, Copy)]
struct Run {
  last: u64,
  count: usize,
  bytes: u64,
  /// The first fragment begins a message (B bit).
  begins: bool,
  /// The last fragment ends a message (E bit).
  ends: bool,
}

/// Fragments by key, and the runs they form (a run starts after a gap, at a beginning fragment
/// and after an ending one) by their first key, each with its last key, fragment count and
/// bytes: the run at any key and its bytes in O(log n) of the runs.
///
/// A fragment put in joins at most the run before it and the one after it, and one taken out
/// at either end of its run shortens it: neither needs the bytes of a range of fragments. Only
/// one taken out of the middle of a run (splitting it) does: `sums` (a byte-sum treap) answers
/// that where it can happen, the fragments of an I-DATA message (whose renege takes out the
/// highest TSN, anywhere by FSN); with DATA, keyed by TSN, every removal is at an end of its run
/// (a renege takes the highest TSN, the rest go from the front), and a split counts the
/// fragments it walks (`walked`). perf-1's regression fix: the cut set and the byte-sum treap
/// that every DATA fragment paid for.
#[derive(Debug, Clone, Default)]
struct Runs {
  frags: BTreeMap<u64, ChunkPayloadData>,
  runs: BTreeMap<u64, Run>,
  bytes: u64,
  sums: Option<AugTree>,
}

impl Runs {
  /// With a byte-sum treap, for fragments that can be taken out of the middle of a run.
  fn with_sums() -> Self {
    Runs {
      sums: Some(AugTree::default()),
      ..Runs::default()
    }
  }

  /// Puts `chunk` under `key`; `false` (and nothing changed) when a fragment is held there.
  fn insert(&mut self, key: u64, chunk: ChunkPayloadData) -> bool {
    let (begins, ends, len) = (
      chunk.beginning_fragment,
      chunk.ending_fragment,
      chunk.user_data.len() as u64,
    );
    match self.frags.entry(key) {
      std::collections::btree_map::Entry::Occupied(_) => return false,
      std::collections::btree_map::Entry::Vacant(v) => {
        v.insert(chunk);
      }
    }
    self.bytes += len;
    if let Some(sums) = self.sums.as_mut() {
      sums.insert_new(key, len, 0);
    }
    // The run that ends just before `key`, if `key` continues it.
    let before = if begins {
      None
    } else {
      self
        .runs
        .range(..key)
        .next_back()
        .filter(|(_, r)| r.last + 1 == key && !r.ends)
        .map(|(&start, _)| start)
    };
    // The run that starts just after `key`, if it continues `key`.
    let after = if ends {
      None
    } else {
      self.runs.get(&(key + 1)).filter(|r| !r.begins).copied()
    };
    match (before, after) {
      (Some(start), after) => {
        if let Some(run) = self.runs.get_mut(&start) {
          run.last = key;
          run.count += 1;
          run.bytes += len;
          run.ends = ends;
          if let Some(after) = after {
            run.last = after.last;
            run.count += after.count;
            run.bytes += after.bytes;
            run.ends = after.ends;
          }
        }
      }
      (None, Some(after)) => {
        self.runs.insert(
          key,
          Run {
            last: after.last,
            count: after.count + 1,
            bytes: after.bytes + len,
            begins,
            ends: after.ends,
          },
        );
      }
      (None, None) => {
        self.runs.insert(
          key,
          Run {
            last: key,
            count: 1,
            bytes: len,
            begins,
            ends,
          },
        );
      }
    }
    // Taken out after the run that replaces it went in: a map holding one run is not
    // emptied (and its node freed) for every fragment.
    if after.is_some() {
      self.runs.remove(&(key + 1));
    }
    true
  }

  fn remove(&mut self, key: u64) -> Option<ChunkPayloadData> {
    let chunk = self.frags.remove(&key)?;
    let len = chunk.user_data.len() as u64;
    self.bytes -= len;
    if let Some(sums) = self.sums.as_mut() {
      sums.remove(key);
    }
    let Some((&start, &run)) = self.runs.range(..=key).next_back() else {
      return Some(chunk);
    };
    // What follows `key` in its run (count, bytes): all of the rest when `key` starts it;
    // otherwise a split, answered by the sums, or walked (counted) without them.
    let tail = if run.last <= key {
      None
    } else if start == key {
      Some((run.count - 1, run.bytes - len))
    } else if let Some(sums) = self.sums.as_ref() {
      Some(sums.range(key + 1, run.last))
    } else {
      let mut tail = (0, 0);
      for (_, c) in self.frags.range(key + 1..=run.last) {
        tail = (tail.0 + 1, tail.1 + c.user_data.len() as u64);
      }
      walked(tail.0);
      Some(tail)
    };
    if start == key {
      self.runs.remove(&start);
    } else if let Some(left) = self.runs.get_mut(&start) {
      let (count, bytes) = tail.unwrap_or((0, 0));
      left.last = key - 1;
      left.count = run.count - 1 - count;
      left.bytes = run.bytes - len - bytes;
      // Inside a run no fragment ends a message (it would end the run).
      left.ends = false;
    }
    if let Some((count, bytes)) = tail {
      // Inside a run no fragment begins a message (it would start a run).
      self.runs.insert(
        key + 1,
        Run {
          last: run.last,
          count,
          bytes,
          begins: false,
          ends: run.ends,
        },
      );
    }
    Some(chunk)
  }

  fn clear(&mut self) {
    self.frags.clear();
    self.runs.clear();
    self.bytes = 0;
    if let Some(sums) = self.sums.as_mut() {
      sums.clear();
    }
  }

  /// The first key of the last run starting at or before `key`: the run that holds `key`
  /// when it is held.
  fn run_start(&self, key: u64) -> Option<u64> {
    self.runs.range(..=key).next_back().map(|(&start, _)| start)
  }

  /// Whether a run starts at `key`.
  fn starts_run(&self, key: u64) -> bool {
    self.runs.contains_key(&key)
  }

  /// The run that starts at `start`, if one does.
  fn run(&self, start: u64) -> Option<&Run> {
    self.runs.get(&start)
  }

  /// The run that starts at `start` (a run's first key): its fragments, bytes, and whether its
  /// last fragment ends a message; and its last key.
  fn run_at(&self, start: u64) -> (Chain, u64) {
    self
      .runs
      .get(&start)
      .map_or((Chain::default(), start), |r| {
        (
          Chain {
            count: r.count,
            bytes: r.bytes as usize,
            ends: r.ends,
          },
          r.last,
        )
      })
  }
}

/// A message being put together in a [`ReassemblyQueue`]: its fragments in a map ordered by
/// Fragment Sequence Number (I-DATA) or TSN, so that one arriving anywhere costs no shifting of
/// the others (perf-1, review item S1: a sorted vector moved every fragment held for one sent
/// ahead of them). Handed to the application as [`Chunks`], whole or in parts.
#[derive(Debug, Clone)]
pub(crate) struct Assembly {
  pub(crate) ssn: u16,
  pub(crate) mid: u32,
  ppi: PayloadProtocolIdentifier,
  ppid: u32,
  keys: SerialKeys,
  frags: Runs,
  /// I-DATA only (`by_fsn`), whose fragments are keyed by FSN: the fragments by TSN
  /// (`tsn_keys`), for the lowest and highest TSN held and a fragment by its TSN in O(log n).
  /// DATA fragments are keyed by TSN already: `frags` answers those, and this stays empty
  /// (one map write less per fragment; it was an identity map for DATA).
  tsn_keys: SerialKeys,
  by_tsn: BTreeMap<u64, u64>,
  /// Arrival order, used only to decide which of two ready messages came first.
  arrival: u64,
  /// The fragments are I-DATA chunks: ordered and checked by their Fragment Sequence
  /// Number, not by their TSN (RFC 8260 2.2.3).
  by_fsn: bool,
  /// The message is in partial delivery (RFC 9260 6.9): its fragments up to this one were
  /// handed to the application, and `frags` holds those received after them. The Fragment
  /// Sequence Number with I-DATA, the TSN otherwise.
  next_part: Option<u32>,
}

impl Assembly {
  /// An empty set for the DATA fragments of a message, put together by TSN.
  pub(crate) fn new(
    arrival: u64,
    ssn: u16,
    ppi: PayloadProtocolIdentifier,
  ) -> Self {
    Assembly {
      ssn,
      mid: 0,
      ppi,
      ppid: ppi.number(),
      keys: SerialKeys::default(),
      frags: Runs::default(),
      tsn_keys: SerialKeys::default(),
      by_tsn: BTreeMap::new(),
      arrival,
      by_fsn: false,
      next_part: None,
    }
  }

  /// A set of the DATA fragments `run`, consecutive by TSN.
  fn from_run(arrival: u64, run: Vec<ChunkPayloadData>) -> Self {
    let first = run.first();
    let ppi = first.map(|c| c.payload_type).unwrap_or_default();
    let mut set = Assembly::new(arrival, 0, ppi);
    set.ppid = first.map_or(ppi.number(), ChunkPayloadData::ppid);
    for chunk in run {
      set.append(chunk);
    }
    set
  }

  /// An empty set for the I-DATA fragments of message `mid`.
  fn new_interleaved(arrival: u64, mid: u32) -> Self {
    Assembly {
      ssn: mid as u16,
      mid,
      ppi: PayloadProtocolIdentifier::default(),
      ppid: 0,
      keys: SerialKeys::default(),
      // An I-DATA renege takes out the highest TSN, anywhere by FSN: runs can split.
      frags: Runs::with_sums(),
      tsn_keys: SerialKeys::default(),
      by_tsn: BTreeMap::new(),
      arrival,
      by_fsn: true,
      next_part: None,
    }
  }

  /// The map key of the fragment numbered `value` (FSN or TSN).
  fn map_key(&self, value: u32) -> u64 {
    self.keys.key32(value)
  }

  /// The key a new fragment numbered `value` goes under (an empty set starts its keys
  /// afresh).
  fn place(&mut self, value: u32) -> u64 {
    if self.frags.frags.is_empty() {
      self.keys.reset();
      self.tsn_keys.reset();
    }
    self.map_key(value)
  }

  /// Adds an I-DATA fragment at its place by Fragment Sequence Number. `false` for a
  /// fragment already held.
  fn insert_fragment(&mut self, chunk: ChunkPayloadData) -> bool {
    let key = self.place(chunk.fsn);
    // Only the first fragment carries the Payload Protocol Identifier.
    let first = chunk
      .beginning_fragment
      .then(|| (chunk.payload_type, chunk.ppid()));
    if !self.insert_at(key, chunk) {
      return false;
    }
    if let Some((ppi, ppid)) = first {
      self.ppi = ppi;
      self.ppid = ppid;
    }
    true
  }

  /// Adds a DATA fragment at its place by TSN; whether it was not held already. Whether the
  /// message is complete with it is [`is_complete`](Self::is_complete).
  fn push_fragment(&mut self, chunk: ChunkPayloadData) -> bool {
    let key = self.place(chunk.tsn);
    let ppid = (self.frags.frags.is_empty() && self.next_part.is_none())
      .then(|| chunk.ppid());
    if !self.insert_at(key, chunk) {
      return false;
    }
    if let Some(ppid) = ppid {
      self.ppid = ppid;
    }
    true
  }

  /// Adds a DATA fragment at its place by TSN; whether the message is complete with it
  /// (`false` for a fragment already held).
  pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> bool {
    self.push_fragment(chunk) && self.is_complete()
  }

  /// Adds a DATA fragment the caller knows is not held, by TSN.
  fn append(&mut self, chunk: ChunkPayloadData) {
    let key = self.place(chunk.tsn);
    self.insert_at(key, chunk);
  }

  /// Puts `chunk` under `key`; `false` (nothing changed) when a fragment is held there.
  fn insert_at(&mut self, key: u64, chunk: ChunkPayloadData) -> bool {
    let tsn = chunk.tsn;
    if !self.frags.insert(key, chunk) {
      return false;
    }
    self.keys.note(key);
    if self.by_fsn {
      let tsn_key = self.tsn_keys.key32(tsn);
      self.tsn_keys.note(tsn_key);
      self.by_tsn.insert(tsn_key, key);
      indexed(1);
    }
    true
  }

  /// Takes out the fragment under `key`.
  fn remove_key(&mut self, key: u64) -> Option<ChunkPayloadData> {
    let chunk = self.frags.remove(key)?;
    if self.by_fsn {
      let tsn_key = self.tsn_keys.key32(chunk.tsn);
      if self.by_tsn.get(&tsn_key) == Some(&key) {
        self.by_tsn.remove(&tsn_key);
        indexed(1);
      }
    }
    Some(chunk)
  }

  /// Takes out the fragments whose TSN is below `tsn` (serial order); how many, and their
  /// bytes.
  fn remove_below_tsn(&mut self, tsn: u32) -> (usize, usize) {
    if self.frags.frags.is_empty() {
      return (0, 0);
    }
    let keys: Vec<u64> = if self.by_fsn {
      let limit = self.tsn_keys.key32(tsn);
      self.by_tsn.range(..limit).map(|(_, &k)| k).collect()
    } else {
      // Keyed by TSN: the same extension as `tsn_keys` would give.
      let limit = self.map_key(tsn);
      self.frags.frags.range(..limit).map(|(&k, _)| k).collect()
    };
    let (mut count, mut bytes) = (0, 0);
    for key in keys {
      if let Some(c) = self.remove_key(key) {
        count += 1;
        bytes += c.user_data.len();
      }
    }
    (count, bytes)
  }

  fn clear_fragments(&mut self) {
    self.frags.clear();
    self.by_tsn.clear();
  }

  /// The lowest and highest TSN held (serial order).
  fn lowest_tsn(&self) -> Option<u32> {
    if !self.by_fsn {
      return self.first().map(|c| c.tsn);
    }
    let (_, key) = self.by_tsn.first_key_value()?;
    self.frags.frags.get(key).map(|c| c.tsn)
  }

  fn highest_tsn(&self) -> Option<u32> {
    if !self.by_fsn {
      return self.frags.frags.last_key_value().map(|(_, c)| c.tsn);
    }
    let (_, key) = self.by_tsn.last_key_value()?;
    self.frags.frags.get(key).map(|c| c.tsn)
  }

  /// How many fragments are held.
  pub(crate) fn fragment_count(&self) -> usize {
    self.frags.frags.len()
  }

  fn has_no_fragment(&self) -> bool {
    self.frags.frags.is_empty()
  }

  fn first(&self) -> Option<&ChunkPayloadData> {
    self.frags.frags.first_key_value().map(|(_, c)| c)
  }

  /// The bytes held.
  fn len(&self) -> usize {
    self.frags.bytes as usize
  }

  /// The message whole, as the application reads it.
  fn into_chunks(self) -> Chunks {
    let chunks = self.frags.frags.into_values().collect();
    Chunks {
      ssn: self.ssn,
      mid: self.mid,
      ppi: self.ppi,
      ppid: self.ppid,
      chunks,
      offset: 0,
      index: 0,
      arrival: self.arrival,
    }
  }

  /// Whether the fragment with `tsn` is held. With I-DATA the fragments are keyed by FSN,
  /// so they are looked through.
  fn holds_tsn(&self, tsn: u32) -> bool {
    self.key_of_tsn(tsn).is_some()
  }

  /// The key of the fragment with `tsn`, if it is held.
  fn key_of_tsn(&self, tsn: u32) -> Option<u64> {
    if self.frags.frags.is_empty() {
      return None;
    }
    let key = if self.by_fsn {
      *self.by_tsn.get(&self.tsn_keys.key32(tsn))?
    } else {
      self.map_key(tsn)
    };
    self
      .frags
      .frags
      .get(&key)
      .is_some_and(|c| c.tsn == tsn)
      .then_some(key)
  }

  /// Takes out the fragment with `tsn`.
  fn remove_tsn(&mut self, tsn: u32) -> Option<ChunkPayloadData> {
    let key = self.key_of_tsn(tsn)?;
    self.remove_key(key)
  }

  /// Takes out the leading fragments up to the first that begins a message (all of them if
  /// none does).
  fn take_until_beginning(&mut self) -> Vec<ChunkPayloadData> {
    let mut taken = vec![];
    while let Some((&key, c)) = self.frags.frags.first_key_value() {
      if c.beginning_fragment {
        break;
      }
      taken.extend(self.remove_key(key));
    }
    taken
  }

  pub(crate) fn is_complete(&self) -> bool {
    self.complete_between(self.first(), self.last())
  }

  /// The last fragment held (by FSN or TSN).
  fn last(&self) -> Option<&ChunkPayloadData> {
    self.frags.frags.last_key_value().map(|(_, c)| c)
  }

  /// [`is_complete`](Self::is_complete), given the first and last fragments held.
  fn complete_between(
    &self,
    first: Option<&ChunkPayloadData>,
    last: Option<&ChunkPayloadData>,
  ) -> bool {
    // A message in partial delivery is never whole again: part of it was read.
    if self.next_part.is_some() {
      return false;
    }
    // Complete: it begins with the B bit, ends with the E bit, and every number between
    // is held (the map holds each once, so the span of the first and last numbers is one
    // less than their count). Constant work, so a message of many fragments costs no
    // rescan on every arrival.
    let (Some(first), Some(last)) = (first, last) else {
      return false;
    };
    if !first.beginning_fragment || !last.ending_fragment {
      return false;
    }
    let n_chunks = self.frags.frags.len();
    if self.by_fsn {
      // RFC 8260 2.2.3: by the Fragment Sequence Numbers, whatever the TSNs are.
      return contiguous_span(first.fsn, last.fsn, n_chunks);
    }

    // 3. Fragments must have contiguous TSN
    // From RFC 4960 Section 3.3.1:
    //   When a user message is fragmented into multiple chunks, the TSNs are
    //   used by the receiver to reassemble the message.  This means that the
    //   TSNs for each fragment of a fragmented user message MUST be strictly
    //   sequential.
    contiguous_span(first.tsn, last.tsn, n_chunks)
  }
}

impl Assembly {
  /// The number that orders this message's fragments: the FSN with I-DATA, the TSN
  /// otherwise.
  fn key(&self, c: &ChunkPayloadData) -> u32 {
    if self.by_fsn { c.fsn } else { c.tsn }
  }

  /// The fragments that can be handed on now, in order: from the first fragment (or the
  /// one after the last part read) through those that follow it without a gap, and no
  /// further than the last fragment. Their count, their bytes, and whether the last of them
  /// ends the message. `None` when the first of them is missing.
  pub(crate) fn leading_run(&self) -> Option<(usize, usize, bool)> {
    let first = self.first()?;
    let starts = match self.next_part {
      Some(next) => self.key(first) == next,
      None => first.beginning_fragment,
    };
    // The run at the first fragment, kept with its count and bytes (`Runs`): this is asked
    // after every DATA chunk, and walking a run that only grows made each chunk cost the
    // run (perf-1).
    if !starts {
      return None;
    }
    let (_, run) = self.frags.runs.first_key_value()?;
    Some((run.count, run.bytes as usize, run.ends))
  }

  /// Whether every fragment of a message in partial delivery that is still to be read has
  /// arrived, its last fragment included.
  pub(crate) fn remaining_complete(&self) -> bool {
    self.next_part.is_some()
      && self.leading_run().is_some_and(|(_, _, ends)| ends)
  }

  /// Takes out the fragments [`leading_run`](Self::leading_run) names and puts the message
  /// in partial delivery from the next one on. Returns them and whether they end it.
  fn take_leading(&mut self) -> Option<(Vec<ChunkPayloadData>, bool)> {
    let (count, _, ends) = self.leading_run()?;
    let mut taken: Vec<ChunkPayloadData> = Vec::with_capacity(count);
    for _ in 0..count {
      let Some((&key, _)) = self.frags.frags.first_key_value() else {
        break;
      };
      taken.extend(self.remove_key(key));
    }
    let last = taken.last().map(|c| self.key(c)).unwrap_or_default();
    self.next_part = Some(last.wrapping_add(1));
    Some((taken, ends))
  }

  /// The next fragment of a message in partial delivery when every one before it is held:
  /// after the last held, or the one after the last part read.
  fn expected_tail(&self) -> Option<u32> {
    let next = self.next_part?;
    match self.leading_run() {
      Some((_, _, true)) => None,
      Some((count, _, false)) => Some(next.wrapping_add(count as u32)),
      None => Some(next),
    }
  }

  /// A part of this message made of `chunks`.
  fn part(&self, chunks: Vec<ChunkPayloadData>) -> Chunks {
    Chunks {
      ssn: self.ssn,
      mid: self.mid,
      ppi: self.ppi,
      ppid: self.ppid,
      chunks,
      offset: 0,
      index: 0,
      arrival: self.arrival,
    }
  }
}

/// Part of a message, read with [`Stream::read_part`](crate::Stream::read_part): the partial
/// delivery API of RFC 9260 section 6.9 (the RECEIVE primitive's "partial flag", section
/// 11.1.7; `MSG_EOR` of RFC 6458 section 3.1.4).
///
/// A message that is complete when it is read is one part with `end_of_record` set. One the
/// receive buffer cannot hold whole is read in several, in order: the first with `first`
/// set, the last with `end_of_record` set, all of them from the same stream with no part of
/// another message of that stream between them (RFC 6458 section 3.1.4: "Only one message at
/// a time can be partially delivered in any stream"). If the sender abandons the message
/// before its last part (RFC 3758, RFC 8260 section 2.3.1), no part with `end_of_record`
/// follows: [`StreamEvent::PartialDeliveryAborted`](crate::StreamEvent::PartialDeliveryAborted)
/// says so instead.
#[derive(Debug)]
pub struct MessagePart {
  /// The bytes of this part, as the fragments that carried them. Its `ssn`, `mid`, `ppi` and
  /// `ppid` are the message's.
  pub chunks: Chunks,
  /// The message was sent unordered.
  pub unordered: bool,
  /// This part starts the message.
  pub first: bool,
  /// This part ends the message ("no more deliveries will be received for this stream
  /// sequence number", RFC 9260 section 11.1.7; RFC 6458 `MSG_EOR`).
  pub end_of_record: bool,
}

/// Either a complete single-chunk message (returned directly without wrapping in a `Vec` of
/// fragments) or a multi-chunk / partial [`MessagePart`].
#[derive(Debug)]
pub enum ReadyMessagePart {
  /// Complete single-chunk message, ready to deliver whole (`first == true`,
  /// `end_of_record == true`).
  Whole {
    /// Payload protocol identifier of the message.
    ppi: PayloadProtocolIdentifier,
    /// Raw numeric Payload Protocol Identifier from the wire.
    ppid: u32,
    /// Whether the message was sent unordered.
    unordered: bool,
    /// Zero-copy payload bytes of the single chunk.
    payload: Bytes,
  },
  /// Multi-chunk message or partial-delivery fragment.
  Part(MessagePart),
}

/// The message of a stream that is in partial delivery.
#[derive(Debug)]
struct Partial {
  set: Assembly,
  unordered: bool,
}

/// A message whose partial delivery ended without its last part: the sender abandoned it
/// (RFC 3758 section 3.6, RFC 8260 section 2.3.1), or the stream's sequence numbers were
/// reset (RFC 6525).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PartialAbort {
  pub(crate) unordered: bool,
  /// The Stream Sequence Number with DATA, the Message Identifier with I-DATA.
  pub(crate) sequence: u32,
}

/// Where the message a stream can start delivering in parts is.
enum PartCandidate {
  /// The ordered message that is due, at the front of `ordered`.
  Ordered,
  /// An unordered I-DATA message, under this key of `unordered_partial`.
  UnorderedInterleaved(u64),
  /// An unordered DATA message whose first fragment has this TSN in `unordered_chunks`.
  UnorderedData(u32),
}

/// Whether `n` distinct TSNs, sorted, running from `first` to `last` are contiguous.
fn contiguous_span(first: u32, last: u32, n: usize) -> bool {
  n > 0 && last.wrapping_sub(first) as usize == n - 1
}

/// Where a chunk held for reordering is in a [`ReassemblyQueue`]: the key of its message, where
/// it has one.
enum HeldAt {
  Ordered { set: u64 },
  Unordered,
  UnorderedInterleaved { set: u64 },
}

/// The messages that can start delivering in parts (RFC 9260 6.9), by key, with the bytes of
/// their leading run: those whose leading fragments come to at least one byte without reaching
/// the last, and among them those with at least `point` bytes (the partial delivery point last
/// asked for; the threshold is that point, or one byte while the receive window is closed). So
/// the first candidate is found without walking every message after every DATA chunk.
#[derive(Debug, Default)]
struct Candidates {
  qualified: BTreeMap<u64, usize>,
  point: Option<usize>,
  at_point: BTreeSet<u64>,
}

impl Candidates {
  /// The message under `key` can start with `bytes` (`None`: it cannot).
  fn set(&mut self, key: u64, bytes: Option<usize>) {
    match bytes.filter(|&bytes| bytes > 0) {
      Some(bytes) => {
        self.qualified.insert(key, bytes);
        if self.point.is_some_and(|point| bytes >= point) {
          self.at_point.insert(key);
        } else {
          self.at_point.remove(&key);
        }
      }
      None => {
        self.qualified.remove(&key);
        self.at_point.remove(&key);
      }
    }
  }

  /// The first message (by key) whose leading run comes to `threshold` bytes.
  fn first(&mut self, threshold: usize) -> Option<u64> {
    if threshold <= 1 {
      return self.qualified.keys().next().copied();
    }
    if self.point != Some(threshold) {
      // Another threshold: sorted afresh, once.
      walked(self.qualified.len());
      self.point = Some(threshold);
      self.at_point = self
        .qualified
        .iter()
        .filter(|&(_, &bytes)| bytes >= threshold)
        .map(|(&key, _)| key)
        .collect();
    }
    self.at_point.first().copied()
  }

  fn clear(&mut self) {
    self.qualified.clear();
    self.at_point.clear();
  }
}

/// The fragments of unordered DATA messages not complete yet, by TSN (`runs`: with where each
/// run of consecutive fragments starts and the bytes of every range), the beginning fragments
/// whose run can be handed on in parts (`candidates`), and the fragments that follow a gap and
/// do not begin a message (`headless`, the candidate orphans): a fragment is put in its place,
/// the message it may complete found and checked, a message that can start delivering in parts
/// found, and the orphans found, without shifting or walking what is held (perf-1, review item
/// S1 and the passes after it).
#[derive(Debug, Default)]
pub(crate) struct UnorderedData {
  keys: SerialKeys,
  runs: Runs,
  candidates: Candidates,
  headless: BTreeSet<u64>,
}

impl UnorderedData {
  pub(crate) fn len(&self) -> usize {
    self.runs.frags.len()
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.runs.frags.is_empty()
  }

  fn key(&self, tsn: u32) -> u64 {
    self.keys.key32(tsn)
  }

  fn get(&self, tsn: u32) -> Option<&ChunkPayloadData> {
    if self.is_empty() {
      return None;
    }
    self.runs.frags.get(&self.key(tsn)).filter(|c| c.tsn == tsn)
  }

  fn contains(&self, tsn: u32) -> bool {
    self.get(tsn).is_some()
  }

  /// Whether the fragment under `key` follows a gap and does not begin a message.
  fn fix_headless(&mut self, key: u64) {
    // Held and without the B bit after a gap: a run starts there that does not begin a
    // message, and the run before it (if any) does not end just before it.
    let headless = self.runs.run(key).is_some_and(|r| !r.begins)
      && self
        .runs
        .runs
        .range(..key)
        .next_back()
        .is_none_or(|(_, before)| before.last + 1 != key);
    if headless {
      self.headless.insert(key);
    } else {
      self.headless.remove(&key);
    }
  }

  /// The runs that may have changed around `key`, as candidates for partial delivery: a run
  /// that begins a message and does not end one.
  fn fix_around(&mut self, key: u64) {
    // No allocation, and each start looked at once (they are often the same key): this
    // runs for every unordered fragment.
    let starts = [
      Some(key),
      Some(key + 1),
      self.runs.run_start(key),
      key.checked_sub(1).and_then(|k| self.runs.run_start(k)),
      self.runs.run_start(key + 1),
    ];
    for (i, start) in starts.iter().enumerate() {
      let Some(start) = *start else {
        continue;
      };
      if starts[..i].contains(&Some(start)) {
        continue;
      }
      let bytes = self
        .runs
        .run(start)
        .is_some_and(|r| r.begins)
        .then(|| self.runs.run_at(start).0)
        .filter(|run| !run.ends)
        .map(|run| run.bytes);
      self.candidates.set(start, bytes);
    }
    self.fix_headless(key);
    self.fix_headless(key + 1);
  }

  /// Holds `chunk`; `false` when its TSN is held already.
  fn insert(&mut self, chunk: ChunkPayloadData) -> bool {
    if self.is_empty() {
      self.keys.reset();
    }
    let key = self.key(chunk.tsn);
    if !self.runs.insert(key, chunk) {
      return false;
    }
    self.keys.note(key);
    self.fix_around(key);
    true
  }

  fn remove_key(&mut self, key: u64) -> Option<ChunkPayloadData> {
    let chunk = self.runs.remove(key)?;
    self.fix_around(key);
    Some(chunk)
  }

  /// Takes out the fragment with `tsn`.
  fn remove(&mut self, tsn: u32) -> Option<ChunkPayloadData> {
    self.get(tsn)?;
    self.remove_key(self.key(tsn))
  }

  /// Takes out the fragments with keys `first..=last`.
  fn take_run(&mut self, first: u64, last: u64) -> Vec<ChunkPayloadData> {
    let keys: Vec<u64> = self
      .runs
      .frags
      .range(first..=last)
      .map(|(&k, _)| k)
      .collect();
    keys
      .into_iter()
      .filter_map(|key| self.remove_key(key))
      .collect()
  }

  /// Takes out every fragment whose TSN is at or before `tsn` in serial order.
  fn take_through(&mut self, tsn: u32) -> Vec<ChunkPayloadData> {
    if self.is_empty() {
      return vec![];
    }
    let last = self.key(tsn);
    let keys: Vec<u64> =
      self.runs.frags.range(..=last).map(|(&k, _)| k).collect();
    keys
      .into_iter()
      .filter_map(|key| self.remove_key(key))
      .collect()
  }

  fn clear(&mut self) -> Vec<ChunkPayloadData> {
    let taken = std::mem::take(self);
    taken.runs.frags.into_values().collect()
  }

  /// The fragments, by TSN.
  fn iter(&self) -> impl Iterator<Item = &ChunkPayloadData> {
    self.runs.frags.values()
  }

  /// The fragments from the one with `tsn` on, by TSN.
  fn iter_from(&self, tsn: u32) -> impl Iterator<Item = &ChunkPayloadData> {
    self.runs.frags.range(self.key(tsn)..).map(|(_, c)| c)
  }

  /// The highest TSN held.
  fn highest_tsn(&self) -> Option<u32> {
    self.runs.frags.last_key_value().map(|(_, c)| c.tsn)
  }

  /// The lowest TSN held.
  fn lowest_tsn(&self) -> Option<u32> {
    self.runs.frags.first_key_value().map(|(_, c)| c.tsn)
  }

  /// The lowest TSN of a fragment that follows a gap and does not begin a message.
  fn first_headless_tsn(&self) -> Option<u32> {
    let key = self.headless.first()?;
    self.runs.frags.get(key).map(|c| c.tsn)
  }

  /// The message the fragment with `tsn` may complete, if every fragment of it is held: the
  /// keys of its first and last fragments. Every complete message is taken out as soon as its
  /// last fragment arrives, so it is the run that holds `tsn`, when that run begins a message
  /// and ends one.
  fn complete_around(&self, tsn: u32) -> Option<(u64, u64)> {
    let start = self.runs.run_start(self.key(tsn))?;
    if !self.runs.run(start).is_some_and(|r| r.begins) {
      return None;
    }
    let (run, last) = self.runs.run_at(start);
    run.ends.then_some((start, last))
  }

  /// The TSN of the first beginning fragment (in TSN order) whose run, up to a gap, the next
  /// beginning fragment or an ending one, comes to `threshold` bytes.
  fn first_candidate(&mut self, threshold: usize) -> Option<u32> {
    let key = self.candidates.first(threshold)?;
    self.runs.frags.get(&key).map(|c| c.tsn)
  }

  /// Drops the fragments that follow a gap at or below `cumulative_tsn + 1` and do not begin
  /// a message, and every fragment after each of them without a gap or a beginning fragment
  /// (see [`ReassemblyQueue::discard_orphans`]); how many, and their bytes.
  fn discard_orphans(&mut self, cumulative_tsn: u32) -> (usize, usize) {
    if self.is_empty() {
      return (0, 0);
    }
    let limit = self.key(cumulative_tsn) + 1;
    let (mut count, mut bytes) = (0, 0);
    while let Some(&key) = self.headless.first() {
      if key > limit {
        break;
      }
      let mut next = key;
      while let Some(c) = self.runs.frags.get(&next) {
        if next != key && c.beginning_fragment {
          break;
        }
        if let Some(c) = self.remove_key(next) {
          count += 1;
          bytes += c.user_data.len();
        }
        next += 1;
      }
    }
    (count, bytes)
  }
}

/// What the queue's indexes hold of one message ([`ReassemblyQueue::note_ordered`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SetFacts {
  lowest: u64,
  highest: u64,
  /// The first fragment's TSN key, when it does not begin a message (and the message is not
  /// in partial delivery): a candidate orphan ([`ReassemblyQueue::discard_orphans`]).
  headless: Option<u64>,
  unfinished: bool,
}

/// Full reassembly queue state, lazily boxed inside [`ReassemblyQueue`] so idle streams and
/// streams that only receive in-order unfragmented ordered messages pay ~96 B instead of ~980 B.
#[derive(Default, Debug)]
pub(crate) struct ReassemblyQueueCore {
  pub(crate) si: StreamId,
  pub(crate) next_ssn: u16,
  /// expected SSN for next ordered chunk
  ///
  /// The ordered messages by Stream Sequence Number (Message Identifier with I-DATA), keyed
  /// by [`SerialKeys`] (`ordered_keys`): one arriving anywhere among them costs no shifting.
  pub(crate) ordered: BTreeMap<u64, Assembly>,
  /// Fast path for consecutive, in-order, unfragmented ordered messages starting at
  /// `next_mid` (I-DATA) / `next_ssn` (DATA): avoids allocating an `Assembly` and its
  /// internal `BTreeMap`/`AugTree` nodes (and avoids allocating the ~3.2 KiB `ordered`
  /// B-tree leaf node on idle streams that only exchanged DCEP OPEN/ACK).
  ready_ordered: VecDeque<(u64, ChunkPayloadData)>,
  ordered_keys: SerialKeys,
  /// Complete unordered messages, consumed strictly from the front by `read`.
  pub(crate) unordered: VecDeque<Chunks>,
  /// The fragments of unordered DATA messages not complete yet.
  pub(crate) unordered_chunks: UnorderedData,
  pub(crate) n_bytes: usize,
  /// Monotonic counter stamped onto each reassembled message so `read` can tell which of a
  /// ready ordered and a ready unordered message arrived first.
  next_arrival: u64,
  /// The association uses I-DATA (RFC 8260): messages are told apart by their Message
  /// Identifier and put together by Fragment Sequence Number. `ordered` is then kept in
  /// Message Identifier order.
  pub(crate) interleaved: bool,
  /// The Message Identifier of the next ordered message to deliver.
  pub(crate) next_mid: u32,
  /// The unordered I-DATA messages still incomplete, in Message Identifier order (keyed by
  /// `partial_keys`).
  unordered_partial: BTreeMap<u64, Assembly>,
  partial_keys: SerialKeys,
  /// Which of `unordered_partial` can start delivering in parts.
  partial_candidates: Candidates,
  /// Every TSN put in, extended (the indexes below compare TSNs in serial order).
  tsn_keys: SerialKeys,
  /// The ordered messages by key with their lowest TSN (`drop_superseded`), by highest TSN
  /// (`max_held_tsn`), by the TSN of a first fragment that does not begin a message
  /// (`discard_orphans`), and those incomplete (`forward_tsn_for_ordered`, `forward_mid`).
  ordered_lowest: AugTree,
  ordered_highest: BTreeSet<(u64, u64)>,
  ordered_headless: BTreeSet<(u64, u64)>,
  ordered_unfinished: BTreeSet<u64>,
  ordered_noted: FxHashMap<u64, SetFacts>,
  /// The same of the unordered I-DATA messages.
  partial_highest: BTreeSet<(u64, u64)>,
  partial_headless: BTreeSet<(u64, u64)>,
  partial_noted: FxHashMap<u64, SetFacts>,
  /// The message of this stream in partial delivery, if one is (RFC 9260 6.9): at most one
  /// per stream, and no other message of the stream is read until it ends (RFC 6458 3.1.4).
  partial: Option<Partial>,
  /// A partial delivery that ended without its last part, until the association reports it.
  partial_aborted: Option<PartialAbort>,
  /// Fragments dropped because they could never be part of a complete message
  /// ([`discard_orphans`](Self::discard_orphans)).
  pub(crate) orphans_dropped: usize,
  /// Passes over the queue for a FORWARD TSN or I-FORWARD-TSN entry
  /// ([`forward_tsn_for_ordered`](Self::forward_tsn_for_ordered),
  /// [`forward_mid`](Self::forward_mid)): the work a chunk costs, one pass per stream.
  pub(crate) forward_passes: usize,
  /// The work of putting received fragments and messages in their place: one for each
  /// insertion into a tree (a sorted vector moved every entry after the insertion point).
  /// What a peer sending fragments out of order costs.
  pub(crate) placement_work: usize,
}

impl ReassemblyQueueCore {
  /// Releases idle capacity in empty reassembly containers so quiescent streams do not
  /// pin heap buffers or empty B-tree root leaves.
  pub(crate) fn shrink_idle(&mut self) {
    if self.ready_ordered.is_empty() && self.ready_ordered.capacity() > 0 {
      self.ready_ordered = VecDeque::new();
    }
    if self.unordered.is_empty() && self.unordered.capacity() > 0 {
      self.unordered = VecDeque::new();
    }
    if self.ordered.is_empty() {
      self.ordered = BTreeMap::new();
      if self.ordered_noted.is_empty() && self.ordered_noted.capacity() > 0 {
        self.ordered_noted = FxHashMap::default();
      }
      if self.ordered_highest.is_empty() {
        self.ordered_highest = BTreeSet::new();
      }
      if self.ordered_headless.is_empty() {
        self.ordered_headless = BTreeSet::new();
      }
      if self.ordered_unfinished.is_empty() {
        self.ordered_unfinished = BTreeSet::new();
      }
    }
    if self.unordered_partial.is_empty() {
      self.unordered_partial = BTreeMap::new();
      if self.partial_noted.is_empty() && self.partial_noted.capacity() > 0 {
        self.partial_noted = FxHashMap::default();
      }
      if self.partial_highest.is_empty() {
        self.partial_highest = BTreeSet::new();
      }
      if self.partial_headless.is_empty() {
        self.partial_headless = BTreeSet::new();
      }
    }
  }

  /// From RFC 4960 Sec 6.5:
  ///   The Stream Sequence Number in all the streams MUST start from 0 when
  ///   the association is Established.  Also, when the Stream Sequence
  ///   Number reaches the value 65535 the next Stream Sequence Number MUST
  ///   be set to 0.
  pub(crate) fn new(si: StreamId) -> Self {
    ReassemblyQueueCore {
      si,
      next_ssn: 0, // From RFC 4960 Sec 6.5:
      ordered: BTreeMap::new(),
      ready_ordered: VecDeque::new(),
      ordered_keys: SerialKeys::default(),
      unordered: VecDeque::new(),
      unordered_chunks: UnorderedData::default(),
      n_bytes: 0,
      next_arrival: 0,
      interleaved: false,
      next_mid: 0,
      unordered_partial: BTreeMap::new(),
      partial_keys: SerialKeys::default(),
      partial_candidates: Candidates::default(),
      tsn_keys: SerialKeys::default(),
      ordered_lowest: AugTree::default(),
      ordered_highest: BTreeSet::new(),
      ordered_headless: BTreeSet::new(),
      ordered_unfinished: BTreeSet::new(),
      ordered_noted: FxHashMap::default(),
      partial_highest: BTreeSet::new(),
      partial_headless: BTreeSet::new(),
      partial_noted: FxHashMap::default(),
      partial: None,
      partial_aborted: None,
      orphans_dropped: 0,
      forward_passes: 0,
      placement_work: 0,
    }
  }

  fn chunk_into_chunks(arrival: u64, chunk: ChunkPayloadData) -> Chunks {
    let ssn = if chunk.i_data {
      chunk.mid as u16
    } else {
      chunk.stream_sequence_number
    };
    let mid = if chunk.i_data { chunk.mid } else { 0 };
    let ppi = chunk.payload_type;
    let ppid = chunk.ppid();
    Chunks {
      ssn,
      mid,
      ppi,
      ppid,
      chunks: vec![chunk],
      offset: 0,
      index: 0,
      arrival,
    }
  }

  /// Moves any fast-path unfragmented ordered chunks into `self.ordered` as full `Assembly`
  /// entries so cold-path operations (out-of-order arrivals, reneging, FORWARD-TSN, etc.)
  /// observe a single unified `self.ordered` map.
  fn flush_ready_ordered(&mut self) {
    while let Some((arrival, chunk)) = self.ready_ordered.pop_front() {
      if self.interleaved {
        let mid = chunk.mid;
        let key = self.ordered_place(0, mid);
        self.ordered_keys.note(key);
        let mut set = Assembly::new_interleaved(arrival, mid);
        set.insert_fragment(chunk);
        self.ordered.insert(key, set);
        self.note_ordered(key);
      } else {
        let ssn = chunk.stream_sequence_number;
        let key = self.ordered_place(ssn, 0);
        self.ordered_keys.note(key);
        let mut set = Assembly::new(arrival, ssn, chunk.payload_type);
        set.push(chunk);
        self.ordered.insert(key, set);
        self.note_ordered(key);
      }
    }
  }

  /// RFC 8260 2.2.3: an I-DATA chunk goes to the message its stream, U bit and Message
  /// Identifier name, at the place its Fragment Sequence Number gives it. Returns whether
  /// the message is complete with it.
  fn push_interleaved(&mut self, chunk: ChunkPayloadData) -> bool {
    let (mid, len) = (chunk.mid, chunk.user_data.len());
    if chunk.unordered {
      if chunk.beginning_fragment
        && chunk.ending_fragment
        && (self.unordered_partial.is_empty()
          || !self
            .unordered_partial
            .contains_key(&self.partial_keys.key32(mid)))
      {
        self.placement_work += 1;
        self.n_bytes += len;
        let arrival = self.next_arrival;
        self.next_arrival += 1;
        self
          .unordered
          .push_back(Self::chunk_into_chunks(arrival, chunk));
        return true;
      }
      if self.unordered_partial.is_empty() {
        self.partial_keys.reset();
      }
      let key = self.partial_keys.key32(mid);
      if !self.unordered_partial.contains_key(&key) {
        self.placement_work += 1;
        self.partial_keys.note(key);
        self
          .unordered_partial
          .insert(key, Assembly::new_interleaved(0, mid));
      }
      let Some(set) = self.unordered_partial.get_mut(&key) else {
        return false;
      };
      self.placement_work += 1;
      if !set.insert_fragment(chunk) {
        return false;
      }
      self.n_bytes += len;
      if !set.is_complete() {
        self.note_partial(key);
        return false;
      }
      let Some(mut set) = self.unordered_partial.remove(&key) else {
        return false;
      };
      self.note_partial(key);
      set.arrival = self.next_arrival;
      self.next_arrival += 1;
      self.unordered.push_back(set.into_chunks());
      return true;
    }

    if sna32lt(mid, self.next_mid) {
      return false;
    }
    // Fast path: in-order, unfragmented ordered message when `ordered` is empty.
    if chunk.beginning_fragment
      && chunk.ending_fragment
      && self.ordered.is_empty()
      && self.partial.is_none()
      && mid == self.next_mid.wrapping_add(self.ready_ordered.len() as u32)
    {
      self.placement_work += 1;
      self.n_bytes += len;
      let arrival = self.next_arrival;
      self.next_arrival += 1;
      self.ready_ordered.push_back((arrival, chunk));
      return true;
    }
    if !self.ready_ordered.is_empty() {
      self.flush_ready_ordered();
    }
    if chunk.beginning_fragment {
      let key = self.ordered_place(0, mid);
      self.drop_superseded(chunk.tsn, key);
    }
    let key = self.ordered_place(0, mid);
    if !self.ordered.contains_key(&key) {
      self.placement_work += 1;
      self.ordered_keys.note(key);
      self
        .ordered
        .insert(key, Assembly::new_interleaved(self.next_arrival, mid));
      self.next_arrival += 1;
    }
    let Some(set) = self.ordered.get_mut(&key) else {
      return false;
    };
    self.placement_work += 1;
    let inserted = set.insert_fragment(chunk);
    let complete = set.is_complete();
    self.note_ordered(key);
    if !inserted {
      return false;
    }
    self.n_bytes += len;
    complete
  }

  /// The key of the ordered message with Stream Sequence Number `ssn` (Message Identifier
  /// `mid` with I-DATA) in `ordered`.
  fn ordered_key(&self, ssn: u16, mid: u32) -> u64 {
    if self.interleaved {
      self.ordered_keys.key32(mid)
    } else {
      self.ordered_keys.key16(ssn)
    }
  }

  /// As [`ordered_key`](Self::ordered_key), for a message about to be put in (an empty map
  /// starts its keys afresh).
  fn ordered_place(&mut self, ssn: u16, mid: u32) -> u64 {
    if self.ordered.is_empty() {
      self.ordered_keys.reset();
    }
    self.ordered_key(ssn, mid)
  }

  /// The first fragment of an ordered message has arrived, with TSN `tsn`: drops what is held
  /// in front of it that a sender could not have sent. A sender transmits the ordered
  /// messages of a stream in the order of their numbers, each from its first fragment on, so
  /// within one use of a stream a message numbered after this one has TSNs above `tsn`, and
  /// this message has none below it. What is held against that came before a reset of the
  /// stream from a peer that sent queued data after its Sender's Last Assigned TSN with the
  /// stream's old numbers (RFC 6525 5.2.2 E2/E4 make it data of the stream as reset): kept,
  /// a message of it would be delivered in place of the next use's message with the same
  /// number, or be put together with it and never complete. `place` says where a set's
  /// number is against this message's: `Equal` for its own, `Greater` after it.
  fn drop_superseded(&mut self, tsn: u32, key: u64) {
    // `key` is this message's key in `ordered`: the messages after it are those with greater
    // keys. Found by their lowest TSN through `ordered_lowest`, not by a pass over every
    // message (perf-1: a peer sending first fragments made each one cost every message held).
    let (mut dropped, mut dropped_bytes) = (0, 0);
    if let Some(set) = self.ordered.get_mut(&key)
      && set.next_part.is_none()
    {
      let (count, bytes) = set.remove_below_tsn(tsn);
      dropped += count;
      dropped_bytes += bytes;
      if set.has_no_fragment() {
        self.ordered.remove(&key);
      }
      self.note_ordered(key);
    }
    let limit = self.tsn_keys.key32(tsn);
    while let Some(later) = self.ordered_lowest.first_after_below(key, limit) {
      if let Some(set) = self.ordered.remove(&later) {
        dropped += set.fragment_count();
        dropped_bytes += set.len();
      }
      self.note_ordered(later);
    }
    if dropped > 0 {
      self.subtract_num_bytes(dropped_bytes);
      self.orphans_dropped += dropped;
    }
  }

  /// Brings the indexes of the ordered message under `key` up to date (it may be gone): its
  /// lowest TSN (`ordered_lowest`), its highest (`ordered_highest`), whether it is incomplete
  /// (`ordered_unfinished`) and whether its first fragment does not begin a message
  /// (`ordered_headless`).
  fn note_ordered(&mut self, key: u64) {
    let noted = self.ordered.get(&key).map(|set| self.facts(set));
    self.note_ordered_facts(key, noted);
  }

  /// [`note_ordered`](Self::note_ordered) with the message's facts known (`None`: gone).
  fn note_ordered_facts(&mut self, key: u64, noted: Option<SetFacts>) {
    let old = self.ordered_noted.get(&key).copied();
    // Unchanged facts change no index. Every fragment notes its message, and rewriting
    // every index each time was most of what a fragment cost (the regression after
    // perf-1); only what changed is rewritten.
    if old == noted {
      return;
    }
    Self::reindex_set(
      key,
      old,
      noted,
      &mut self.ordered_highest,
      &mut self.ordered_headless,
      Some(&mut self.ordered_unfinished),
    );
    match noted {
      Some(facts) => {
        if old.is_none_or(|old| old.lowest != facts.lowest) {
          self.ordered_lowest.insert(key, 0, facts.lowest);
        }
        self.ordered_noted.insert(key, facts);
      }
      None => {
        self.ordered_lowest.remove(key);
        self.ordered_noted.remove(&key);
      }
    }
    indexed(1);
  }

  /// As [`note_ordered`](Self::note_ordered), for an unordered I-DATA message, with its
  /// candidacy for partial delivery.
  fn note_partial(&mut self, key: u64) {
    let noted = self.unordered_partial.get(&key).map(|set| self.facts(set));
    let old = self.partial_noted.get(&key).copied();
    if old != noted {
      Self::reindex_set(
        key,
        old,
        noted,
        &mut self.partial_highest,
        &mut self.partial_headless,
        None,
      );
      match noted {
        Some(facts) => self.partial_noted.insert(key, facts),
        None => self.partial_noted.remove(&key),
      };
      indexed(1);
    }
    let bytes = self
      .unordered_partial
      .get(&key)
      .and_then(Assembly::leading_run)
      .filter(|&(_, _, ends)| !ends)
      .map(|(_, bytes, _)| bytes);
    self.partial_candidates.set(key, bytes);
  }

  /// What the indexes hold of `set`, its TSNs as `tsn_keys` keys.
  fn facts(&self, set: &Assembly) -> SetFacts {
    Self::facts_of(&self.tsn_keys, set)
  }

  /// [`facts`](Self::facts), the first and last fragments looked up once each (every
  /// fragment notes its message).
  fn facts_of(tsn_keys: &SerialKeys, set: &Assembly) -> SetFacts {
    let key =
      |tsn: Option<u32>| tsn.map_or(u64::MAX, |tsn| tsn_keys.key32(tsn));
    let (first, last) = (set.first(), set.last());
    let (lowest, highest) = if set.by_fsn {
      (set.lowest_tsn(), set.highest_tsn())
    } else {
      // Keyed by TSN: the first and last fragments are the lowest and highest TSN.
      (first.map(|c| c.tsn), last.map(|c| c.tsn))
    };
    SetFacts {
      lowest: key(lowest),
      highest: key(highest),
      headless: first
        .filter(|c| !c.beginning_fragment && set.next_part.is_none())
        .map(|c| tsn_keys.key32(c.tsn)),
      unfinished: !set.complete_between(first, last),
    }
  }

  /// Moves the entries of the message under `key` in the indexes from what `old` says to
  /// what `new` says, touching only those that differ. Each index holds an entry exactly when
  /// the noted facts call for one (they are set and cleared together), so an unchanged fact's
  /// entry is already right.
  fn reindex_set(
    key: u64,
    old: Option<SetFacts>,
    new: Option<SetFacts>,
    highest: &mut BTreeSet<(u64, u64)>,
    headless: &mut BTreeSet<(u64, u64)>,
    unfinished: Option<&mut BTreeSet<u64>>,
  ) {
    let old_highest = old.map(|o| o.highest);
    let new_highest = new.map(|n| n.highest);
    // The new entry first, then the old: a set holding one entry is not emptied (and its
    // node freed) for every fragment.
    if old_highest != new_highest {
      if let Some(h) = new_highest {
        highest.insert((h, key));
        indexed(1);
      }
      if let Some(h) = old_highest {
        highest.remove(&(h, key));
        indexed(1);
      }
    }
    let old_headless = old.and_then(|o| o.headless);
    let new_headless = new.and_then(|n| n.headless);
    if old_headless != new_headless {
      if let Some(first) = new_headless {
        headless.insert((first, key));
        indexed(1);
      }
      if let Some(first) = old_headless {
        headless.remove(&(first, key));
        indexed(1);
      }
    }
    if let Some(unfinished) = unfinished {
      let was = old.is_some_and(|o| o.unfinished);
      let is = new.is_some_and(|n| n.unfinished);
      if was != is {
        if is {
          unfinished.insert(key);
        } else {
          unfinished.remove(&key);
        }
        indexed(1);
      }
    }
  }

  /// Every index of the ordered and the unordered I-DATA messages, afresh (after a change to
  /// many of them).
  fn note_all_sets(&mut self) {
    self.ordered_noted.clear();
    self.ordered_lowest.clear();
    self.ordered_highest.clear();
    self.ordered_headless.clear();
    self.ordered_unfinished.clear();
    for key in self.ordered.keys().copied().collect::<Vec<_>>() {
      self.note_ordered(key);
    }
    self.partial_noted.clear();
    self.partial_highest.clear();
    self.partial_headless.clear();
    self.partial_candidates.clear();
    for key in self.unordered_partial.keys().copied().collect::<Vec<_>>() {
      self.note_partial(key);
    }
  }

  /// Whether `chunk`, which no message in partial delivery takes, does not begin a message
  /// while the fragment that would come before it in its message has been received (every
  /// TSN up to `cum` has) and is not held with it: the start of its message went somewhere
  /// else, and nothing that can still arrive completes it.
  fn is_orphan(&self, chunk: &ChunkPayloadData, cum: u32) -> bool {
    if chunk.beginning_fragment || !sna32lte(chunk.tsn.wrapping_sub(1), cum) {
      return false;
    }
    let before = chunk.tsn.wrapping_sub(1);
    if self.interleaved {
      // A fragment of a message of which nothing is held: its earlier fragments, the
      // first included, have TSNs below its own, all received, and none is here.
      let mid = chunk.mid;
      return if chunk.unordered {
        !self
          .unordered_partial
          .get(&self.partial_keys.key32(mid))
          .is_some_and(|s| s.mid == mid)
      } else {
        !self.ready_ordered.iter().any(|(_, c)| c.mid == mid)
          && !self
            .ordered
            .get(&self.ordered_key(0, mid))
            .is_some_and(|s| s.mid == mid)
      };
    }
    if chunk.unordered {
      return !self.unordered_chunks.contains(before);
    }
    let ssn = chunk.stream_sequence_number;
    if let Some((_, c)) = self
      .ready_ordered
      .iter()
      .find(|(_, c)| c.stream_sequence_number == ssn)
    {
      return c.tsn != before;
    }
    match self.ordered.get(&self.ordered_key(ssn, 0)) {
      Some(s) if s.ssn == ssn => !s.holds_tsn(before),
      _ => true,
    }
  }

  /// Whether an ordered message is the next one to deliver, or one before it.
  fn is_due(&self, set: &Assembly) -> bool {
    if self.interleaved {
      sna32lte(set.mid, self.next_mid)
    } else {
      sna16lte(set.ssn, self.next_ssn)
    }
  }

  /// The ordered message `set` is delivered: the one after it is expected next.
  fn delivered(&mut self, ssn: u16, mid: u32) {
    if self.interleaved {
      if mid == self.next_mid {
        self.next_mid = self.next_mid.wrapping_add(1);
      }
    } else if ssn == self.next_ssn {
      self.next_ssn = self.next_ssn.wrapping_add(1);
    }
  }

  /// RFC 8260 2.3.1: an I-FORWARD-TSN entry. The messages of this stream up to `mid`,
  /// ordered or unordered as the entry says, will not be completed: their fragments are
  /// dropped, and the ordered messages after them are no longer held back.
  pub(crate) fn forward_mid(&mut self, unordered: bool, mid: u32) {
    self.forward_passes += 1;
    if self.partial.as_ref().is_some_and(|p| {
      p.unordered == unordered
        && sna32lte(p.set.mid, mid)
        && !p.set.remaining_complete()
    }) {
      self.abort_partial();
    }
    // The messages up to `mid`, found by key (the unordered ones) or among the incomplete
    // ordered ones: no pass over every message held (perf-1).
    let mut dropped = 0;
    if unordered {
      if !self.unordered_partial.is_empty() {
        let last = self.partial_keys.key32(mid);
        let keys: Vec<u64> = self
          .unordered_partial
          .range(..=last)
          .map(|(&k, _)| k)
          .collect();
        for key in keys {
          if let Some(s) = self.unordered_partial.remove(&key) {
            dropped += s.len();
          }
          self.note_partial(key);
        }
      }
    } else {
      if !self.ready_ordered.is_empty() {
        self.flush_ready_ordered();
      }
      if !self.ordered.is_empty() {
        let last = self.ordered_key(0, mid);
        let keys: Vec<u64> =
          self.ordered_unfinished.range(..=last).copied().collect();
        for key in keys {
          if let Some(s) = self.ordered.remove(&key) {
            dropped += s.len();
          }
          self.note_ordered(key);
        }
      }
      if sna32lte(self.next_mid, mid) {
        self.next_mid = mid.wrapping_add(1);
      }
    }
    self.subtract_num_bytes(dropped);
  }

  pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> bool {
    self.push_received(chunk, None)
  }

  /// As [`push`](Self::push), with the receiver's cumulative TSN before `chunk`: a fragment
  /// that can never be part of a complete message (see
  /// [`discard_orphans`](Self::discard_orphans)) is dropped instead of being held.
  pub(crate) fn push_received(
    &mut self,
    chunk: ChunkPayloadData,
    cumulative_tsn: Option<u32>,
  ) -> bool {
    if chunk.stream_identifier != self.si {
      return false;
    }
    let tsn_key = self.tsn_keys.key32(chunk.tsn);
    self.tsn_keys.note(tsn_key);
    let Some(chunk) = self.push_to_partial(chunk) else {
      return false;
    };
    if let Some(cum) = cumulative_tsn
      && self.is_orphan(&chunk, cum)
    {
      self.orphans_dropped += 1;
      return false;
    }
    if self.interleaved {
      return self.push_interleaved(chunk);
    }

    if chunk.unordered {
      let (tsn, len) = (chunk.tsn, chunk.user_data.len());
      // One lookup: the insertion refuses a TSN held already.
      if !self.unordered_chunks.insert(chunk) {
        return false;
      }
      self.n_bytes += len;
      self.placement_work += 1;

      // Find the message this chunk completes, if any, and append it to the
      // unordered array.
      if let Some(cset) = self.find_complete_unordered_chunk_set(tsn) {
        self.unordered.push_back(cset);
        return true;
      }

      false
    } else {
      // This is an ordered chunk
      if sna16lt(chunk.stream_sequence_number, self.next_ssn) {
        return false;
      }

      let ssn = chunk.stream_sequence_number;
      if chunk.beginning_fragment
        && chunk.ending_fragment
        && self.ordered.is_empty()
        && self.partial.is_none()
        && ssn == self.next_ssn.wrapping_add(self.ready_ordered.len() as u16)
      {
        self.n_bytes += chunk.user_data.len();
        self.placement_work += 1;
        let arrival = self.next_arrival;
        self.next_arrival += 1;
        self.ready_ordered.push_back((arrival, chunk));
        return true;
      }
      if !self.ready_ordered.is_empty() {
        self.flush_ready_ordered();
      }

      if chunk.beginning_fragment {
        let key = self.ordered_place(ssn, 0);
        self.drop_superseded(chunk.tsn, key);
      }

      self.n_bytes += chunk.user_data.len();

      // `ordered` is a map by SSN: the message's set is found, or put in, without
      // scanning or shifting the others.
      let ssn = chunk.stream_sequence_number;
      let key = self.ordered_place(ssn, 0);
      self.placement_work += 1;
      if let Some(s) = self.ordered.get_mut(&key)
        && s.ssn == ssn
      {
        // A fragment held already changes nothing (its facts included).
        if !s.push_fragment(chunk) {
          return false;
        }
        let facts = Self::facts_of(&self.tsn_keys, s);
        self.note_ordered_facts(key, Some(facts));
        return !facts.unfinished;
      }

      // If not found, create a new chunkSet and insert it in SSN order
      // (this branch is only reached for ordered chunks).
      let mut cset = Assembly::new(self.next_arrival, ssn, chunk.payload_type);
      self.next_arrival += 1;
      let ok = cset.push(chunk);
      self.placement_work += 1;
      self.ordered_keys.note(key);
      self.ordered.insert(key, cset);
      self.note_ordered(key);

      ok
    }
  }

  /// A fragment of the message in partial delivery goes to it; any other is given back.
  ///
  /// With I-DATA the message is named by its U bit and Message Identifier, and with DATA an
  /// ordered one by its Stream Sequence Number. An unordered DATA message has no number of
  /// its own, so a fragment belongs to it when it is the next TSN after the fragments it
  /// holds (RFC 9260 6.9: a message's fragments have consecutive TSNs) and does not begin
  /// a message; the fragments after it that are already held join it.
  fn push_to_partial(
    &mut self,
    chunk: ChunkPayloadData,
  ) -> Option<ChunkPayloadData> {
    let Some(p) = self.partial.as_mut() else {
      return Some(chunk);
    };
    let len = chunk.user_data.len();
    let next = p.set.next_part.unwrap_or_default();
    if self.interleaved {
      if chunk.unordered != p.unordered || chunk.mid != p.set.mid {
        return Some(chunk);
      }
      if sna32gte(chunk.fsn, next) && p.set.insert_fragment(chunk) {
        self.n_bytes += len;
      }
      return None;
    }
    if !p.unordered {
      if chunk.unordered || chunk.stream_sequence_number != p.set.ssn {
        return Some(chunk);
      }
      let before = p.set.fragment_count();
      if sna32gte(chunk.tsn, next) {
        p.set.push(chunk);
      }
      if p.set.fragment_count() > before {
        self.n_bytes += len;
      }
      return None;
    }
    if !chunk.unordered
      || chunk.beginning_fragment
      || p.set.expected_tail() != Some(chunk.tsn)
    {
      return Some(chunk);
    }
    p.set.append(chunk);
    self.n_bytes += len;
    // The fragments after it may have come first.
    while let Some(tsn) = p.set.expected_tail() {
      if self
        .unordered_chunks
        .get(tsn)
        .is_none_or(|c| c.beginning_fragment)
      {
        break;
      }
      let Some(c) = self.unordered_chunks.remove(tsn) else {
        break;
      };
      p.set.append(c);
    }
    None
  }

  /// Takes out the complete message that holds the fragment with `tsn`, if there is one.
  ///
  /// Every complete message is taken out as soon as its last fragment arrives, so a new
  /// fragment can complete only the message it belongs to: the one from the nearest
  /// beginning fragment at or before it to the nearest ending fragment at or after it, if
  /// the TSNs between them are all held. Each step is a binary search, so a peer sending
  /// many fragments that never complete costs no rescan of what is already held.
  pub(crate) fn find_complete_unordered_chunk_set(
    &mut self,
    tsn: u32,
  ) -> Option<Chunks> {
    let (begin, end) = self.unordered_chunks.complete_around(tsn)?;
    let chunks = self.unordered_chunks.take_run(begin, end);
    let arrival = self.next_arrival;
    self.next_arrival += 1;
    Some(Chunks::new(arrival, 0, chunks[0].payload_type, chunks))
  }

  pub(crate) fn is_readable(&self) -> bool {
    // No other message of a stream is read while one is in partial delivery (RFC 6458
    // 3.1.4, 8.1.20).
    if self.partial.is_some() {
      return false;
    }
    // Check unordered first
    if !self.unordered.is_empty() {
      // The chunk sets in self.unordered should all be complete.
      return true;
    }

    // Check ordered sets
    if !self.ready_ordered.is_empty() {
      return true;
    }
    if let Some(cset) = self.ordered.values().next()
      && cset.is_complete()
      && self.is_due(cset)
    {
      return true;
    }
    false
  }

  fn readable_unordered_chunks(&self) -> Option<&Chunks> {
    self.unordered.front()
  }

  fn readable_ordered_chunks(&self) -> Option<&Assembly> {
    let ordered = self.ordered.values().next();
    if let Some(chunks) = ordered {
      if !chunks.is_complete() {
        return None;
      }
      if !self.is_due(chunks) {
        return None;
      }
      Some(chunks)
    } else {
      None
    }
  }

  pub(crate) fn read(&mut self) -> Option<Chunks> {
    if self.partial.is_some() {
      return None;
    }
    if let Some(&(ordered_arrival, _)) = self.ready_ordered.front() {
      let take_unordered = self
        .unordered
        .front()
        .is_some_and(|u| u.arrival < ordered_arrival);
      let chunks = if take_unordered {
        self.unordered.pop_front()?
      } else {
        let (arrival, chunk) = self.ready_ordered.pop_front()?;
        self.delivered(chunk.stream_sequence_number, chunk.mid);
        Self::chunk_into_chunks(arrival, chunk)
      };
      self.subtract_num_bytes(chunks.len());
      return Some(chunks);
    }
    let chunks = if let (Some(unordered_chunks), Some(ordered_chunks)) = (
      self.readable_unordered_chunks(),
      self.readable_ordered_chunks(),
    ) {
      if unordered_chunks.arrival < ordered_chunks.arrival {
        self.unordered.pop_front()?
      } else {
        let (ssn, mid) = (ordered_chunks.ssn, ordered_chunks.mid);
        self.delivered(ssn, mid);
        let (key, set) = self.ordered.pop_first()?;
        self.note_ordered(key);
        set.into_chunks()
      }
    } else {
      // Check unordered first
      if !self.unordered.is_empty() {
        self.unordered.pop_front()?
      } else {
        // Now, check ordered
        let chunks = self.ordered.values().next()?;
        if !chunks.is_complete() {
          return None;
        }
        if !self.is_due(chunks) {
          return None;
        }
        let (ssn, mid) = (chunks.ssn, chunks.mid);
        self.delivered(ssn, mid);
        let (key, set) = self.ordered.pop_first()?;
        self.note_ordered(key);
        set.into_chunks()
      }
    };

    self.subtract_num_bytes(chunks.len());

    Some(chunks)
  }

  /// Use last_ssn to locate a chunkSet then remove it if the set has
  /// not been complete
  pub(crate) fn forward_tsn_for_ordered(&mut self, last_ssn: u16) {
    self.forward_passes += 1;
    if !self.ready_ordered.is_empty() {
      self.flush_ready_ordered();
    }
    if self.partial.as_ref().is_some_and(|p| {
      !p.unordered
        && sna16lte(p.set.ssn, last_ssn)
        && !p.set.remaining_complete()
    }) {
      self.abort_partial();
    }
    // The incomplete messages up to `last_ssn`, from their index: no pass over every message
    // held for each FORWARD TSN (perf-1).
    let mut num_bytes = 0;
    if !self.ordered.is_empty() {
      let last = self.ordered_key(last_ssn, 0);
      let keys: Vec<u64> =
        self.ordered_unfinished.range(..=last).copied().collect();
      for key in keys {
        if let Some(s) = self.ordered.remove(&key) {
          num_bytes += s.len();
        }
        self.note_ordered(key);
      }
    }
    self.subtract_num_bytes(num_bytes);

    // Finally, forward next_ssn
    if sna16lte(self.next_ssn, last_ssn) {
      self.next_ssn = last_ssn.wrapping_add(1);
    }
  }

  /// Remove all fragments in the unordered sets that contains chunks
  /// equal to or older than `new_cumulative_tsn`.
  /// We know all sets in the r.unordered are complete ones.
  /// Just remove chunks that are equal to or older than new_cumulative_tsn
  /// from the unordered_chunks
  pub(crate) fn forward_tsn_for_unordered(&mut self, new_cumulative_tsn: u32) {
    // RFC 3758 3.6: the fragment the unordered message in partial delivery needs next is
    // skipped (were it received, it would be with the message), so it will not be
    // completed.
    if self.partial.as_ref().is_some_and(|p| {
      p.unordered
        && !p.set.by_fsn
        && p
          .set
          .expected_tail()
          .is_some_and(|tsn| sna32lte(tsn, new_cumulative_tsn))
    }) {
      self.abort_partial();
    }
    for c in self.unordered_chunks.take_through(new_cumulative_tsn) {
      self.subtract_num_bytes(c.user_data.len());
    }
  }

  /// Whether `reset_sequence_numbers` changes what the queue holds or delivers (it always
  /// sets the next sequence numbers to 0): messages by number, unordered fragments, or a
  /// message read in parts that cannot be completed.
  pub(crate) fn reset_changes_held_data(&self) -> bool {
    !self.ready_ordered.is_empty()
      || !self.ordered.is_empty()
      || !self.unordered_chunks.is_empty()
      || !self.unordered_partial.is_empty()
      || self
        .partial
        .as_ref()
        .is_some_and(|p| !p.set.remaining_complete())
  }

  /// RFC 6525 5.2.4 G4, G5 and 5.2.7 H5: the TSNs and Stream Sequence Numbers start over.
  /// As after a FORWARD TSN past everything received, the messages that are complete are
  /// delivered, in their order, and the fragments of the others are dropped; the next
  /// ordered message expected has sequence number 0.
  pub(crate) fn reset_sequence_numbers(&mut self) {
    if self
      .partial
      .as_ref()
      .is_some_and(|p| !p.set.remaining_complete())
    {
      self.abort_partial();
    }
    for (arrival, chunk) in self.ready_ordered.drain(..) {
      self
        .unordered
        .push_back(Self::chunk_into_chunks(arrival, chunk));
    }
    let mut dropped = 0;
    for set in std::mem::take(&mut self.ordered).into_values() {
      if set.is_complete() {
        // Readable whatever its number: the numbers before it will not come.
        self.unordered.push_back(set.into_chunks());
      } else {
        dropped += set.len();
      }
    }
    dropped += self
      .unordered_chunks
      .clear()
      .iter()
      .map(|c| c.user_data.len())
      .sum::<usize>();
    dropped += std::mem::take(&mut self.unordered_partial)
      .values()
      .map(|s| s.len())
      .sum::<usize>();
    self.note_all_sets();
    self.subtract_num_bytes(dropped);
    self.next_ssn = 0;
    self.next_mid = 0;
  }

  /// Drops the fragments that can never be part of a complete message, `cumulative_tsn`
  /// being the receiver's cumulative TSN, and returns how many fragments were dropped.
  ///
  /// A message's first fragment has the B bit and the lowest TSN of the message: with DATA
  /// its fragments take consecutive TSNs (RFC 9260 6.9, step 2), with I-DATA they are sent in
  /// Fragment Sequence Number order, each with a TSN above the one before (RFC 8260 2.1).
  /// So a fragment that does not begin a message, when every TSN below it has been received
  /// and none of them is held with it, belongs to a message whose start went somewhere else:
  /// nothing that can still arrive completes it. A peer that resets a stream before the
  /// message it is sending on it has all its TSNs sends exactly that: the rest of the message
  /// comes after the reset's Sender's Last Assigned TSN, and RFC 6525 5.2.2 E2/E4 makes it
  /// data of the stream as it is after the reset. Kept, such fragments would sit in front of
  /// the messages of whatever uses the stream next: the next message with the same Stream
  /// Sequence Number (or Message Identifier) would be put together with them and never
  /// complete, and every ordered message after it would wait behind it for good, all of
  /// them acknowledged.
  ///
  /// The message in partial delivery is not looked at: its earlier fragments were read.
  pub(crate) fn discard_orphans(&mut self, cumulative_tsn: u32) -> usize {
    // The candidates come from indexes, by the TSN of their first fragment: no pass over
    // every message and fragment held each time the cumulative TSN jumps (perf-1).
    let mut dropped_bytes = 0;
    let mut dropped = 0;
    let limit = self.tsn_keys.key32(cumulative_tsn) + 1;

    if self.interleaved {
      // One set is one message (one Message Identifier): its fragment with the lowest
      // FSN is the earliest sent of those held. Without the B bit, and with every TSN
      // below it received, the first fragment went elsewhere.
      while let Some(&(first, key)) = self.partial_headless.first() {
        if first > limit {
          break;
        }
        if let Some(s) = self.unordered_partial.remove(&key) {
          dropped += s.fragment_count();
          dropped_bytes += s.len();
        }
        self.note_partial(key);
      }
      while let Some(&(first, key)) = self.ordered_headless.first() {
        if first > limit {
          break;
        }
        if let Some(s) = self.ordered.remove(&key) {
          dropped += s.fragment_count();
          dropped_bytes += s.len();
        }
        self.note_ordered(key);
      }
    } else {
      // Ordered: a set holds the fragments with one Stream Sequence Number, and may hold
      // the orphaned rest of an earlier message that had the same number in front of a
      // later message's fragments. Its leading fragments up to the first B bit go when
      // the TSN before the first of them has been received: it is not in the set.
      while let Some(&(first, key)) = self.ordered_headless.first() {
        if first > limit {
          break;
        }
        if let Some(set) = self.ordered.get_mut(&key) {
          for c in set.take_until_beginning() {
            dropped += 1;
            dropped_bytes += c.user_data.len();
          }
          if let Some(c) = set.first() {
            // What is left is another message: its own protocol identifier.
            let (ppi, ppid) = (c.payload_type, c.ppid());
            set.ppi = ppi;
            set.ppid = ppid;
          }
          if set.has_no_fragment() {
            self.ordered.remove(&key);
          }
        }
        self.note_ordered(key);
      }

      // Unordered: a fragment without the B bit whose TSN before it was received and is
      // not held here, and the fragments that follow it without a gap or a B bit.
      let (count, bytes) =
        self.unordered_chunks.discard_orphans(cumulative_tsn);
      dropped += count;
      dropped_bytes += bytes;
    }
    self.subtract_num_bytes(dropped_bytes);
    self.orphans_dropped += dropped;
    dropped
  }

  /// Where the chunk with `tsn` is held for reordering, if it is: in a message that is not
  /// readable whole (incomplete, or complete but not the next ordered message) and not in
  /// partial delivery (RFC 9260 6.9). A chunk of a message the application can read now,
  /// or has read part of, is not.
  fn held_for_reordering(&self, tsn: u32) -> Option<HeldAt> {
    // A pass over the messages: what `held_at_the_top` spares the renege (counted).
    walked(self.ordered.len() + self.unordered_partial.len());
    for (i, (&set, s)) in self.ordered.iter().enumerate() {
      // With I-DATA the fragments are in FSN order, which is their TSN order too: the
      // sender numbers a message's fragments in sequence (RFC 8260 2.1).
      if s.holds_tsn(tsn) {
        let readable = i == 0 && s.is_complete() && self.is_due(s);
        return (!readable && s.next_part.is_none())
          .then_some(HeldAt::Ordered { set });
      }
    }
    if self.unordered_chunks.contains(tsn) {
      return Some(HeldAt::Unordered);
    }
    for (&set, s) in &self.unordered_partial {
      if s.holds_tsn(tsn) {
        return Some(HeldAt::UnorderedInterleaved { set });
      }
    }
    None
  }

  /// The highest TSN held for reordering (see `held_for_reordering`), from the indexes: the
  /// highest of the unordered DATA fragments, of the unordered I-DATA messages and of the
  /// ordered messages but the one the application can read whole (perf-1: a closed window
  /// with the renege setting asked every message for each TSN from the top).
  pub(crate) fn max_held_tsn(&self) -> Option<u32> {
    let mut best: Option<(u64, u32)> = None;
    let mut consider = |tsn: Option<u32>| {
      if let Some(tsn) = tsn {
        let key = self.tsn_keys.key32(tsn);
        if best.is_none_or(|(k, _)| key > k) {
          best = Some((key, tsn));
        }
      }
    };
    consider(self.unordered_chunks.highest_tsn());
    if let Some(&(_, key)) = self.partial_highest.last() {
      consider(
        self
          .unordered_partial
          .get(&key)
          .and_then(Assembly::highest_tsn),
      );
    }
    for (_, chunk) in self.ready_ordered.iter().skip(1) {
      consider(Some(chunk.tsn));
    }
    let front = self.ordered.keys().next().copied();
    for &(_, key) in self.ordered_highest.iter().rev().take(2) {
      let Some(set) = self.ordered.get(&key) else {
        continue;
      };
      let readable =
        Some(key) == front && set.is_complete() && self.is_due(set);
      if !readable {
        consider(set.highest_tsn());
        break;
      }
    }
    best.map(|(_, tsn)| tsn)
  }

  /// The lowest TSN at which a FORWARD TSN changes this queue
  /// ([`forward_tsn_for_unordered`](Self::forward_tsn_for_unordered)): the lowest unordered
  /// DATA fragment held, or the fragment an unordered DATA message in partial delivery needs
  /// next. A FORWARD TSN whose new cumulative TSN is before it changes nothing here (perf-1:
  /// each FORWARD TSN visited every stream holding data).
  pub(crate) fn unordered_forward_tsn(&self) -> Option<u32> {
    let partial = self
      .partial
      .as_ref()
      .filter(|p| p.unordered && !p.set.by_fsn)
      .and_then(|p| p.set.expected_tail());
    match (self.unordered_chunks.lowest_tsn(), partial) {
      (Some(a), Some(b)) => Some(if sna32lt(b, a) { b } else { a }),
      (a, b) => a.or(b),
    }
  }

  /// The lowest TSN of a fragment that may be an orphan ([`discard_orphans`](Self::discard_orphans)):
  /// one that does not begin a message, first of its message or after a gap. The queue has
  /// orphans to drop only once the cumulative TSN reaches the TSN before it.
  pub(crate) fn orphan_candidate_tsn(&self) -> Option<u32> {
    let mut best: Option<(u64, u32)> = None;
    let mut consider = |tsn: Option<u32>| {
      if let Some(tsn) = tsn {
        let key = self.tsn_keys.key32(tsn);
        if best.is_none_or(|(k, _)| key < k) {
          best = Some((key, tsn));
        }
      }
    };
    consider(self.unordered_chunks.first_headless_tsn());
    if let Some(&(_, key)) = self.ordered_headless.first() {
      consider(
        self
          .ordered
          .get(&key)
          .and_then(|s| s.first())
          .map(|c| c.tsn),
      );
    }
    if let Some(&(_, key)) = self.partial_headless.first() {
      consider(
        self
          .unordered_partial
          .get(&key)
          .and_then(|s| s.first())
          .map(|c| c.tsn),
      );
    }
    best.map(|(_, tsn)| tsn)
  }

  /// Where the chunk with `tsn` is held for reordering, when it is the highest of its kind
  /// (as [`max_held_tsn`](Self::max_held_tsn) finds it): found from the indexes.
  fn held_at_the_top(&self, tsn: u32) -> Option<HeldAt> {
    if self.unordered_chunks.highest_tsn() == Some(tsn) {
      return Some(HeldAt::Unordered);
    }
    if let Some(&(_, set)) = self.partial_highest.last()
      && self
        .unordered_partial
        .get(&set)
        .and_then(Assembly::highest_tsn)
        == Some(tsn)
    {
      return Some(HeldAt::UnorderedInterleaved { set });
    }
    let front = self.ordered.keys().next().copied();
    for &(_, set) in self.ordered_highest.iter().rev().take(2) {
      let Some(s) = self.ordered.get(&set) else {
        continue;
      };
      if s.highest_tsn() == Some(tsn) {
        let readable = Some(set) == front && s.is_complete() && self.is_due(s);
        return (!readable).then_some(HeldAt::Ordered { set });
      }
    }
    None
  }

  /// Whether the chunk with `tsn` is held for reordering (see `held_for_reordering`).
  pub(crate) fn is_held_for_reordering(&self, tsn: u32) -> bool {
    self.ready_ordered.iter().skip(1).any(|(_, c)| c.tsn == tsn)
      || self.held_for_reordering(tsn).is_some()
  }

  /// Drops the chunk with `tsn` if it is held for reordering (see `held_for_reordering`):
  /// RFC 9260 6.2, a receiver whose window is closed dropping "the largest TSN held for
  /// reordering" to take a chunk that fills a gap. Returns its user data's length.
  pub(crate) fn remove_held(&mut self, tsn: u32) -> Option<usize> {
    if self.ready_ordered.iter().skip(1).any(|(_, c)| c.tsn == tsn) {
      self.flush_ready_ordered();
    }
    let at = match self.held_at_the_top(tsn) {
      Some(at) => Some(at),
      None => self.held_for_reordering(tsn),
    };
    let chunk = match at? {
      HeldAt::Ordered { set } => {
        let s = self.ordered.get_mut(&set)?;
        let c = s.remove_tsn(tsn)?;
        if s.has_no_fragment() {
          self.ordered.remove(&set);
        }
        self.note_ordered(set);
        c
      }
      HeldAt::Unordered => self.unordered_chunks.remove(tsn)?,
      HeldAt::UnorderedInterleaved { set } => {
        let s = self.unordered_partial.get_mut(&set)?;
        let c = s.remove_tsn(tsn)?;
        if s.has_no_fragment() {
          self.unordered_partial.remove(&set);
        }
        self.note_partial(set);
        c
      }
    };
    let n = chunk.user_data.len();
    self.subtract_num_bytes(n);
    Some(n)
  }

  pub(crate) fn subtract_num_bytes(&mut self, n_bytes: usize) {
    if self.n_bytes >= n_bytes {
      self.n_bytes -= n_bytes;
    } else {
      self.n_bytes = 0;
    }
  }

  pub(crate) fn get_num_bytes(&self) -> usize {
    self.n_bytes
  }

  /// Ends the partial delivery under way without its last part, dropping what is held of it.
  fn abort_partial(&mut self) {
    if let Some(p) = self.partial.take() {
      self.subtract_num_bytes(p.set.len());
      self.partial_aborted = Some(PartialAbort {
        unordered: p.unordered,
        sequence: if p.set.by_fsn {
          p.set.mid
        } else {
          u32::from(p.set.ssn)
        },
      });
    }
  }

  /// The partial delivery that ended without its last part since the last call, if one did.
  pub(crate) fn take_partial_abort(&mut self) -> Option<PartialAbort> {
    self.partial_aborted.take()
  }

  /// Whether a message of this stream is in partial delivery.
  pub(crate) fn in_partial_delivery(&self) -> bool {
    self.partial.is_some()
  }

  /// Whether the queue holds a message the application has not read all of and that is all
  /// here: a complete message that is readable, or the rest of the one in partial delivery.
  pub(crate) fn holds_whole_message(&self) -> bool {
    self.is_readable()
      || self
        .partial
        .as_ref()
        .is_some_and(|p| p.set.remaining_complete())
  }

  /// The message that can start delivering in parts: one whose fragments from the first
  /// on, without a gap, come to `threshold` bytes or more. Ordered, only the one that is
  /// due (the next Stream Sequence Number or Message Identifier); unordered, the first such.
  fn part_candidate(&mut self, threshold: usize) -> Option<PartCandidate> {
    // This runs after every DATA chunk (`Association::reindex_stream`), so nothing here
    // walks the fragments or the messages held (perf-1): a candidate's leading fragments
    // come to `threshold` bytes, all of them held, so with fewer held there is none; a
    // message's leading run is kept up to date as fragments come (`Assembly::leading_run`);
    // the unordered messages that can start are indexed by their run's bytes
    // (`Candidates`), the unordered DATA ones by their segment (`UnorderedData`).
    if self.n_bytes < threshold {
      return None;
    }
    if let Some(set) = self.ordered.values().next()
      && self.is_due(set)
      && set
        .leading_run()
        .is_some_and(|(_, bytes, ends)| !ends && bytes >= threshold)
    {
      return Some(PartCandidate::Ordered);
    }
    if let Some(key) = self.partial_candidates.first(threshold) {
      return Some(PartCandidate::UnorderedInterleaved(key));
    }
    if let Some(tsn) = self.unordered_chunks.first_candidate(threshold) {
      return Some(PartCandidate::UnorderedData(tsn));
    }
    None
  }

  /// Whether [`read_part`](Self::read_part) with this `threshold` has something to return.
  pub(crate) fn part_readable(&mut self, threshold: usize) -> bool {
    match &self.partial {
      // Whether the next fragment to read is held: its run, not how long it is.
      Some(p) => p.set.leading_run().is_some(),
      None => {
        self.is_readable() || self.part_candidate(threshold.max(1)).is_some()
      }
    }
  }

  /// RFC 9260 6.9, the partial delivery API: the next part of a message on this stream.
  ///
  /// While a message is in partial delivery, the fragments of it that follow the last part
  /// read without a gap. Otherwise a complete message, whole, as [`read`](Self::read) gives
  /// it; and failing that the first fragments of a message that come to `threshold` bytes
  /// (the partial delivery point, RFC 6458 8.1.21), which puts it in partial delivery.
  pub(crate) fn read_part(&mut self, threshold: usize) -> Option<MessagePart> {
    if let Some(p) = self.partial.as_mut() {
      let (taken, ends) = p.set.take_leading()?;
      let chunks = p.set.part(taken);
      let unordered = p.unordered;
      if ends {
        self.partial = None;
      }
      self.subtract_num_bytes(chunks.len());
      return Some(MessagePart {
        chunks,
        unordered,
        first: false,
        end_of_record: ends,
      });
    }
    if self.is_readable() {
      let chunks = self.read()?;
      let unordered = chunks.chunks.first().is_some_and(|c| c.unordered);
      return Some(MessagePart {
        chunks,
        unordered,
        first: true,
        end_of_record: true,
      });
    }
    let (mut set, unordered) = match self.part_candidate(threshold.max(1))? {
      PartCandidate::Ordered => {
        let (key, set) = self.ordered.pop_first()?;
        self.note_ordered(key);
        // The messages after it are due once it ends.
        self.delivered(set.ssn, set.mid);
        (set, false)
      }
      PartCandidate::UnorderedInterleaved(key) => {
        let set = self.unordered_partial.remove(&key)?;
        self.note_partial(key);
        (set, true)
      }
      PartCandidate::UnorderedData(begin) => {
        // The first fragment and those after it without a gap, a B bit or an E bit.
        let count = self
          .unordered_chunks
          .iter_from(begin)
          .enumerate()
          .take_while(|(i, c)| {
            c.tsn == begin.wrapping_add(*i as u32)
              && (*i == 0 || (!c.beginning_fragment && !c.ending_fragment))
          })
          .count();
        let first = self.unordered_chunks.key(begin);
        let run = self
          .unordered_chunks
          .take_run(first, first + count.saturating_sub(1) as u64);
        let arrival = self.next_arrival;
        self.next_arrival += 1;
        (Assembly::from_run(arrival, run), true)
      }
    };
    let (taken, ends) = set.take_leading()?;
    let chunks = set.part(taken);
    self.subtract_num_bytes(chunks.len());
    if !ends {
      self.partial = Some(Partial { set, unordered });
    }
    Some(MessagePart {
      chunks,
      unordered,
      first: true,
      end_of_record: ends,
    })
  }

  /// Like [`read_part`](Self::read_part), but returns a complete single-chunk message
  /// directly as [`ReadyMessagePart::Whole`] without allocating a `Vec<ChunkPayloadData>`.
  pub(crate) fn read_part_payload(
    &mut self,
    threshold: usize,
  ) -> Option<ReadyMessagePart> {
    if self.partial.is_none()
      && let Some(&(ordered_arrival, _)) = self.ready_ordered.front()
      && !self
        .unordered
        .front()
        .is_some_and(|u| u.arrival < ordered_arrival)
    {
      let (_, chunk) = self.ready_ordered.pop_front()?;
      let len = chunk.user_data.len();
      self.delivered(chunk.stream_sequence_number, chunk.mid);
      self.subtract_num_bytes(len);
      let ppid = chunk.ppid();
      return Some(ReadyMessagePart::Whole {
        ppi: chunk.payload_type,
        ppid,
        unordered: false,
        payload: chunk.user_data,
      });
    }
    self.read_part(threshold).map(ReadyMessagePart::Part)
  }

  /// Whether the queue holds no fragment and no message, and no message is in partial
  /// delivery (one whose next fragment is still to come has to hear of a FORWARD TSN).
  pub(crate) fn is_empty(&self) -> bool {
    self.n_bytes == 0
      && self.partial.is_none()
      && self.ready_ordered.is_empty()
      && self.ordered.is_empty()
      && self.unordered.is_empty()
      && self.unordered_chunks.is_empty()
      && self.unordered_partial.is_empty()
  }
}

/// Compact per-stream reassembly queue wrapper.
///
/// In-order, unfragmented ordered messages (including DCEP OPEN/ACK and typical ordered data
/// channels) stay in the inline `ready_ordered` ring without ever allocating the ~900 B
/// [`ReassemblyQueueCore`] needed for out-of-order, fragmented, unordered, or partial delivery.
/// On idle streams (`shrink_idle`), an empty `core` is dropped back to `None`.
#[derive(Debug, Default)]
pub(crate) struct ReassemblyQueue {
  pub(crate) si: StreamId,
  next_ssn: u16,
  interleaved: bool,
  next_mid: u32,
  n_bytes: usize,
  orphans_dropped: usize,
  forward_passes: usize,
  placement_work: usize,
  ready_ordered: VecDeque<(u64, ChunkPayloadData)>,
  next_arrival: u64,
  core: Option<Box<ReassemblyQueueCore>>,
}

impl ReassemblyQueue {
  pub(crate) fn new(si: StreamId) -> Self {
    Self {
      si,
      next_ssn: 0,
      interleaved: false,
      next_mid: 0,
      n_bytes: 0,
      orphans_dropped: 0,
      forward_passes: 0,
      placement_work: 0,
      ready_ordered: VecDeque::new(),
      next_arrival: 0,
      core: None,
    }
  }

  #[inline]
  pub(crate) fn is_interleaved(&self) -> bool {
    match self.core.as_deref() {
      Some(c) => c.interleaved,
      None => self.interleaved,
    }
  }

  #[inline]
  pub(crate) fn set_interleaved(&mut self, interleaved: bool) {
    self.interleaved = interleaved;
    if let Some(c) = self.core.as_deref_mut() {
      c.interleaved = interleaved;
    }
  }

  #[inline]
  pub(crate) fn orphans_dropped(&self) -> usize {
    match self.core.as_deref() {
      Some(c) => c.orphans_dropped,
      None => self.orphans_dropped,
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn next_ssn(&self) -> u16 {
    match self.core.as_deref() {
      Some(c) => c.next_ssn,
      None => self.next_ssn,
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn set_next_ssn(&mut self, next_ssn: u16) {
    self.next_ssn = next_ssn;
    if let Some(c) = self.core.as_deref_mut() {
      c.next_ssn = next_ssn;
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn next_mid(&self) -> u32 {
    match self.core.as_deref() {
      Some(c) => c.next_mid,
      None => self.next_mid,
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn set_next_mid(&mut self, next_mid: u32) {
    self.next_mid = next_mid;
    if let Some(c) = self.core.as_deref_mut() {
      c.next_mid = next_mid;
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn forward_passes(&self) -> usize {
    match self.core.as_deref() {
      Some(c) => c.forward_passes,
      None => self.forward_passes,
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn placement_work(&self) -> usize {
    match self.core.as_deref() {
      Some(c) => c.placement_work,
      None => self.placement_work,
    }
  }

  #[cold]
  #[inline(never)]
  fn materialize_core(&mut self) -> &mut ReassemblyQueueCore {
    let mut c = Box::new(ReassemblyQueueCore::new(self.si));
    c.next_ssn = self.next_ssn;
    c.interleaved = self.interleaved;
    c.next_mid = self.next_mid;
    c.n_bytes = self.n_bytes;
    c.orphans_dropped = self.orphans_dropped;
    c.forward_passes = self.forward_passes;
    c.placement_work = self.placement_work;
    c.next_arrival = self.next_arrival;
    c.ready_ordered = std::mem::take(&mut self.ready_ordered);
    self.core.insert(c)
  }

  #[inline]
  fn core_mut(&mut self) -> &mut ReassemblyQueueCore {
    if self.core.is_some() {
      return self.core.as_deref_mut().expect("core materialized");
    }
    self.materialize_core()
  }

  pub(crate) fn shrink_idle(&mut self) {
    if self.ready_ordered.is_empty() && self.ready_ordered.capacity() > 0 {
      self.ready_ordered = VecDeque::new();
    }
    if let Some(c) = self.core.as_deref_mut() {
      c.shrink_idle();
      if c.is_empty() && c.partial_aborted.is_none() {
        self.next_ssn = c.next_ssn;
        self.interleaved = c.interleaved;
        self.next_mid = c.next_mid;
        self.n_bytes = c.n_bytes;
        self.orphans_dropped = c.orphans_dropped;
        self.forward_passes = c.forward_passes;
        self.placement_work = c.placement_work;
        self.next_arrival = c.next_arrival;
        self.core = None;
      }
    }
  }

  #[inline]
  pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> bool {
    self.push_received(chunk, None)
  }

  #[inline]
  pub(crate) fn push_received(
    &mut self,
    chunk: ChunkPayloadData,
    cumulative_tsn: Option<u32>,
  ) -> bool {
    if let Some(c) = self.core.as_deref_mut() {
      return c.push_received(chunk, cumulative_tsn);
    }
    if chunk.stream_identifier != self.si {
      return false;
    }
    if !chunk.unordered && chunk.beginning_fragment && chunk.ending_fragment {
      if self.interleaved {
        if sna32lt(chunk.mid, self.next_mid) {
          return false;
        }
        if chunk.mid
          == self.next_mid.wrapping_add(self.ready_ordered.len() as u32)
        {
          self.placement_work += 1;
          self.n_bytes += chunk.user_data.len();
          let arrival = self.next_arrival;
          self.next_arrival += 1;
          self.ready_ordered.push_back((arrival, chunk));
          return true;
        }
      } else {
        if sna16lt(chunk.stream_sequence_number, self.next_ssn) {
          return false;
        }
        if chunk.stream_sequence_number
          == self.next_ssn.wrapping_add(self.ready_ordered.len() as u16)
        {
          self.n_bytes += chunk.user_data.len();
          self.placement_work += 1;
          let arrival = self.next_arrival;
          self.next_arrival += 1;
          self.ready_ordered.push_back((arrival, chunk));
          return true;
        }
      }
    }
    self.materialize_core().push_received(chunk, cumulative_tsn)
  }

  pub(crate) fn is_readable(&self) -> bool {
    match self.core.as_deref() {
      Some(c) => c.is_readable(),
      None => !self.ready_ordered.is_empty(),
    }
  }

  pub(crate) fn read(&mut self) -> Option<Chunks> {
    if let Some(c) = self.core.as_deref_mut() {
      return c.read();
    }
    let (arrival, chunk) = self.ready_ordered.pop_front()?;
    let len = chunk.user_data.len();
    if self.interleaved {
      self.next_mid = chunk.mid.wrapping_add(1);
    } else {
      self.next_ssn = chunk.stream_sequence_number.wrapping_add(1);
    }
    self.subtract_num_bytes(len);
    Some(ReassemblyQueueCore::chunk_into_chunks(arrival, chunk))
  }

  pub(crate) fn read_part_payload(
    &mut self,
    threshold: usize,
  ) -> Option<ReadyMessagePart> {
    if let Some(c) = self.core.as_deref_mut() {
      return c.read_part_payload(threshold);
    }
    let (_, chunk) = self.ready_ordered.pop_front()?;
    let len = chunk.user_data.len();
    if self.interleaved {
      self.next_mid = chunk.mid.wrapping_add(1);
    } else {
      self.next_ssn = chunk.stream_sequence_number.wrapping_add(1);
    }
    self.subtract_num_bytes(len);
    let ppid = chunk.ppid();
    Some(ReadyMessagePart::Whole {
      ppi: chunk.payload_type,
      ppid,
      unordered: false,
      payload: chunk.user_data,
    })
  }

  pub(crate) fn read_part(&mut self, threshold: usize) -> Option<MessagePart> {
    if let Some(c) = self.core.as_deref_mut() {
      return c.read_part(threshold);
    }
    let chunks = self.read()?;
    Some(MessagePart {
      chunks,
      unordered: false,
      first: true,
      end_of_record: true,
    })
  }

  #[inline]
  pub(crate) fn part_readable(&mut self, threshold: usize) -> bool {
    match self.core.as_deref_mut() {
      Some(c) => c.part_readable(threshold),
      None => !self.ready_ordered.is_empty(),
    }
  }

  pub(crate) fn forward_mid(&mut self, unordered: bool, mid: u32) {
    if let Some(c) = self.core.as_deref_mut() {
      c.forward_mid(unordered, mid);
      return;
    }
    if self.ready_ordered.is_empty() {
      if !unordered && sna32lte(self.next_mid, mid) {
        self.next_mid = mid.wrapping_add(1);
      }
      return;
    }
    self.materialize_core().forward_mid(unordered, mid);
  }

  pub(crate) fn forward_tsn_for_ordered(&mut self, last_ssn: u16) {
    if let Some(c) = self.core.as_deref_mut() {
      c.forward_tsn_for_ordered(last_ssn);
      return;
    }
    if self.ready_ordered.is_empty() {
      if sna16lte(self.next_ssn, last_ssn) {
        self.next_ssn = last_ssn.wrapping_add(1);
      }
      return;
    }
    self.materialize_core().forward_tsn_for_ordered(last_ssn);
  }

  pub(crate) fn forward_tsn_for_unordered(&mut self, new_cumulative_tsn: u32) {
    if let Some(c) = self.core.as_deref_mut() {
      c.forward_tsn_for_unordered(new_cumulative_tsn);
    }
  }

  pub(crate) fn reset_changes_held_data(&self) -> bool {
    match self.core.as_deref() {
      Some(c) => c.reset_changes_held_data(),
      None => !self.ready_ordered.is_empty(),
    }
  }

  pub(crate) fn reset_sequence_numbers(&mut self) {
    if let Some(c) = self.core.as_deref_mut() {
      c.reset_sequence_numbers();
      return;
    }
    if self.ready_ordered.is_empty() {
      self.next_ssn = 0;
      self.next_mid = 0;
      return;
    }
    self.materialize_core().reset_sequence_numbers();
  }

  pub(crate) fn discard_orphans(&mut self, cumulative_tsn: u32) -> usize {
    match self.core.as_deref_mut() {
      Some(c) => c.discard_orphans(cumulative_tsn),
      None => 0,
    }
  }

  pub(crate) fn max_held_tsn(&self) -> Option<u32> {
    match self.core.as_deref() {
      Some(c) => c.max_held_tsn(),
      None => self
        .ready_ordered
        .iter()
        .skip(1)
        .map(|(_, c)| c.tsn)
        .reduce(|a, b| if sna32lt(a, b) { b } else { a }),
    }
  }

  pub(crate) fn unordered_forward_tsn(&self) -> Option<u32> {
    self.core.as_deref().and_then(|c| c.unordered_forward_tsn())
  }

  pub(crate) fn orphan_candidate_tsn(&self) -> Option<u32> {
    self.core.as_deref().and_then(|c| c.orphan_candidate_tsn())
  }

  pub(crate) fn is_held_for_reordering(&self, tsn: u32) -> bool {
    match self.core.as_deref() {
      Some(c) => c.is_held_for_reordering(tsn),
      None => self.ready_ordered.iter().skip(1).any(|(_, c)| c.tsn == tsn),
    }
  }

  pub(crate) fn remove_held(&mut self, tsn: u32) -> Option<usize> {
    if let Some(c) = self.core.as_deref_mut() {
      return c.remove_held(tsn);
    }
    if !self.ready_ordered.iter().skip(1).any(|(_, c)| c.tsn == tsn) {
      return None;
    }
    self.core_mut().remove_held(tsn)
  }

  pub(crate) fn subtract_num_bytes(&mut self, n_bytes: usize) {
    if let Some(c) = self.core.as_deref_mut() {
      c.subtract_num_bytes(n_bytes);
      return;
    }
    if self.n_bytes >= n_bytes {
      self.n_bytes -= n_bytes;
    } else {
      self.n_bytes = 0;
    }
  }

  #[inline]
  pub(crate) fn get_num_bytes(&self) -> usize {
    match self.core.as_deref() {
      Some(c) => c.n_bytes,
      None => self.n_bytes,
    }
  }

  pub(crate) fn take_partial_abort(&mut self) -> Option<PartialAbort> {
    self
      .core
      .as_deref_mut()
      .and_then(|c| c.take_partial_abort())
  }

  pub(crate) fn in_partial_delivery(&self) -> bool {
    self
      .core
      .as_deref()
      .is_some_and(|c| c.in_partial_delivery())
  }

  pub(crate) fn holds_whole_message(&self) -> bool {
    match self.core.as_deref() {
      Some(c) => c.holds_whole_message(),
      None => !self.ready_ordered.is_empty(),
    }
  }

  pub(crate) fn is_empty(&self) -> bool {
    match self.core.as_deref() {
      Some(c) => c.is_empty(),
      None => self.n_bytes == 0 && self.ready_ordered.is_empty(),
    }
  }

  #[cfg(test)]
  pub(crate) fn ordered_summary(&self) -> Vec<(u16, u32, usize, bool)> {
    self.core.as_deref().map_or_else(Vec::new, |c| {
      c.ordered
        .values()
        .map(|a| (a.ssn, a.mid, a.fragment_count(), a.is_complete()))
        .collect()
    })
  }

  #[cfg(test)]
  pub(crate) fn ordered_len(&self) -> usize {
    self.core.as_deref().map_or(0, |c| c.ordered.len())
  }

  #[cfg(test)]
  pub(crate) fn unordered_len(&self) -> usize {
    self.core.as_deref().map_or(0, |c| c.unordered.len())
  }

  #[cfg(test)]
  pub(crate) fn unordered_at(&self, index: usize) -> &Chunks {
    &self.core.as_deref().expect("core materialized").unordered[index]
  }

  #[cfg(test)]
  pub(crate) fn unordered_chunks_len(&self) -> usize {
    self.core.as_deref().map_or(0, |c| c.unordered_chunks.len())
  }

  #[cfg(test)]
  pub(crate) fn unordered_chunks_is_empty(&self) -> bool {
    self
      .core
      .as_deref()
      .is_none_or(|c| c.unordered_chunks.is_empty())
  }
}

#[cfg(test)]
mod runs_model_test {
  use super::*;

  /// A run as recomputed: last key, count, bytes, B of the first, E of the last.
  type ModelRun = (u64, usize, u64, bool, bool);

  /// The runs as the cut points define them (a run starts after a gap, at a beginning
  /// fragment and after an ending one), recomputed from the fragments: first key ->
  /// (last key, count, bytes, B of the first, E of the last).
  fn recomputed(
    frags: &BTreeMap<u64, ChunkPayloadData>,
  ) -> BTreeMap<u64, ModelRun> {
    let mut out = BTreeMap::new();
    let mut current: Option<(u64, ModelRun)> = None;
    for (&key, c) in frags {
      let continues = current
        .as_ref()
        .is_some_and(|(_, r)| r.0 + 1 == key && !r.4 && !c.beginning_fragment);
      let len = c.user_data.len() as u64;
      if continues {
        let (_, r) = current.as_mut().unwrap();
        *r = (key, r.1 + 1, r.2 + len, r.3, c.ending_fragment);
      } else {
        if let Some((start, r)) = current.take() {
          out.insert(start, r);
        }
        current =
          Some((key, (key, 1, len, c.beginning_fragment, c.ending_fragment)));
      }
    }
    if let Some((start, r)) = current {
      out.insert(start, r);
    }
    out
  }

  /// Random insertions and removals (at the front, the back and the middle of runs), with and
  /// without the byte sums: the runs kept are those the cut points define, and every query
  /// answers as a recomputation does.
  #[test]
  fn the_runs_kept_are_the_runs_the_cut_points_define() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |bound: u64| {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed % bound
    };
    for case in 0..400 {
      let mut runs = if case % 2 == 0 {
        Runs::default()
      } else {
        Runs::with_sums()
      };
      let base = 1u64 << 40;
      for step in 0..300 {
        let key = base + next(64);
        if next(3) == 0 {
          let expected = runs.frags.contains_key(&key);
          assert_eq!(
            expected,
            runs.remove(key).is_some(),
            "case {case} step {step}"
          );
        } else {
          let len = 1 + next(4) as usize;
          let chunk = ChunkPayloadData {
            tsn: key as u32,
            beginning_fragment: next(5) == 0,
            ending_fragment: next(5) == 0,
            user_data: Bytes::from(vec![0u8; len]),
            ..Default::default()
          };
          let held = runs.frags.contains_key(&key);
          assert_eq!(!held, runs.insert(key, chunk), "case {case} step {step}");
        }
        let model = recomputed(&runs.frags);
        let kept: BTreeMap<u64, ModelRun> = runs
          .runs
          .iter()
          .map(|(&k, r)| (k, (r.last, r.count, r.bytes, r.begins, r.ends)))
          .collect();
        assert_eq!(model, kept, "case {case} step {step}");
        let total: u64 =
          runs.frags.values().map(|c| c.user_data.len() as u64).sum();
        assert_eq!(total, runs.bytes, "case {case} step {step}");
        let probe = base + next(66);
        let start = model.range(..=probe).next_back().map(|(&k, _)| k);
        assert_eq!(start, runs.run_start(probe), "case {case} step {step}");
        if let Some(start) = start {
          let (chain, last) = runs.run_at(start);
          let r = model[&start];
          assert_eq!(
            (r.0, r.1, r.2 as usize, r.4),
            (last, chain.count, chain.bytes, chain.ends)
          );
        }
      }
    }
  }
}
