use std::collections::HashMap;
use std::io::BufWriter;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use shared::error::*;

use crate::content::*;
use crate::handshake::HandshakeType;
use crate::handshake::handshake_header::*;
use crate::record_layer::record_layer_header::*;

/// The most messages of one handshake flight, ChangeCipherSpec included: BoringSSL's
/// `SSL_MAX_HANDSHAKE_FLIGHT` (ssl/internal.h), the client's second flight with a client
/// certificate. BoringSSL holds at most this many messages under reassembly, each no longer
/// than its largest acceptable handshake message (ssl/d1_both.cc,
/// `dtls1_get_incoming_message`).
const MAX_HANDSHAKE_FLIGHT: usize = 7;

/// Most fragment bytes one association holds, all message sequence numbers together: a whole
/// flight of the longest messages, as BoringSSL bounds it (see [`MAX_HANDSHAKE_FLIGHT`]; its
/// longest is `max_cert_list`, 100 KiB by default, ours [`MAX_HANDSHAKE_MESSAGE_LENGTH`]).
/// Past it whole messages go, the ones least wanted first (see [`FragmentBuffer::rank`]), so
/// that bytes held for other message sequence numbers never keep the next expected message
/// out. A genuine flight is far smaller: one certificate chain and a few short messages.
pub(crate) const MAX_BUFFERED_BYTES: usize =
  MAX_HANDSHAKE_FLIGHT * MAX_HANDSHAKE_MESSAGE_LENGTH;

/// Most fragments held for one message sequence number. A peer fragments at its path MTU, so
/// even a large certificate chain needs a few dozen; past this the oldest fragment of another
/// reading (see [`Reading`]) goes, or else this reading's oldest, so a stream of tiny fragments
/// cannot grow the reassembly work without bound, nor lock the genuine fragments out by filling
/// the message first.
pub(crate) const MAX_FRAGMENTS_PER_MESSAGE: usize = 256;

/// Longest handshake message reassembled. Certificate chains are the only large ones, and other
/// stacks stop at 16 to 128 KiB. It is also the most fragment bytes held for one message
/// sequence number, whatever readings they carry.
pub(crate) const MAX_HANDSHAKE_MESSAGE_LENGTH: usize = 128 * 1024;

/// Most handshake messages buffered at once, counted by message sequence. A flight holds a
/// handful; fragments for further sequence numbers are dropped until earlier ones are popped.
pub(crate) const MAX_BUFFERED_MESSAGES: usize = 32;

/// How far ahead of the next expected message sequence number fragments are kept. A peer sends
/// one flight at a time, and a flight holds a handful of messages, so fragments further ahead can
/// only be forged or corrupt; kept, they would hold buffer slots (see `MAX_BUFFERED_MESSAGES`)
/// for good and stall the handshake.
pub(crate) const MESSAGE_SEQUENCE_WINDOW: u16 = 16;

/// Most distinct (type, length) readings of one message sequence number tried when reassembling
/// it. The genuine fragments agree on both; a forged fragment that disagrees must not block them,
/// but each extra reading costs a reassembly pass.
const MAX_ASSEMBLY_CANDIDATES: usize = 8;

pub(crate) struct Fragment {
  record_layer_header: RecordLayerHeader,
  handshake_header: HandshakeHeader,
  data: Vec<u8>,
}

/// The bytes one association holds for handshake reassembly, counted as well in a total that
/// every association of one endpoint shares (see [`Self::share`]): the DTLS 1.2 fragments of a
/// [`FragmentBuffer`], and the messages a DTLS 1.3 association puts together
/// (`dtls13::conn::Conn13`), so that the endpoint bounds both versions' together
/// (`endpoint::MAX_ENDPOINT_REASSEMBLY_BYTES`). What is held is given back when it goes.
pub(crate) struct ReassemblyCount {
  held: usize,
  /// The bytes held by every count that shares this counter.
  total: Arc<AtomicUsize>,
}

impl Drop for ReassemblyCount {
  fn drop(&mut self) {
    self.total.fetch_sub(self.held, Ordering::Relaxed);
  }
}

impl Default for ReassemblyCount {
  fn default() -> Self {
    ReassemblyCount {
      held: 0,
      total: Arc::new(AtomicUsize::new(0)),
    }
  }
}

impl ReassemblyCount {
  /// Counts what is held in `total` from now on, with what other counts hold.
  pub(crate) fn share(&mut self, total: Arc<AtomicUsize>) {
    self.total.fetch_sub(self.held, Ordering::Relaxed);
    total.fetch_add(self.held, Ordering::Relaxed);
    self.total = total;
  }

  /// The counter shared (see [`Self::share`]).
  pub(crate) fn total(&self) -> Arc<AtomicUsize> {
    self.total.clone()
  }

  /// The bytes held.
  pub(crate) fn held(&self) -> usize {
    self.held
  }

  /// The bytes held are now `held`.
  pub(crate) fn set(&mut self, held: usize) {
    if held >= self.held {
      self.total.fetch_add(held - self.held, Ordering::Relaxed);
    } else {
      self.total.fetch_sub(self.held - held, Ordering::Relaxed);
    }
    self.held = held;
  }
}

pub(crate) struct FragmentBuffer {
  // map of MessageSequenceNumbers that hold slices of fragments
  cache: HashMap<u16, Vec<Fragment>>,

  current_message_sequence_number: u16,

  /// The fragment bytes in `cache`, also counted with those of the endpoint's other
  /// associations (see [`Self::share_total`]).
  count: ReassemblyCount,
}

impl FragmentBuffer {
  pub fn new() -> Self {
    FragmentBuffer {
      cache: HashMap::new(),
      current_message_sequence_number: 0,
      count: ReassemblyCount::default(),
    }
  }

  /// Counts what this buffer holds in `total` from now on, with what other buffers hold.
  pub(crate) fn share_total(&mut self, total: Arc<AtomicUsize>) {
    self.count.share(total);
  }

  /// The counter this buffer's bytes are counted in, with those of the buffers sharing it.
  pub(crate) fn total(&self) -> Arc<AtomicUsize> {
    self.count.total()
  }

  /// The fragment bytes held.
  pub(crate) fn held(&self) -> usize {
    self.count.held()
  }

  /// Forgets every fragment, and the message sequence reached; the shared count stays shared.
  pub(crate) fn clear(&mut self) {
    self.cache = HashMap::new();
    self.current_message_sequence_number = 0;
    self.set_held(0);
  }

  fn set_held(&mut self, held: usize) {
    self.count.set(held);
  }

  /// Takes `seq` and its fragments out of the cache, and out of the bytes held.
  fn remove_message(&mut self, seq: u16) -> Option<Vec<Fragment>> {
    let frags = self.cache.remove(&seq)?;
    self.set_held(self.held() - bytes_of(&frags));
    Some(frags)
  }

  /// How little message `seq` is wanted: 0 for the next expected one, then further ahead, then
  /// messages already handed out (kept only to see a retransmitted flight), oldest last. The
  /// highest goes first when bytes have to go.
  fn rank(&self, seq: u16) -> u32 {
    let current = self.current_message_sequence_number;
    if seq >= current {
      u32::from(seq - current)
    } else {
      0x1_0000 + u32::from(current - seq)
    }
  }

  /// The message sequence number held that is least wanted (see [`Self::rank`]).
  fn least_wanted(&self) -> Option<u16> {
    self.cache.keys().copied().max_by_key(|seq| self.rank(*seq))
  }

  /// Drops the least wanted message held whole, and returns the bytes that freed (0 when
  /// nothing is held): what an endpoint over its overall budget takes from its largest
  /// holder. Messages that hold nothing (of length 0) go on the way, so that they cannot stop
  /// the endpoint from taking bytes (as in `Conn13::shed_least_wanted_reassembly`).
  pub(crate) fn shed_least_wanted(&mut self) -> usize {
    while let Some(seq) = self.least_wanted() {
      let freed = self.remove_message(seq).map_or(0, |frags| bytes_of(&frags));
      if freed > 0 {
        return freed;
      }
    }
    0
  }

  /// Keeps the bytes held within [`MAX_BUFFERED_BYTES`] after a fragment for `seq` came in:
  /// the least wanted messages go whole, and when `seq` is itself the least wanted, its newest
  /// fragment goes instead, so what came in last is what is refused.
  fn keep_within_bound(&mut self, seq: u16) {
    while self.held() > MAX_BUFFERED_BYTES {
      let Some(victim) = self.least_wanted() else {
        break;
      };
      if victim != seq {
        self.remove_message(victim);
        continue;
      }
      let Some(frags) = self.cache.get_mut(&seq) else {
        break;
      };
      let freed = frags.pop().map_or(0, |f| f.data.len());
      if frags.is_empty() {
        self.cache.remove(&seq);
      }
      self.set_held(self.held() - freed);
    }
  }

  /// Makes `message_sequence` the next message expected: a server association starts at
  /// the message_seq of the ClientHello whose cookie the endpoint verified, which is 1 after
  /// one HelloVerifyRequest and more after several (RFC 6347 4.2.2).
  pub(crate) fn start_at(&mut self, message_sequence: u16) {
    self.current_message_sequence_number = message_sequence;
  }

  // Attempts to push a DTLS packet to the FragmentBuffer
  // when it returns true it means the FragmentBuffer has inserted and the buffer shouldn't be handled
  // when an error returns it is fatal, and the DTLS connection should be stopped
  pub fn push(&mut self, mut buf: &[u8]) -> Result<bool> {
    let mut reader = Cursor::new(buf);
    let record_layer_header = RecordLayerHeader::unmarshal(&mut reader)?;

    // Fragment isn't a handshake, we don't need to handle it
    if record_layer_header.content_type != ContentType::Handshake {
      return Ok(false);
    }

    buf = &buf[RECORD_LAYER_HEADER_SIZE..];
    while !buf.is_empty() {
      let mut reader = Cursor::new(buf);
      let handshake_header = HandshakeHeader::unmarshal(&mut reader)?;

      // Bound what an unauthenticated sender can make us hold: drop (rather than fail on)
      // fragments past the per-message and per-buffer caps, so spoofed records cannot
      // tear the handshake down either.
      let at_message_cap =
        !self.cache.contains_key(&handshake_header.message_sequence)
          && self.cache.len() >= MAX_BUFFERED_MESSAGES;

      // The fragment is the `fragment_length` bytes after the header; another message
      // (or fragment) may follow it in the same record (RFC 6347 4.2.3). One that claims
      // more bytes than the record holds is malformed.
      let end =
        HANDSHAKE_HEADER_LENGTH + handshake_header.fragment_length as usize;
      if end > buf.len() {
        return Err(Error::ErrBufferTooSmall);
      }

      if !at_message_cap {
        // Discard all headers, when rebuilding the packet we will re-build
        let data = buf[HANDSHAKE_HEADER_LENGTH..end].to_vec();
        self.insert(Fragment {
          record_layer_header,
          handshake_header,
          data,
        });
      }
      buf = &buf[end..];
    }

    Ok(true)
  }

  /// Holds `fragment` unless it adds nothing, then keeps the message within its bounds.
  ///
  /// A fragment whose bytes a held fragment of the same reading already carries (a
  /// retransmission, or a forged repeat) is dropped, and held fragments of that reading whose
  /// bytes it carries go: repeats used to count against [`MAX_FRAGMENTS_PER_MESSAGE`], so 256
  /// of them (junk, or a lossy peer's retransmissions) locked every later genuine fragment
  /// out. A fragment that disagrees with the bytes held is kept, for
  /// [`assemble_reading`] to try both ways. Past the bounds, fragments are evicted rather
  /// than new ones refused (see [`Self::evict_one`]).
  fn insert(&mut self, fragment: Fragment) {
    let reading = reading_of(&fragment);
    let length = reading.1 as usize;
    let start = fragment.handshake_header.fragment_offset as usize;
    // Never part of a message: past its end, longer than any handshake message, or no
    // bytes of a message that has some.
    if start + fragment.data.len() > length
      || length > MAX_HANDSHAKE_MESSAGE_LENGTH
      || (fragment.data.is_empty() && length != 0)
    {
      return;
    }
    let seq = fragment.handshake_header.message_sequence;
    let frags = self.cache.entry(seq).or_default();
    let before = bytes_of(frags);
    if frags
      .iter()
      .any(|held| reading_of(held) == reading && carries(held, &fragment))
    {
      return;
    }
    frags.retain(|held| {
      !(reading_of(held) == reading && carries(&fragment, held))
    });
    frags.push(fragment);

    loop {
      let readings = readings_of(frags);
      let own_bytes: usize = frags
        .iter()
        .filter(|f| reading_of(f) == reading)
        .map(|f| f.data.len())
        .sum();
      let bytes: usize = frags.iter().map(|f| f.data.len()).sum();
      if readings.len() > MAX_ASSEMBLY_CANDIDATES {
        // The reading with the fewest bytes held goes whole: it is the one furthest
        // from completing a message.
        let Some(smallest) = readings
          .iter()
          .filter(|(r, _, _)| *r != reading)
          .min_by_key(|(_, _, held_bytes)| *held_bytes)
          .map(|(r, _, _)| *r)
        else {
          break;
        };
        frags.retain(|f| reading_of(f) != smallest);
      } else if own_bytes > length.saturating_mul(2) {
        // More than two cuts of one message: its oldest fragment goes.
        Self::evict_one(frags, reading, reading);
      } else if frags.len() > MAX_FRAGMENTS_PER_MESSAGE
        || bytes > MAX_HANDSHAKE_MESSAGE_LENGTH
      {
        Self::evict_one(
          frags,
          reading,
          Self::largest_other(&readings, reading),
        );
      } else {
        break;
      }
    }
    let after = bytes_of(frags);
    self.set_held(self.held() - before + after);
    self.keep_within_bound(seq);
  }

  /// The reading other than `keep` with the most fragments held, or `keep` when there is
  /// none: the one that fills the message, whose fragments make room for the others.
  fn largest_other(
    readings: &[(Reading, usize, usize)],
    keep: Reading,
  ) -> Reading {
    readings
      .iter()
      .filter(|(r, _, _)| *r != keep)
      .max_by_key(|(_, count, held_bytes)| (*count, *held_bytes))
      .map_or(keep, |(r, _, _)| *r)
  }

  /// Drops the oldest fragment of `victim`; for `victim == new`, never the fragment just
  /// added (the last one), unless it is that reading's only one.
  fn evict_one(frags: &mut Vec<Fragment>, new: Reading, victim: Reading) {
    let index = frags.iter().position(|f| reading_of(f) == victim);
    if let Some(index) = index
      && (victim != new || index + 1 < frags.len() || frags.len() == 1)
    {
      frags.remove(index);
    } else {
      // Nothing else to drop: the newest fragment goes.
      frags.pop();
    }
  }

  pub fn pop(&mut self) -> Result<(Vec<u8>, u16)> {
    self.evict_out_of_window();
    let seq_num = self.current_message_sequence_number;
    // message_seq is 16 bits and no handshake comes near using them all, but a peer can
    // push empty messages that each consume one; the last one is never handed out, so the
    // counter cannot overflow.
    let Some(next_seq_num) = seq_num.checked_add(1) else {
      return Err(Error::ErrEmptyFragment);
    };
    let Some((content, epoch)) = self.assemble(seq_num) else {
      return Err(Error::ErrEmptyFragment);
    };

    self.remove_message(seq_num);
    self.current_message_sequence_number = next_seq_num;

    Ok((content, epoch))
  }

  /// The message sequence number [`Self::pop`] hands out next: every one below it has been
  /// received.
  pub(crate) fn next_message_sequence(&self) -> u16 {
    self.current_message_sequence_number
  }

  /// Hands the sequence number [`Self::pop`] last returned out again. The message it returned
  /// did not parse, so it was forged or corrupt; the genuine one, when the peer retransmits it,
  /// must still be taken rather than kept forever as already seen.
  pub fn unpop(&mut self) {
    self.current_message_sequence_number =
      self.current_message_sequence_number.saturating_sub(1);
  }

  /// Drops fragments too far ahead of the next expected message to belong to the peer's
  /// current flight (see [`MESSAGE_SEQUENCE_WINDOW`]).
  fn evict_out_of_window(&mut self) {
    let limit = self
      .current_message_sequence_number
      .saturating_add(MESSAGE_SEQUENCE_WINDOW);
    self.cache.retain(|seq, _| *seq < limit);
    let held = self.cache.values().map(|frags| bytes_of(frags)).sum();
    self.set_held(held);
  }

  /// Takes a complete message whose sequence number [`Self::pop`] has already handed out: the
  /// peer sending a message again, as it does when it retransmits a flight (RFC 6347 4.2.4).
  /// A repeat still missing fragments stays until they arrive. Returns the message (header
  /// included), the epoch it arrived in and its sequence number.
  pub fn pop_stale(&mut self) -> Option<(Vec<u8>, u16, u16)> {
    let current = self.current_message_sequence_number;
    let mut stale: Vec<u16> = self
      .cache
      .keys()
      .copied()
      .filter(|seq| *seq < current)
      .collect();
    stale.sort_unstable();
    for seq in stale {
      if let Some((content, epoch)) = self.assemble(seq) {
        self.remove_message(seq);
        return Some((content, epoch, seq));
      }
    }
    None
  }

  /// Reassembles message `seq_num`, its header rebuilt as for one unfragmented message, with the
  /// epoch it arrived in. `None` while fragments are missing.
  fn assemble(&self, seq_num: u16) -> Option<(Vec<u8>, u16)> {
    let frags = self.cache.get(&seq_num)?;
    let (raw_message, first) = assemble_message(frags)?;

    let mut first_header = frags[first].handshake_header;
    first_header.fragment_offset = 0;
    first_header.fragment_length = first_header.length;

    let mut raw_header = vec![];
    {
      let mut writer = BufWriter::<&mut Vec<u8>>::new(raw_header.as_mut());
      first_header.marshal(&mut writer).ok()?;
    }

    let message_epoch = frags[first].record_layer_header.epoch;

    raw_header.extend_from_slice(&raw_message);

    Some((raw_header, message_epoch))
  }
}

/// The fragment bytes in `frags`.
fn bytes_of(frags: &[Fragment]) -> usize {
  frags.iter().map(|f| f.data.len()).sum()
}

/// What the fragments of one message agree on: its type, its length, and the epoch they came
/// in. Fragments of different epochs are never joined: an epoch-0 fragment is unauthenticated,
/// and must not supply bytes of a message (the Finished) that arrives protected.
type Reading = (HandshakeType, u32, u16);

fn reading_of(f: &Fragment) -> Reading {
  (
    f.handshake_header.handshake_type,
    f.handshake_header.length,
    f.record_layer_header.epoch,
  )
}

/// The readings held, each with its fragment count and bytes, in order of first arrival.
fn readings_of(frags: &[Fragment]) -> Vec<(Reading, usize, usize)> {
  let mut readings: Vec<(Reading, usize, usize)> = Vec::new();
  for f in frags {
    let reading = reading_of(f);
    match readings.iter_mut().find(|(r, _, _)| *r == reading) {
      Some((_, count, bytes)) => {
        *count += 1;
        *bytes += f.data.len();
      }
      None => readings.push((reading, 1, f.data.len())),
    }
  }
  readings
}

/// Whether `outer` holds every byte of `inner`, the same bytes at the same offsets.
fn carries(outer: &Fragment, inner: &Fragment) -> bool {
  let outer_start = outer.handshake_header.fragment_offset as usize;
  let inner_start = inner.handshake_header.fragment_offset as usize;
  inner_start >= outer_start
    && inner_start + inner.data.len() <= outer_start + outer.data.len()
    && outer.data[inner_start - outer_start..][..inner.data.len()]
      == inner.data[..]
}

/// Reassembles one handshake message from its fragments, whatever their order and however
/// their ranges overlap or repeat (RFC 6347 4.2.3): a peer that retransmits a flight after its
/// path MTU estimate changed cuts the same message differently. Returns the message body and
/// the index of a fragment it was built from.
///
/// The fragments of one message agree on its type and length. One that disagrees (forged, or
/// corrupt) must not keep the genuine ones from completing the message, so each reading is
/// tried, newest first.
fn assemble_message(frags: &[Fragment]) -> Option<(Vec<u8>, usize)> {
  let mut tried: Vec<Reading> = Vec::new();
  for candidate in frags.iter().rev() {
    let reading = reading_of(candidate);
    if tried.contains(&reading) {
      continue;
    }
    if tried.len() >= MAX_ASSEMBLY_CANDIDATES {
      break;
    }
    tried.push(reading);
    for latest_first in [false, true] {
      if let Some(assembled) = assemble_reading(frags, reading, latest_first) {
        return Some(assembled);
      }
    }
  }
  None
}

/// Reassembles the message from the fragments that agree with `reading`, laying them over the
/// message's bytes in arrival order, or newest first when `latest_first`. A fragment that
/// disagrees with bytes already placed is left out: genuine fragments, however they overlap,
/// carry the same bytes, so the one that disagrees is forged or corrupt, and trying both orders
/// lets the genuine ones win whether it came before or after them.
///
/// One pass over each fragment's bytes, no recursion: a peer that sends many tiny fragments
/// costs work in proportion to what it sent.
fn assemble_reading(
  frags: &[Fragment],
  reading: Reading,
  latest_first: bool,
) -> Option<(Vec<u8>, usize)> {
  let length = reading.1 as usize;
  let fits = |f: &&Fragment| {
    reading_of(f) == reading
      && f.data.len() == f.handshake_header.fragment_length as usize
      && (f.handshake_header.fragment_offset as usize)
        .checked_add(f.data.len())
        .is_some_and(|end| end <= length)
  };
  // The message cannot be complete with fewer bytes than its length, which also keeps a
  // length an unauthenticated header merely claims from sizing the allocation below.
  let available: usize = frags.iter().filter(fits).map(|f| f.data.len()).sum();
  if available < length {
    return None;
  }

  let mut order: Vec<usize> =
    (0..frags.len()).filter(|i| fits(&&frags[*i])).collect();
  if latest_first {
    order.reverse();
  }

  let mut message = vec![0u8; length];
  let mut covered = vec![false; length];
  let mut missing = length;
  let mut first = None;
  for index in order {
    let f = &frags[index];
    let start = f.handshake_header.fragment_offset as usize;
    let end = start + f.data.len();
    let agrees =
      (start..end).all(|i| !covered[i] || message[i] == f.data[i - start]);
    if !agrees {
      continue;
    }
    first.get_or_insert(index);
    for i in start..end {
      if !covered[i] {
        covered[i] = true;
        message[i] = f.data[i - start];
        missing -= 1;
      }
    }
    if missing == 0 {
      return Some((message, first?));
    }
  }
  None
}
