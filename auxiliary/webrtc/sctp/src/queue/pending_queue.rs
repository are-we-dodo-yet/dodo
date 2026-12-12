use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::time::Instant;

use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;
use shared::error::Error;
use shared::error::Result;

use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_payload_data::MessageId;
use crate::chunk::chunk_payload_data::MessageReliability;
use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
use crate::config::StreamScheduler;

/// The weight of a stream no one has weighted: the normal data channel priority (RFC 8832).
pub(crate) const DEFAULT_STREAM_WEIGHT: u16 = 256;

pub(crate) type PendingBaseQueue = VecDeque<ChunkPayloadData>;

/// Ownership and policy remain available after the first fragment is sent or
/// the API stream closes. Later fragments cannot replace this message snapshot.
#[derive(Debug, Copy, Clone)]
struct MessageSnapshot {
  id: Option<MessageId>,
  stream_identifier: u16,
  stream_sequence_number: u16,
  stream_generation: u64,
  unordered: bool,
  payload_type: PayloadProtocolIdentifier,
  payload_protocol_id: u32,
  created_at: Option<Instant>,
  reliability: MessageReliability,
}

impl MessageSnapshot {
  fn from_chunk(c: &ChunkPayloadData) -> Self {
    Self {
      id: c.message_id,
      stream_identifier: c.stream_identifier,
      stream_sequence_number: c.stream_sequence_number,
      stream_generation: c.stream_generation,
      unordered: c.unordered,
      payload_type: c.payload_type,
      payload_protocol_id: c.payload_protocol_id,
      created_at: c.created_at,
      reliability: c.reliability,
    }
  }

  fn matches(&self, c: &ChunkPayloadData) -> bool {
    self.id == c.message_id
      && self.stream_identifier == c.stream_identifier
      && self.stream_sequence_number == c.stream_sequence_number
      && self.stream_generation == c.stream_generation
      && self.unordered == c.unordered
  }

  fn apply(&self, c: &mut ChunkPayloadData) {
    c.payload_type = self.payload_type;
    c.payload_protocol_id = self.payload_protocol_id;
    c.created_at = self.created_at;
    c.reliability = self.reliability;
  }
}

/// One message owns its unsent tail. Whole messages stay inline; fragmented
/// messages reuse the packetization buffer.
#[derive(Debug)]
enum QueuedMessage {
  Whole(ChunkPayloadData),
  Fragmented {
    snapshot: MessageSnapshot,
    fragments: PendingBaseQueue,
    next_fragment: usize,
    bytes: usize,
  },
}

impl QueuedMessage {
  fn new(mut chunks: Vec<ChunkPayloadData>) -> Option<Self> {
    let first = chunks.first()?;
    if chunks.len() == 1 && first.beginning_fragment && first.ending_fragment {
      return chunks.pop().map(Self::Whole);
    }
    let snapshot = MessageSnapshot::from_chunk(first);
    let mut bytes = 0;
    for c in &mut chunks {
      snapshot.apply(c);
      bytes += c.user_data.len();
    }
    Some(Self::Fragmented {
      snapshot,
      bytes,
      fragments: VecDeque::from(chunks),
      next_fragment: 0,
    })
  }

  fn peek(&self) -> Option<&ChunkPayloadData> {
    match self {
      Self::Whole(c) => Some(c),
      Self::Fragmented { fragments, .. } => fragments.front(),
    }
  }

  /// Whether the message waits for its Stream Sequence Number and Message Identifier.
  fn numbers_pending(&self) -> bool {
    match self {
      Self::Whole(c) => c.numbers_pending,
      Self::Fragmented { fragments, .. } => {
        fragments.front().is_some_and(|c| c.numbers_pending)
      }
    }
  }

  /// The generation of its stream and whether it is unordered, while it waits for its
  /// numbers.
  fn pending_numbers(&self) -> Option<(u64, bool)> {
    if !self.numbers_pending() {
      return None;
    }
    let snapshot = self.snapshot();
    Some((snapshot.stream_generation, snapshot.unordered))
  }

  fn is_unordered(&self) -> bool {
    match self {
      Self::Whole(c) => c.unordered,
      Self::Fragmented { snapshot, .. } => snapshot.unordered,
    }
  }

  /// Gives every fragment the Message Identifier `mid` and, when `ssn` is given, the Stream
  /// Sequence Number; the message has its numbers.
  fn set_numbers(&mut self, ssn: Option<u16>, mid: u32) {
    match self {
      Self::Whole(c) => {
        if let Some(ssn) = ssn {
          c.stream_sequence_number = ssn;
        }
        c.mid = mid;
        c.numbers_pending = false;
      }
      Self::Fragmented {
        snapshot,
        fragments,
        ..
      } => {
        if let Some(ssn) = ssn {
          snapshot.stream_sequence_number = ssn;
        }
        for c in fragments.iter_mut() {
          if let Some(ssn) = ssn {
            c.stream_sequence_number = ssn;
          }
          c.mid = mid;
          c.numbers_pending = false;
        }
      }
    }
  }

  fn snapshot(&self) -> MessageSnapshot {
    match self {
      Self::Whole(c) => MessageSnapshot::from_chunk(c),
      Self::Fragmented { snapshot, .. } => *snapshot,
    }
  }

  fn len(&self) -> usize {
    match self {
      Self::Whole(_) => 1,
      Self::Fragmented { fragments, .. } => fragments.len(),
    }
  }

  fn bytes(&self) -> usize {
    match self {
      Self::Whole(c) => c.user_data.len(),
      Self::Fragmented { bytes, .. } => *bytes,
    }
  }

  /// Check the complete remaining tail before changing ownership or counters.
  fn validate_tail(&self) -> Result<(usize, usize)> {
    let (snapshot, fragments, next_fragment, bytes) = match self {
      Self::Whole(c) => return Ok((1, c.user_data.len())),
      Self::Fragmented {
        snapshot,
        fragments,
        next_fragment,
        bytes,
      } => (snapshot, fragments, next_fragment, bytes),
    };
    if !fragments.back().is_some_and(|c| c.ending_fragment) {
      return Err(Error::OtherSctpErr(
        "pending message has no ending fragment".into(),
      ));
    }
    let mut actual_bytes = 0;
    for (i, c) in fragments.iter().enumerate() {
      if !snapshot.matches(c)
        || c.beginning_fragment != (*next_fragment == 0 && i == 0)
        || c.ending_fragment != (i + 1 == fragments.len())
      {
        return Err(Error::OtherSctpErr(
          "invalid pending message fragments".into(),
        ));
      }
      actual_bytes += c.user_data.len();
    }
    if actual_bytes != *bytes {
      return Err(Error::OtherSctpErr(
        "invalid pending message accounting".into(),
      ));
    }
    Ok((fragments.len(), *bytes))
  }

  fn into_fragments(self) -> Vec<ChunkPayloadData> {
    match self {
      Self::Whole(c) => vec![c],
      Self::Fragmented { fragments, .. } => Vec::from(fragments),
    }
  }
}

/// Takes the next fragment of the message at the front of `queue` after checking it against the
/// message, and removes the message once its last fragment leaves.
fn pop_front_fragment<T>(
  queue: &mut VecDeque<T>,
  message: fn(&mut T) -> Option<&mut QueuedMessage>,
  whole: fn(T) -> Option<ChunkPayloadData>,
) -> Option<ChunkPayloadData> {
  match message(queue.front_mut()?)? {
    QueuedMessage::Whole(_) => whole(queue.pop_front()?),
    QueuedMessage::Fragmented {
      snapshot,
      fragments,
      next_fragment,
      bytes,
    } => {
      let first = fragments.front()?;
      if !snapshot.matches(first)
        || first.beginning_fragment != (*next_fragment == 0)
        || first.ending_fragment != (fragments.len() == 1)
      {
        return None;
      }
      let remaining_bytes = bytes.checked_sub(first.user_data.len())?;
      let next = next_fragment.checked_add(1)?;
      let c = fragments.pop_front()?;
      *next_fragment = next;
      *bytes = remaining_bytes;
      if c.ending_fragment {
        queue.pop_front();
      }
      Some(c)
    }
  }
}

fn tagged_message(
  entry: &mut (u64, PendingEntry),
) -> Option<&mut QueuedMessage> {
  match &mut entry.1 {
    PendingEntry::Message(message) => Some(message),
    PendingEntry::Reset(_) => None,
  }
}

fn tagged_whole(entry: (u64, PendingEntry)) -> Option<ChunkPayloadData> {
  match entry.1 {
    PendingEntry::Message(QueuedMessage::Whole(c)) => Some(c),
    _ => None,
  }
}

/// A reset is control state, with no DATA payload or reliability policy.
#[derive(Debug, Default)]
pub(crate) struct ResetMarker {
  pub(crate) stream_identifier: u16,
  /// The stream as it was when the reset was asked for; a later stream with the same
  /// identifier is another stream.
  pub(crate) generation: u64,
  /// The Incoming SSN Reset Request of the peer this reset answers (RFC 6525 5.2.3).
  pub(crate) response_to: Option<u32>,
  /// How many resets of `response_to` this stands for: 1, or the resets of a request for
  /// every stream leaving together (`PendingQueue::push_reset_group`), whose stream is
  /// then not told.
  pub(crate) count: usize,
}

impl ResetMarker {
  #[cfg(test)]
  pub(crate) fn new(stream_identifier: u16) -> Self {
    ResetMarker {
      stream_identifier,
      count: 1,
      ..Default::default()
    }
  }
}

/// The peer's Incoming SSN Reset Request for every stream (RFC 6525 5.2.3): a reset of each
/// stream this side held when it came, each waiting behind what was written to its stream
/// before, as a marker queued on each stream would. The resets are kept as counts (perf-1: a
/// marker was queued on every stream for each such request): those whose streams have nothing
/// before them leave together, in the place their markers' arrival numbers give them; those
/// behind data become ready as their streams send it. A reset becomes a marker in its stream's
/// queue only when something is written to the stream behind it.
#[derive(Debug)]
struct ResetGroup {
  rsn: u32,
  /// `PendingQueue::alive_clock` when the request came: the streams it resets are those
  /// held then.
  at: u64,
  /// Resets ready to leave: their streams had nothing queued, or have sent it.
  ready: usize,
  /// Resets still behind data queued on their streams.
  waiting: usize,
  /// Its ready resets have left once: those of the streams that had nothing queued.
  first_left: bool,
  /// The streams whose reset is a marker in their queue now.
  materialised: FxHashSet<u16>,
  /// The streams that had data queued and sent it, whose reset is ready and has not left.
  drained: FxHashSet<u16>,
}

#[derive(Debug)]
enum PendingEntry {
  Message(QueuedMessage),
  Reset(ResetMarker),
}

/// What a stream with a message at its head is scheduled by: the lowest key goes next.
type Key = (u128, u64);

/// Sorted set of `(Key, stream)` scheduler heads with inline storage for the common
/// single-stream case, avoiding `BTreeSet` heap allocations on 1-stream traffic.
#[derive(Debug, Default)]
enum HeadSet {
  #[default]
  Empty,
  One(u128, u64, u16),
  #[allow(clippy::box_collection)]
  Many(Box<BTreeSet<(Key, u16)>>),
}

impl HeadSet {
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Empty => true,
      Self::One(..) => false,
      Self::Many(set) => set.is_empty(),
    }
  }

  #[inline]
  fn first(&self) -> Option<(Key, u16)> {
    match self {
      Self::Empty => None,
      &Self::One(a, b, s) => Some(((a, b), s)),
      Self::Many(set) => set.first().copied(),
    }
  }

  #[inline]
  fn insert(&mut self, item: (Key, u16)) {
    match self {
      Self::Empty => *self = Self::One(item.0.0, item.0.1, item.1),
      &mut Self::One(a, b, s) => {
        let existing = ((a, b), s);
        if existing != item {
          let mut set = Box::new(BTreeSet::new());
          set.insert(existing);
          set.insert(item);
          *self = Self::Many(set);
        }
      }
      Self::Many(set) => {
        set.insert(item);
      }
    }
  }

  #[inline]
  fn remove(&mut self, item: &(Key, u16)) {
    match self {
      Self::Empty => {}
      &mut Self::One(a, b, s) => {
        if ((a, b), s) == *item {
          *self = Self::Empty;
        }
      }
      Self::Many(set) => {
        set.remove(item);
      }
    }
  }
}

/// One outgoing stream's queue: its messages and resets in the order they were written,
/// each with its arrival number.
#[derive(Debug, Default)]
struct StreamQueue {
  entries: VecDeque<(u64, PendingEntry)>,
  /// The key of the stream while a message is at its head.
  key: Option<Key>,
  /// The message at the head has had a fragment sent.
  part_sent: bool,
  /// Fair queueing: the finish tag of the unit (message, or chunk when interleaving) last
  /// scheduled.
  last_finish: u128,
  /// Round robin per packet: the turn the stream holds until its packet is full.
  turn: Option<u64>,
  /// The arrival number of the entry pushed last.
  last_pushed: u64,
  /// Unnumbered messages for this stream's first (normally only) queued generation; extra
  /// generations spill into `PendingQueueCold::unnumbered`.
  unnumbered_inline: Option<(u64, Waiting)>,
}

/// Cold scheduling, stream-reset, interleaving, and lazy-numbering maps for [`PendingQueue`].
/// Allocated lazily only when an entry is actually inserted so steady-state reliable ordered
/// DataChannels pay 8 bytes inline and 0 heap bytes.
#[derive(Debug, Default)]
struct PendingQueueCold {
  /// The priority (or weight) of each stream that was given one.
  priorities: FxHashMap<u16, u16>,
  /// The streams with a reset at their head, by arrival.
  resets: BTreeSet<(u64, u16)>,
  /// The streams whose head message is part sent (used with interleaving; without
  /// interleaving `PendingQueue::locked` tracks the single part-sent stream).
  part_sent: FxHashSet<u16>,
  /// Overflow unnumbered messages by `(stream, generation)` when a stream has multiple
  /// incarnations queued at once.
  unnumbered: FxHashMap<(u16, u64), Waiting>,
  /// The incarnations of streams that are gone (unregistered) with messages still queued
  /// unnumbered: those messages are numbered as they reach the head of their stream's queue,
  /// from the counters the stream had (`retire`), as if they had all been numbered when it
  /// went (perf-1: they were, and an SSN/TSN reset numbered every one of them again).
  retired: BTreeMap<(u16, u64), Retired>,
  /// Overflow streams whose head is a message with its numbers (beyond
  /// `PendingQueue::numbered_head_inline`).
  numbered_heads: BTreeSet<u16>,
  /// The peer's Incoming SSN Reset Requests for every stream waiting here, by the first of
  /// the arrival numbers their resets took.
  groups: BTreeMap<u64, ResetGroup>,
  /// The groups with resets ready to leave.
  groups_ready: BTreeSet<u64>,
  /// While a group waits: each stream identifier given up since, with `alive_clock` then
  /// and when it had been taken, in order.
  closed_since: FxHashMap<u16, Vec<(u64, u64)>>,
}

impl PendingQueueCold {
  fn is_empty(&self) -> bool {
    self.priorities.is_empty()
      && self.resets.is_empty()
      && self.part_sent.is_empty()
      && self.unnumbered.is_empty()
      && self.retired.is_empty()
      && self.numbered_heads.is_empty()
      && self.groups.is_empty()
      && self.groups_ready.is_empty()
      && self.closed_since.is_empty()
  }

  fn shrink_idle(&mut self) {
    if self.resets.is_empty() {
      self.resets = BTreeSet::new();
    }
    if self.part_sent.is_empty() && self.part_sent.capacity() > 0 {
      self.part_sent = FxHashSet::default();
    }
    if self.unnumbered.is_empty() && self.unnumbered.capacity() > 0 {
      self.unnumbered = FxHashMap::default();
    }
    if self.retired.is_empty() {
      self.retired = BTreeMap::new();
    }
    if self.numbered_heads.is_empty() {
      self.numbered_heads = BTreeSet::new();
    }
    if self.groups.is_empty() {
      self.groups = BTreeMap::new();
    }
    if self.groups_ready.is_empty() {
      self.groups_ready = BTreeSet::new();
    }
    if self.closed_since.is_empty() && self.closed_since.capacity() > 0 {
      self.closed_since = FxHashMap::default();
    }
    if self.priorities.is_empty() && self.priorities.capacity() > 0 {
      self.priorities = FxHashMap::default();
    }
  }
}

/// The messages waiting to be sent, one queue per stream, and the stream scheduler (RFC 8260
/// section 3) that picks the stream whose data goes next.
///
/// Without user message interleaving a message that has had a fragment sent is finished
/// before any other stream is served (its fragments need consecutive TSNs), so the scheduler
/// chooses at message boundaries. With interleaving (I-DATA) it chooses for every chunk, and
/// each stream still sends one message at a time.
#[derive(Debug, Default)]
pub(crate) struct PendingQueue {
  scheduler: StreamScheduler,
  interleaving: bool,
  streams: FxHashMap<u16, StreamQueue>,
  /// The streams with a message at their head, by key.
  heads: HeadSet,
  /// Recycled `StreamQueue::entries` buffer so 1-message-at-a-time traffic does not
  /// allocate and free a `VecDeque` on every push/pop cycle. Released in `shrink_idle`.
  spare_entries: VecDeque<(u64, PendingEntry)>,
  /// Without interleaving: the stream whose message is part sent.
  locked: Option<u16>,
  /// Inline slot for the single stream whose head message is numbered (overflows to
  /// `PendingQueueCold::numbered_heads` if more than one stream has a numbered head).
  numbered_head_inline: Option<u16>,
  /// Only messages that are part sent may go on (see `set_only_part_sent`).
  only_part_sent: bool,
  next_arrival: u64,
  next_turn: u64,
  /// Fair queueing: the finish tag of the unit most recently started.
  virtual_time: u128,
  /// Round robin per packet: what a packet holds, what the current one holds so far, and
  /// the stream it belongs to.
  packet_budget: usize,
  packet_used: usize,
  packet_stream: Option<u16>,
  queue_len: usize,
  n_bytes: usize,
  /// The streams the association holds (`stream_opened`), each with `alive_clock` when it
  /// came to hold the identifier.
  alive: FxHashMap<u16, u64>,
  /// Counts the changes of `alive` and the groups' arrivals: orders them.
  alive_clock: u64,
  /// The streams of `alive` with something queued.
  alive_queued: usize,
  /// Lazily allocated cold maps for priorities, stream resets, interleaving part-sent
  /// tracking, and retired/multi-generation lazy numbering.
  cold: Option<Box<PendingQueueCold>>,
  /// Messages numbered or looked at for numbers on this thread's queues (tests bound it).
  #[cfg(test)]
  pub(crate) numbering_walked: usize,
}

/// The counters a stream numbers its messages from (`Stream::next_message_numbers`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NumberCounters {
  pub(crate) ssn: u16,
  pub(crate) ordered_mid: u32,
  pub(crate) unordered_mid: u32,
}

impl NumberCounters {
  /// The numbers of the next message, ordered or not, and the counters moved past it.
  fn take(&mut self, unordered: bool) -> (u16, u32) {
    if unordered {
      let mid = self.unordered_mid;
      self.unordered_mid = mid.wrapping_add(1);
      (self.ssn, mid)
    } else {
      let numbers = (self.ssn, self.ordered_mid);
      self.ssn = self.ssn.wrapping_add(1);
      self.ordered_mid = self.ordered_mid.wrapping_add(1);
      numbers
    }
  }

  /// Moves the counters past `waiting`'s messages.
  fn skip(&mut self, waiting: Waiting) {
    // Wrapping, as one step per message: the counts modulo the counters' ranges.
    self.ssn = self.ssn.wrapping_add(waiting.ordered as u16);
    self.ordered_mid = self.ordered_mid.wrapping_add(waiting.ordered as u32);
    self.unordered_mid =
      self.unordered_mid.wrapping_add(waiting.unordered as u32);
  }
}

/// How many messages wait for their numbers, ordered and unordered.
#[derive(Debug, Clone, Copy, Default)]
struct Waiting {
  ordered: usize,
  unordered: usize,
}

impl Waiting {
  fn count(&mut self, unordered: bool, up: bool) {
    let n = if unordered {
      &mut self.unordered
    } else {
      &mut self.ordered
    };
    *n = if up { *n + 1 } else { n.saturating_sub(1) };
  }

  fn is_empty(&self) -> bool {
    self.ordered == 0 && self.unordered == 0
  }
}

/// Numbers `message`, the next of `retired`'s messages, as numbering them all when the
/// stream went would have.
fn number_from_retired(
  retired: &mut Retired,
  message: &mut QueuedMessage,
  unordered: bool,
) {
  let (ssn, mid) = retired.next.take(unordered);
  let ssn = if unordered {
    retired.unordered_ssn
  } else {
    retired.unordered_ssn = retired.unordered_ssn.wrapping_add(1);
    ssn
  };
  message.set_numbers(Some(ssn), mid);
  retired.left.count(unordered, false);
}

/// A stream gone with messages queued unnumbered (`PendingQueue::retired`).
#[derive(Debug, Clone, Copy)]
struct Retired {
  /// What the next of them is numbered from.
  next: NumberCounters,
  /// The Stream Sequence Number an unordered message of them carries: the stream's, moved
  /// by each ordered message before it, and not changed by an SSN/TSN reset (which numbers
  /// only the ordered messages' SSNs again).
  unordered_ssn: u16,
  /// How many of them are left.
  left: Waiting,
}

impl PendingQueue {
  fn cold_mut(&mut self) -> &mut PendingQueueCold {
    self.cold.get_or_insert_with(Box::default)
  }

  fn has_groups(&self) -> bool {
    self.cold.as_ref().is_some_and(|c| !c.groups.is_empty())
  }

  fn insert_numbered_head(&mut self, stream: u16) {
    if self.numbered_head_inline == Some(stream) {
      return;
    }
    if self.numbered_head_inline.is_none()
      && self
        .cold
        .as_ref()
        .is_none_or(|c| !c.numbered_heads.contains(&stream))
    {
      self.numbered_head_inline = Some(stream);
      return;
    }
    self.cold_mut().numbered_heads.insert(stream);
  }

  fn remove_numbered_head(&mut self, stream: u16) {
    if self.numbered_head_inline == Some(stream) {
      self.numbered_head_inline = None;
    } else if let Some(cold) = self.cold.as_mut() {
      cold.numbered_heads.remove(&stream);
    }
  }

  fn has_numbered_head(&self, stream: u16) -> bool {
    self.numbered_head_inline == Some(stream)
      || self
        .cold
        .as_ref()
        .is_some_and(|c| c.numbered_heads.contains(&stream))
  }

  fn note_unnumbered(&mut self, stream: u16, generation: u64, unordered: bool) {
    if let Some(q) = self.streams.get_mut(&stream)
      && let Some((inline_gen, waiting)) = q.unnumbered_inline.as_mut()
      && *inline_gen == generation
    {
      waiting.count(unordered, true);
      return;
    }
    if let Some(cold) = self.cold.as_mut()
      && let Some(waiting) = cold.unnumbered.get_mut(&(stream, generation))
    {
      waiting.count(unordered, true);
      return;
    }
    if let Some(q) = self.streams.get_mut(&stream)
      && q.unnumbered_inline.is_none()
    {
      let mut waiting = Waiting::default();
      waiting.count(unordered, true);
      q.unnumbered_inline = Some((generation, waiting));
      return;
    }
    self
      .cold_mut()
      .unnumbered
      .entry((stream, generation))
      .or_default()
      .count(unordered, true);
  }

  /// Releases idle capacity in empty scheduling maps/trees/deques on quiescent associations.
  pub(crate) fn shrink_idle(&mut self) {
    let resets_empty = self.cold.as_ref().is_none_or(|c| c.resets.is_empty());
    if self.queue_len == 0 && resets_empty {
      if !self.streams.is_empty() {
        self.streams.retain(|_, sq| !sq.entries.is_empty());
      }
      if self.streams.is_empty() && self.streams.capacity() > 0 {
        self.streams = FxHashMap::default();
      }
      if self.heads.is_empty() {
        self.heads = HeadSet::Empty;
      }
      if self.spare_entries.capacity() > 0 {
        self.spare_entries = VecDeque::new();
      }
      if let Some(cold) = self.cold.as_mut() {
        if cold.is_empty() {
          self.cold = None;
        } else {
          cold.shrink_idle();
        }
      }
    }
  }

  pub(crate) fn new() -> Self {
    PendingQueue::default()
  }

  pub(crate) fn with_scheduler(scheduler: StreamScheduler) -> Self {
    PendingQueue {
      scheduler,
      ..PendingQueue::default()
    }
  }

  /// Whether the scheduler may switch streams between the fragments of a message: user
  /// message interleaving was negotiated (RFC 8260 2.2.2).
  pub(crate) fn set_interleaving(&mut self, interleaving: bool) {
    self.interleaving = interleaving;
  }

  /// Whether a packet carries the DATA of one stream only (RFC 8260 3.3).
  pub(crate) fn one_stream_per_packet(&self) -> bool {
    self.scheduler == StreamScheduler::RoundRobinPerPacket
  }

  /// The room a packet has for DATA chunks, for the round-robin-per-packet scheduler.
  pub(crate) fn set_packet_budget(&mut self, bytes: usize) {
    self.packet_budget = bytes;
  }

  /// Sets a stream's priority: its weight under weighted fair queueing (a stream with n
  /// times the weight gets n times the capacity) and its rank under the priority scheduler
  /// (the higher value goes first). Zero counts as one.
  pub(crate) fn set_weight(&mut self, stream: u16, weight: u16) {
    let w = weight.max(1);
    if w == DEFAULT_STREAM_WEIGHT {
      if let Some(cold) = self.cold.as_mut() {
        cold.priorities.remove(&stream);
      }
    } else {
      self.cold_mut().priorities.insert(stream, w);
    }
    if self.scheduler == StreamScheduler::Priority
      && let Some(q) = self.streams.get_mut(&stream)
      && let Some(key) = q.key
    {
      self.heads.remove(&(key, stream));
      let key = (u128::from(u16::MAX - w), key.1);
      q.key = Some(key);
      self.heads.insert((key, stream));
    }
  }

  /// A new stream took this identifier: it starts with the default priority.
  pub(crate) fn forget_weight(&mut self, stream: u16) {
    if self
      .cold
      .as_mut()
      .is_some_and(|c| c.priorities.remove(&stream).is_some())
    {
      self.set_weight(stream, DEFAULT_STREAM_WEIGHT);
    }
  }

  fn weight(&self, stream: u16) -> u16 {
    self
      .cold
      .as_ref()
      .and_then(|c| c.priorities.get(&stream).copied())
      .unwrap_or(DEFAULT_STREAM_WEIGHT)
  }

  /// The bytes of the unit at the head of a message that the fair schedulers account for:
  /// the chunk when interleaving, the whole message otherwise.
  fn unit_bytes(&self, message: &QueuedMessage) -> usize {
    if self.interleaving {
      message.peek().map_or(0, |c| c.user_data.len())
    } else {
      message.bytes()
    }
  }

  /// Takes the stream out of the scheduler's sets.
  fn unschedule(&mut self, stream: u16) {
    let Some(q) = self.streams.get_mut(&stream) else {
      return;
    };
    if let Some(key) = q.key.take() {
      self.heads.remove(&(key, stream));
    }
    if let Some((arrival, PendingEntry::Reset(_))) = q.entries.front() {
      let arrival = *arrival;
      if let Some(cold) = self.cold.as_mut() {
        cold.resets.remove(&(arrival, stream));
      }
    }
  }

  /// Puts the stream into the scheduler's sets by what is at its head now: a new unit.
  fn schedule(&mut self, stream: u16) {
    self.refresh_head(stream);
    let weight = u128::from(self.weight(stream));
    let Some(q) = self.streams.get(&stream) else {
      return;
    };
    let (arrival, unit) = match q.entries.front() {
      None => {
        let last_pushed = q.last_pushed;
        if let Some(sq) = self.streams.remove(&stream)
          && self.spare_entries.capacity() == 0
          && sq.entries.capacity() > 0
          && sq.entries.capacity() <= 16
        {
          self.spare_entries = sq.entries;
        }
        if self.alive.contains_key(&stream) {
          self.alive_queued -= 1;
        }
        if self.has_groups() {
          self.group_resets_ready(stream, last_pushed);
        }
        if self.packet_stream == Some(stream) {
          self.packet_stream = None;
          self.packet_used = 0;
        }
        return;
      }
      Some((arrival, PendingEntry::Reset(_))) => {
        let arrival = *arrival;
        self.cold_mut().resets.insert((arrival, stream));
        return;
      }
      Some((arrival, PendingEntry::Message(message))) => {
        (*arrival, self.unit_bytes(message))
      }
    };
    let fresh_turn = self.next_turn;
    let virtual_time = self.virtual_time;
    let Some(q) = self.streams.get_mut(&stream) else {
      return;
    };
    let key: Key = match self.scheduler {
      // RFC 8260 3.1: the order the application delivered the messages in.
      StreamScheduler::FirstComeFirstServed => (u128::from(arrival), 0),
      // 3.2: the streams take turns, a message or (interleaving) a chunk each.
      StreamScheduler::RoundRobin => {
        self.next_turn += 1;
        (0, fresh_turn)
      }
      // 3.3: a stream keeps its turn until its packet is full.
      StreamScheduler::RoundRobinPerPacket => {
        if q.turn.is_none() {
          self.next_turn += 1;
        }
        (0, *q.turn.get_or_insert(fresh_turn))
      }
      // 3.4: the higher priority first; equal priorities take turns.
      StreamScheduler::Priority => {
        self.next_turn += 1;
        (u128::from(u16::MAX - weight as u16), fresh_turn)
      }
      // 3.5, 3.6: self-clocked fair queueing. A unit's finish tag is the later of the
      // virtual time and its stream's last tag, plus its bytes over the stream's
      // weight; the lowest tag goes next. Fair capacity is every weight equal.
      StreamScheduler::FairCapacity | StreamScheduler::WeightedFairQueueing => {
        let weight = if self.scheduler == StreamScheduler::FairCapacity {
          1
        } else {
          weight
        };
        let start = q.last_finish.max(virtual_time);
        let finish = start + ((unit as u128) << 16) / weight;
        q.last_finish = finish;
        (finish, 0)
      }
    };
    q.key = Some(key);
    self.heads.insert((key, stream));
  }

  /// The head of `stream` changed: a message of a stream gone takes its numbers now, and
  /// `numbered_heads` follows the head.
  fn refresh_head(&mut self, stream: u16) {
    let Some((_, PendingEntry::Message(message))) = self
      .streams
      .get_mut(&stream)
      .and_then(|q| q.entries.front_mut())
    else {
      self.remove_numbered_head(stream);
      return;
    };
    if let Some((generation, unordered)) = message.pending_numbers()
      && let Some(cold) = self.cold.as_mut()
      && let Some(retired) = cold.retired.get_mut(&(stream, generation))
    {
      #[cfg(test)]
      {
        self.numbering_walked += 1;
      }
      number_from_retired(retired, message, unordered);
      if retired.left.is_empty() {
        cold.retired.remove(&(stream, generation));
      }
    }
    let is_pending = message.numbers_pending();
    if is_pending {
      self.remove_numbered_head(stream);
    } else {
      self.insert_numbered_head(stream);
    }
  }

  /// A message waiting for its numbers left the queue without them.
  fn forget_unnumbered(
    &mut self,
    stream: u16,
    generation: u64,
    unordered: bool,
  ) {
    let key = (stream, generation);
    if let Some(cold) = self.cold.as_mut()
      && let Some(retired) = cold.retired.get_mut(&key)
    {
      retired.left.count(unordered, false);
      if retired.left.is_empty() {
        cold.retired.remove(&key);
      }
      return;
    }
    if let Some(q) = self.streams.get_mut(&stream)
      && let Some((inline_gen, waiting)) = q.unnumbered_inline.as_mut()
      && *inline_gen == generation
    {
      waiting.count(unordered, false);
      if waiting.is_empty() {
        q.unnumbered_inline = None;
      }
      return;
    }
    if let Some(cold) = self.cold.as_mut()
      && let Some(waiting) = cold.unnumbered.get_mut(&key)
    {
      waiting.count(unordered, false);
      if waiting.is_empty() {
        cold.unnumbered.remove(&key);
      }
    }
  }

  fn push(&mut self, stream: u16, entry: PendingEntry) {
    if self.has_groups() {
      self.materialise_group_resets(stream);
    }
    let arrival = self.next_arrival;
    self.next_arrival += 1;
    self.push_at(stream, arrival, entry);
  }

  fn push_at(&mut self, stream: u16, arrival: u64, entry: PendingEntry) {
    let mut created = false;
    let spare = &mut self.spare_entries;
    let q = self.streams.entry(stream).or_insert_with(|| {
      created = true;
      StreamQueue {
        entries: std::mem::take(spare),
        ..StreamQueue::default()
      }
    });
    let was_empty = q.entries.is_empty();
    q.entries.push_back((arrival, entry));
    q.last_pushed = arrival;
    if created && self.alive.contains_key(&stream) {
      self.alive_queued += 1;
    }
    if was_empty {
      self.schedule(stream);
    }
  }

  /// The association holds stream `stream` from now on (an identifier held already stays
  /// held: a stream replaced by another of the same identifier was never given up).
  pub(crate) fn stream_opened(&mut self, stream: u16) {
    if self.alive.contains_key(&stream) {
      return;
    }
    self.alive_clock += 1;
    self.alive.insert(stream, self.alive_clock);
    if self.streams.contains_key(&stream) {
      self.alive_queued += 1;
    }
  }

  /// The association no longer holds stream `stream`.
  pub(crate) fn stream_closed(&mut self, stream: u16) {
    let Some(opened) = self.alive.remove(&stream) else {
      return;
    };
    self.alive_clock += 1;
    if self.streams.contains_key(&stream) {
      self.alive_queued -= 1;
    }
    if let Some(cold) = self.cold.as_mut()
      && !cold.groups.is_empty()
    {
      cold
        .closed_since
        .entry(stream)
        .or_default()
        .push((self.alive_clock, opened));
    }
  }

  /// Whether the association held stream `stream` at `alive_clock` value `at` (that of a
  /// group waiting).
  fn alive_at(&self, stream: u16, at: u64) -> bool {
    if self.alive.get(&stream).is_some_and(|opened| *opened < at) {
      return true;
    }
    // Held then and given up since: the first time it was given up after `at`.
    self
      .cold
      .as_ref()
      .and_then(|c| c.closed_since.get(&stream))
      .is_some_and(|closed| {
        let first = closed.partition_point(|(when, _)| *when < at);
        closed.get(first).is_some_and(|(_, opened)| *opened < at)
      })
  }

  /// Queues the resets of the peer's Incoming SSN Reset Request `rsn` for every stream: one
  /// for each stream the association holds, each behind what was written to its stream
  /// before, as a marker pushed on each stream would be. Returns how many.
  pub(crate) fn push_reset_group(&mut self, rsn: u32) -> usize {
    let count = self.alive.len();
    if count == 0 {
      return 0;
    }
    #[cfg(test)]
    assert_eq!(
      self.alive_queued,
      self
        .alive
        .keys()
        .filter(|id| self.streams.contains_key(id))
        .count(),
      "streams held with something queued"
    );
    // The arrival numbers the markers would have taken, one per stream.
    let block = self.next_arrival;
    self.next_arrival += count as u64;
    self.queue_len += count;
    self.alive_clock += 1;
    let waiting = self.alive_queued;
    let ready = count - waiting;
    let at = self.alive_clock;
    let cold = self.cold_mut();
    if ready > 0 {
      cold.groups_ready.insert(block);
    }
    cold.groups.insert(
      block,
      ResetGroup {
        rsn,
        at,
        ready,
        waiting,
        first_left: false,
        materialised: FxHashSet::default(),
        drained: FxHashSet::default(),
      },
    );
    count
  }

  /// Whether the reset of `stream` of the group `block` waits here without a marker.
  fn group_holds(&self, block: u64, group: &ResetGroup, stream: u16) -> bool {
    if group.materialised.contains(&stream) {
      return false;
    }
    match self.streams.get(&stream) {
      // Its stream had nothing queued (it leaves with the first ready resets), or sent
      // what it had.
      None => {
        group.drained.contains(&stream)
          || (!group.first_left && self.alive_at(stream, group.at))
      }
      // Behind what was queued before the request, nothing pushed since.
      Some(q) => q.last_pushed < block && self.alive_at(stream, group.at),
    }
  }

  /// Something is written to `stream`: the resets of it the groups hold become markers in
  /// its queue first, each where its arrival number puts it, so that what is written now
  /// waits behind them as it would behind markers.
  fn materialise_group_resets(&mut self, stream: u16) {
    let ready_kind = !self.streams.contains_key(&stream);
    let blocks: Vec<u64> = self
      .cold
      .as_ref()
      .into_iter()
      .flat_map(|c| c.groups.iter())
      .filter(|(block, group)| self.group_holds(**block, group, stream))
      .map(|(block, _)| *block)
      .collect();
    for block in blocks {
      let (rsn, done) = {
        let Some(cold) = self.cold.as_mut() else {
          break;
        };
        let Some(group) = cold.groups.get_mut(&block) else {
          continue;
        };
        let rsn = group.rsn;
        if ready_kind {
          group.ready -= 1;
          group.drained.remove(&stream);
          if group.ready == 0 {
            cold.groups_ready.remove(&block);
          }
        } else {
          group.waiting -= 1;
        }
        group.materialised.insert(stream);
        (rsn, group.ready == 0 && group.waiting == 0)
      };
      if done {
        self.remove_group(block);
      }
      self.push_at(
        stream,
        block,
        PendingEntry::Reset(ResetMarker {
          stream_identifier: stream,
          generation: 0,
          response_to: Some(rsn),
          count: 1,
        }),
      );
    }
  }

  /// The queue of `stream`, last pushed `last_pushed`, became empty: the resets of it the
  /// groups held behind its data are ready.
  fn group_resets_ready(&mut self, stream: u16, last_pushed: u64) {
    let blocks: Vec<u64> = self
      .cold
      .as_ref()
      .into_iter()
      .flat_map(|c| c.groups.iter())
      .filter(|(block, group)| {
        last_pushed < **block
          && !group.materialised.contains(&stream)
          && self.alive_at(stream, group.at)
      })
      .map(|(block, _)| *block)
      .collect();
    if let Some(cold) = self.cold.as_mut() {
      for block in blocks {
        if let Some(group) = cold.groups.get_mut(&block) {
          group.waiting -= 1;
          group.ready += 1;
          group.drained.insert(stream);
          cold.groups_ready.insert(block);
        }
      }
    }
  }

  fn remove_group(&mut self, block: u64) {
    if let Some(cold) = self.cold.as_mut() {
      cold.groups.remove(&block);
      cold.groups_ready.remove(&block);
      if cold.groups.is_empty() {
        cold.closed_since = FxHashMap::default();
      }
    }
  }

  /// The ready resets of group `block` leave together.
  fn pop_group(&mut self, block: u64) -> Option<ResetMarker> {
    let (count, rsn, done) = {
      let cold = self.cold.as_mut()?;
      let group = cold.groups.get_mut(&block)?;
      let count = group.ready;
      self.queue_len = self.queue_len.checked_sub(count)?;
      group.ready = 0;
      group.first_left = true;
      group.drained = FxHashSet::default();
      let (rsn, done) = (group.rsn, group.waiting == 0);
      cold.groups_ready.remove(&block);
      (count, rsn, done)
    };
    if done {
      self.remove_group(block);
    }
    Some(ResetMarker {
      stream_identifier: 0,
      generation: 0,
      response_to: Some(rsn),
      count,
    })
  }

  /// Enqueue one complete packetized message. An empty packetization is a
  /// no-op, matching an empty application write.
  pub(crate) fn push_whole(&mut self, chunk: ChunkPayloadData) {
    self.push_queued_message(QueuedMessage::Whole(chunk));
  }

  pub(crate) fn push_message(&mut self, chunks: Vec<ChunkPayloadData>) {
    let Some(message) = QueuedMessage::new(chunks) else {
      return;
    };
    self.push_queued_message(message);
  }

  fn push_queued_message(&mut self, message: QueuedMessage) {
    self.n_bytes += message.bytes();
    self.queue_len += message.len();
    let snapshot = message.snapshot();
    let stream = snapshot.stream_identifier;
    let pending = message.pending_numbers();
    self.push(stream, PendingEntry::Message(message));
    if let Some((generation, unordered)) = pending {
      self.note_unnumbered(stream, generation, unordered);
    }
  }

  pub(crate) fn push_reset(&mut self, reset: ResetMarker) {
    self.queue_len += 1;
    self.push(reset.stream_identifier, PendingEntry::Reset(reset));
  }

  /// The stream whose message goes next.
  fn next_stream(&self) -> Option<u16> {
    if let Some(stream) = self.locked {
      return Some(stream);
    }
    if self.only_part_sent {
      return self
        .cold
        .as_ref()
        .and_then(|c| c.part_sent.iter().copied().min());
    }
    if let Some(stream) = self.packet_stream
      && self.streams.get(&stream).is_some_and(|q| q.key.is_some())
    {
      return Some(stream);
    }
    self.heads.first().map(|(_, stream)| stream)
  }

  fn head_message(&self, stream: u16) -> Option<&QueuedMessage> {
    match self.streams.get(&stream)?.entries.front()? {
      (_, PendingEntry::Message(message)) => Some(message),
      (_, PendingEntry::Reset(_)) => None,
    }
  }

  pub(crate) fn peek(&self) -> Option<&ChunkPayloadData> {
    self.head_message(self.next_stream()?)?.peek()
  }

  /// A reset leaves once the messages written to its stream before it have left. It waits
  /// for no other stream, and not for a message that is part sent without interleaving.
  pub(crate) fn pop_ready_reset(&mut self) -> Option<ResetMarker> {
    if self.locked.is_some() {
      return None;
    }
    let cold = self.cold.as_ref()?;
    // By arrival, the resets of a group in the place of their markers.
    let marker = cold.resets.first().copied();
    if let Some(&block) = cold.groups_ready.first()
      && marker.is_none_or(|(arrival, _)| block < arrival)
    {
      return self.pop_group(block);
    }
    let (_, stream) = marker?;
    let queue_len = self.queue_len.checked_sub(1)?;
    self.unschedule(stream);
    let entry = self.streams.get_mut(&stream)?.entries.pop_front();
    self.schedule(stream);
    let Some((_, PendingEntry::Reset(reset))) = entry else {
      return None;
    };
    self.queue_len = queue_len;
    Some(reset)
  }

  /// The stream whose head is the message `id`, among the streams a message can be
  /// abandoned on: the one that goes next and the ones part sent.
  fn stream_of_head(&self, id: MessageId) -> Option<u16> {
    let is_head = |stream: &u16| {
      self
        .head_message(*stream)
        .is_some_and(|m| m.snapshot().id == Some(id))
    };
    self
      .locked
      .into_iter()
      .chain(self.next_stream())
      .chain(self.cold.iter().flat_map(|c| c.part_sent.iter().copied()))
      .find(is_head)
  }

  /// Remove the rest of this message once. A repeated call cannot consume
  /// the next message, even when it has the same stream and policy metadata.
  pub(crate) fn drain_message(
    &mut self,
    id: MessageId,
  ) -> Result<Vec<ChunkPayloadData>> {
    let Some(stream) = self.stream_of_head(id) else {
      return Ok(vec![]);
    };
    let Some(message) = self.head_message(stream) else {
      return Ok(vec![]);
    };
    let (count, bytes) = message.validate_tail()?;
    if count > self.queue_len || bytes > self.n_bytes {
      return Err(Error::OtherSctpErr(
        "invalid pending message accounting".into(),
      ));
    }
    self.unschedule(stream);
    let entry = self
      .streams
      .get_mut(&stream)
      .and_then(|q| q.entries.pop_front());
    self.finish_message(stream);
    self.schedule(stream);
    let Some((_, PendingEntry::Message(message))) = entry else {
      return Err(Error::OtherSctpErr("missing pending message".into()));
    };
    if let Some((generation, unordered)) = message.pending_numbers() {
      self.forget_unnumbered(stream, generation, unordered);
    }
    self.queue_len -= count;
    self.n_bytes -= bytes;
    Ok(message.into_fragments())
  }

  /// RFC 7496 3.2: the queued messages of the priority policy nothing of which has been sent
  /// or numbered, as (message, priority, bytes, arrival). Abandoning one takes no TSN and no
  /// FORWARD TSN.
  pub(crate) fn unsent_priority_messages(
    &self,
  ) -> Vec<(MessageId, u32, usize, u64)> {
    let mut found = vec![];
    for q in self.streams.values() {
      for (i, (arrival, entry)) in q.entries.iter().enumerate() {
        if i == 0 && q.part_sent {
          continue;
        }
        let PendingEntry::Message(message) = entry else {
          continue;
        };
        let snapshot = message.snapshot();
        if let (Some(id), MessageReliability::Priority { priority }) =
                    (snapshot.id, snapshot.reliability)
                    && message
                        .peek()
                        .is_some_and(|c| c.beginning_fragment && c.numbers_pending)
                    // Numbered as if numbered when its stream went (`retired`).
                    && self.cold.as_ref().is_none_or(|c| {
                        !c.retired
                            .contains_key(&(snapshot.stream_identifier, snapshot.stream_generation))
                    })
        {
          found.push((id, priority, message.bytes(), *arrival));
        }
      }
    }
    found
  }

  /// Removes the message `id`, wherever it waits in its stream's queue, when nothing of it
  /// has been sent. Returns its fragments (none when it is not queued).
  pub(crate) fn remove_unsent_message(
    &mut self,
    id: MessageId,
  ) -> Result<Vec<ChunkPayloadData>> {
    let found = self.streams.iter().find_map(|(stream, q)| {
            q.entries
                .iter()
                .position(|(_, entry)| {
                    matches!(entry, PendingEntry::Message(m) if m.snapshot().id == Some(id))
                })
                .map(|index| (*stream, index, index == 0 && q.part_sent))
        });
    let Some((stream, index, part_sent)) = found else {
      return Ok(vec![]);
    };
    if part_sent {
      return Err(Error::OtherSctpErr(
        "a message part sent cannot be removed unsent".into(),
      ));
    }
    let (count, bytes) =
      match self.streams.get(&stream).and_then(|q| q.entries.get(index)) {
        Some((_, PendingEntry::Message(message))) => message.validate_tail()?,
        _ => return Err(Error::OtherSctpErr("missing pending message".into())),
      };
    if count > self.queue_len || bytes > self.n_bytes {
      return Err(Error::OtherSctpErr(
        "invalid pending message accounting".into(),
      ));
    }
    if index == 0 {
      self.unschedule(stream);
    }
    let entry = self
      .streams
      .get_mut(&stream)
      .and_then(|q| q.entries.remove(index));
    if index == 0 {
      self.schedule(stream);
    }
    let Some((_, PendingEntry::Message(message))) = entry else {
      return Err(Error::OtherSctpErr("missing pending message".into()));
    };
    if let Some((generation, unordered)) = message.pending_numbers() {
      self.forget_unnumbered(stream, generation, unordered);
    }
    self.queue_len -= count;
    self.n_bytes -= bytes;
    Ok(message.into_fragments())
  }

  /// The message at the head of `stream` is over: sent to its last fragment, or abandoned.
  fn finish_message(&mut self, stream: u16) {
    if self.locked == Some(stream) {
      self.locked = None;
    }
    if let Some(cold) = self.cold.as_mut() {
      cold.part_sent.remove(&stream);
    }
    if let Some(q) = self.streams.get_mut(&stream) {
      q.part_sent = false;
    }
  }

  /// Round robin per packet: the packet being filled is closed, and the stream it
  /// belonged to gives up its turn. Called when a new packet is started.
  pub(crate) fn start_packet(&mut self) {
    self.packet_used = 0;
    let Some(stream) = self.packet_stream.take() else {
      return;
    };
    if let Some(q) = self.streams.get_mut(&stream)
      && q.turn.take().is_some()
      && q.key.is_some()
    {
      self.unschedule(stream);
      self.schedule(stream);
    }
  }

  /// Takes the next fragment of the stream the scheduler picks. `beginning_fragment` is
  /// what the caller saw with `peek`: a fragment that does not match it is not taken.
  pub(crate) fn pop(
    &mut self,
    beginning_fragment: bool,
    _unordered: bool,
  ) -> Option<ChunkPayloadData> {
    let stream = self.next_stream()?;
    let head = self.head_message(stream)?.peek()?;
    if head.beginning_fragment != beginning_fragment {
      return None;
    }
    let n_bytes = self.n_bytes.checked_sub(head.user_data.len())?;
    let queue_len = self.queue_len.checked_sub(1)?;
    let fair = matches!(
      self.scheduler,
      StreamScheduler::FairCapacity | StreamScheduler::WeightedFairQueueing
    );
    let q = self.streams.get_mut(&stream)?;
    let key = q.key;
    let c = pop_front_fragment(&mut q.entries, tagged_message, tagged_whole)?;
    q.part_sent = !c.ending_fragment;
    if c.numbers_pending && c.beginning_fragment {
      self.forget_unnumbered(stream, c.stream_generation, c.unordered);
    }
    self.n_bytes = n_bytes;
    self.queue_len = queue_len;

    // The virtual time moves to a unit's finish tag as the unit starts.
    if fair
      && (self.interleaving || c.beginning_fragment)
      && let Some((finish, _)) = key
    {
      self.virtual_time = self.virtual_time.max(finish);
    }

    if c.ending_fragment {
      self.finish_message(stream);
    } else if !self.interleaving {
      self.locked = Some(stream);
    } else {
      self.cold_mut().part_sent.insert(stream);
    }

    if self.scheduler == StreamScheduler::RoundRobinPerPacket {
      self.packet_stream = Some(stream);
      self.packet_used += c.wire_size();
    }
    // The unit is done when its message is, or with every chunk when interleaving.
    if c.ending_fragment || self.interleaving {
      self.unschedule(stream);
      self.schedule(stream);
    }
    if self.scheduler == StreamScheduler::RoundRobinPerPacket
      && self.locked.is_none()
    {
      // The stream keeps the packet while its next chunk still fits.
      let fits = self
        .head_message(stream)
        .and_then(QueuedMessage::peek)
        .is_some_and(|next| {
          self.packet_used + next.wire_size() <= self.packet_budget
        });
      if !fits {
        self.start_packet();
      }
    }
    Some(c)
  }

  pub(crate) fn get_num_bytes(&self) -> usize {
    self.n_bytes
  }

  /// Whether anything written to `stream` waits here: a message, or part of one, or a reset
  /// (one of a group's included).
  pub(crate) fn holds_stream(&self, stream: u16) -> bool {
    self
      .streams
      .get(&stream)
      .is_some_and(|q| !q.entries.is_empty())
      || self.cold.as_ref().is_some_and(|c| {
        c.groups
          .iter()
          .any(|(block, group)| self.group_holds(*block, group, stream))
      })
  }

  /// Whether a message is part sent: its remaining fragments go before a pause in sending.
  pub(crate) fn is_mid_message(&self) -> bool {
    self.locked.is_some()
      || self.cold.as_ref().is_some_and(|c| !c.part_sent.is_empty())
  }

  /// While set, only the messages that are part sent go on; nothing new is started.
  pub(crate) fn set_only_part_sent(&mut self, only: bool) {
    self.only_part_sent = only;
  }

  /// Numbers the message at the head of `stream` if it is of the stream's incarnation
  /// `generation` and has no numbers yet. `number` is called with whether it is unordered
  /// and returns its Stream Sequence Number and Message Identifier. The fragments of a
  /// message all get the same numbers. Returns how many messages were numbered (0 or 1).
  pub(crate) fn number_head(
    &mut self,
    stream: u16,
    generation: u64,
    number: impl FnOnce(bool) -> (u16, u32),
  ) -> usize {
    let Some(q) = self.streams.get_mut(&stream) else {
      return 0;
    };
    let Some((_, PendingEntry::Message(message))) = q.entries.front_mut()
    else {
      return 0;
    };
    #[cfg(test)]
    {
      self.numbering_walked += 1;
    }
    let Some((message_generation, unordered)) = message.pending_numbers()
    else {
      return 0;
    };
    if message_generation != generation {
      return 0;
    }
    let (ssn, mid) = number(unordered);
    message.set_numbers(Some(ssn), mid);
    let handled_inline = if let Some((inline_gen, waiting)) =
      q.unnumbered_inline.as_mut()
      && *inline_gen == generation
    {
      waiting.count(unordered, false);
      if waiting.is_empty() {
        q.unnumbered_inline = None;
      }
      true
    } else {
      false
    };
    if !handled_inline
      && let Some(cold) = self.cold.as_mut()
      && let Some(waiting) = cold.unnumbered.get_mut(&(stream, generation))
    {
      waiting.count(unordered, false);
      if waiting.is_empty() {
        cold.unnumbered.remove(&(stream, generation));
      }
    }
    self.insert_numbered_head(stream);
    1
  }

  /// The incarnation `generation` of `stream` is gone; its messages still queued without
  /// numbers go on, numbered from `counters` (the stream's) in the order the stream sends
  /// them, as numbering them all now would number them. Each takes its numbers when it
  /// reaches the head of the stream's queue (perf-1: every one was numbered here, and
  /// numbered again by each SSN/TSN reset).
  pub(crate) fn retire(
    &mut self,
    stream: u16,
    generation: u64,
    counters: NumberCounters,
  ) {
    let left = if let Some(q) = self.streams.get_mut(&stream)
      && let Some((inline_gen, waiting)) = q.unnumbered_inline
      && inline_gen == generation
    {
      q.unnumbered_inline = None;
      Some(waiting)
    } else {
      self
        .cold
        .as_mut()
        .and_then(|c| c.unnumbered.remove(&(stream, generation)))
    };
    let Some(left) = left else {
      return;
    };
    self.cold_mut().retired.insert(
      (stream, generation),
      Retired {
        next: counters,
        unordered_ssn: counters.ssn,
        left,
      },
    );
    self.refresh_head(stream);
  }

  /// Gives every message still queued with numbers, or numbered as if (`retired`), new
  /// numbers in the order its stream sends them, each stream from 0 (RFC 6525 5.2.4 G5,
  /// 5.2.7 H5: after an SSN/TSN reset every stream starts over); an unordered message
  /// keeps its Stream Sequence Number. Returns, for each stream with such messages, the
  /// counters its next message is numbered from. The messages waiting for numbers of a
  /// stream that is still there are numbered when they leave, from the stream's counters.
  ///
  /// Only a stream's head can have numbers, and the messages of `retired` take theirs at the
  /// head: each stream with either is visited once, and nothing else (perf-1: every queued
  /// message was walked, and every numbered one numbered again).
  pub(crate) fn renumber(&mut self) -> Vec<(u16, NumberCounters)> {
    let mut streams: BTreeSet<u16> = self
      .cold
      .as_ref()
      .map(|c| c.numbered_heads.clone())
      .unwrap_or_default();
    if let Some(stream) = self.numbered_head_inline {
      streams.insert(stream);
    }
    if let Some(cold) = self.cold.as_ref() {
      streams.extend(cold.retired.keys().map(|(stream, _)| *stream));
    }
    let mut next_counters = Vec::with_capacity(streams.len());
    for stream in streams {
      #[cfg(test)]
      {
        self.numbering_walked += 1;
      }
      let mut next = NumberCounters::default();
      if self.has_numbered_head(stream)
        && let Some((_, PendingEntry::Message(message))) = self
          .streams
          .get_mut(&stream)
          .and_then(|q| q.entries.front_mut())
      {
        let unordered = message.is_unordered();
        let (ssn, mid) = next.take(unordered);
        message.set_numbers((!unordered).then_some(ssn), mid);
      }
      if let Some(cold) = self.cold.as_mut() {
        for (_, retired) in
          cold.retired.range_mut((stream, 0)..=(stream, u64::MAX))
        {
          #[cfg(test)]
          {
            self.numbering_walked += 1;
          }
          retired.next = next;
          next.skip(retired.left);
        }
      }
      next_counters.push((stream, next));
    }
    next_counters
  }

  pub(crate) fn len(&self) -> usize {
    self.queue_len
  }

  /// Takes every message still waiting, whole or the unsent tail of one part sent, in the
  /// order they were written (across streams), and leaves the queue empty with its
  /// configuration. For an association that ended: what it never sent (RFC 9260 8.1,
  /// 11.1.14). Resets waiting here are dropped.
  pub(crate) fn take_all_messages(&mut self) -> Vec<Vec<ChunkPayloadData>> {
    let mut messages: Vec<(u64, Vec<ChunkPayloadData>)> = Vec::new();
    for (stream, queue) in self.streams.iter_mut() {
      for (arrival, entry) in queue.entries.drain(..) {
        if let PendingEntry::Message(mut message) = entry {
          // What a stream gone left has the numbers it would have had.
          if let Some((generation, unordered)) = message.pending_numbers()
            && let Some(cold) = self.cold.as_mut()
            && let Some(retired) = cold.retired.get_mut(&(*stream, generation))
          {
            number_from_retired(retired, &mut message, unordered);
          }
          messages.push((arrival, message.into_fragments()));
        }
      }
    }
    messages.sort_by_key(|(arrival, _)| *arrival);
    let priorities = self
      .cold
      .as_mut()
      .map(|c| std::mem::take(&mut c.priorities))
      .unwrap_or_default();
    let cold = (!priorities.is_empty()).then(|| {
      Box::new(PendingQueueCold {
        priorities,
        ..PendingQueueCold::default()
      })
    });
    *self = PendingQueue {
      scheduler: self.scheduler,
      interleaving: self.interleaving,
      packet_budget: self.packet_budget,
      next_arrival: self.next_arrival,
      alive: std::mem::take(&mut self.alive),
      alive_clock: self.alive_clock,
      cold,
      ..PendingQueue::default()
    };
    messages.into_iter().map(|(_, m)| m).collect()
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use bytes::Bytes;

  use super::*;

  fn fragment(
    beginning: bool,
    ending: bool,
    unordered: bool,
  ) -> ChunkPayloadData {
    ChunkPayloadData {
      message_id: MessageId::new(0),
      beginning_fragment: beginning,
      ending_fragment: ending,
      unordered,
      user_data: Bytes::from_static(b"data"),
      ..Default::default()
    }
  }

  #[test]
  fn invalid_message_drain_preserves_fragments_and_accounting() {
    for unordered in [false, true] {
      for next_message in [false, true] {
        let mut queue = PendingQueue::new();
        queue.push_message(vec![
          fragment(true, false, unordered),
          fragment(false, false, unordered),
        ]);
        if next_message {
          // Even a malformed tail must not consume the next owner.
          queue.push_message(vec![fragment(true, true, unordered)]);
        }
        let id = queue.peek().unwrap().message_id.unwrap();
        let (len, bytes) = (queue.len(), queue.get_num_bytes());
        assert!(queue.drain_message(id).is_err());
        assert_eq!(Some(id), queue.peek().unwrap().message_id);
        assert_eq!(len, queue.len());
        assert_eq!(bytes, queue.get_num_bytes());
        assert!(!queue.is_mid_message());
      }
    }
  }

  #[test]
  fn missing_beginning_is_an_error_without_mutation() {
    let mut queue = PendingQueue::new();
    queue.push_message(vec![fragment(false, true, false)]);
    let id = queue.peek().unwrap().message_id.unwrap();
    assert!(queue.drain_message(id).is_err());
    assert_eq!(Some(id), queue.peek().unwrap().message_id);
    assert_eq!(1, queue.len());
    assert_eq!(4, queue.get_num_bytes());
  }

  #[test]
  fn invalid_batch_pop_preserves_fragments_and_accounting() {
    for unordered in [false, true] {
      for early_end in [false, true] {
        let mut queue = PendingQueue::new();
        queue.push_message(vec![
          fragment(true, early_end, unordered),
          fragment(!early_end, true, unordered),
        ]);
        let mut later = fragment(true, true, unordered);
        later.message_id = MessageId::new(1);
        queue.push_message(vec![later]);
        if !early_end {
          // The first fragment is valid, but the tail repeats B.
          assert!(queue.pop(true, unordered).is_some());
        }
        let (len, bytes) = (queue.len(), queue.get_num_bytes());
        let first = queue.peek().unwrap();
        let id = first.message_id.unwrap();
        assert!(queue.pop(first.beginning_fragment, unordered).is_none());
        assert!(queue.drain_message(id).is_err());
        assert_eq!(Some(id), queue.peek().unwrap().message_id);
        assert_eq!(len, queue.len());
        assert_eq!(bytes, queue.get_num_bytes());
        assert_eq!(!early_end, queue.is_mid_message());
      }
    }
  }

  #[test]
  fn draining_selected_tail_preserves_other_queue_and_is_idempotent()
  -> Result<()> {
    for unordered in [false, true] {
      let mut queue = PendingQueue::new();
      let chunks = vec![
        fragment(true, false, unordered),
        fragment(false, true, unordered),
      ];
      let buffer = chunks.as_ptr();
      queue.push_message(chunks);
      assert!(queue.pop(true, unordered).is_some());
      queue.push_message(vec![]);
      let mut other = fragment(true, true, !unordered);
      other.message_id = MessageId::new(1);
      queue.push_message(vec![other]);
      let id = queue.peek().unwrap().message_id.unwrap();
      let tail = queue.drain_message(id)?;
      assert_eq!(1, tail.len());
      assert_eq!(buffer, tail.as_ptr());
      assert!(queue.drain_message(id)?.is_empty());
      assert!(!queue.is_mid_message());
      assert_eq!(1, queue.len());
      assert_eq!(4, queue.get_num_bytes());
      assert_eq!(!unordered, queue.peek().unwrap().unordered);
    }
    Ok(())
  }

  #[test]
  fn message_reuses_fragment_buffer_and_keeps_policy_after_a_sent_prefix() {
    let mut queue = PendingQueue::new();
    let created = Instant::now();
    let deadline = created + Duration::from_millis(100);
    let mut first = fragment(true, false, false);
    first.stream_generation = 7;
    first.created_at = Some(created);
    first.payload_type = PayloadProtocolIdentifier::Binary;
    first.reliability = MessageReliability::Timed { deadline };
    let mut tail = fragment(false, true, false);
    tail.stream_generation = 7;
    tail.reliability = MessageReliability::Rexmit {
      max_retransmits: 99,
    };
    let chunks = vec![first, tail];
    let buffer = chunks.as_ptr();
    let capacity = chunks.capacity();
    queue.push_message(chunks);
    let Some((
      _,
      PendingEntry::Message(QueuedMessage::Fragmented { fragments, .. }),
    )) = queue.streams[&0].entries.front()
    else {
      panic!("expected a fragmented message");
    };
    assert_eq!(buffer, fragments.as_slices().0.as_ptr());
    assert_eq!(capacity, fragments.capacity());
    queue.pop(true, false).unwrap();
    // A different unordered message cannot interrupt the remaining tail.
    let mut other = fragment(true, true, true);
    other.message_id = MessageId::new(1);
    queue.push_message(vec![other]);
    assert_eq!(MessageId::new(0), queue.peek().unwrap().message_id);
    assert!(matches!(
      queue.streams[&0].entries.front(),
      Some((
        _,
        PendingEntry::Message(QueuedMessage::Fragmented {
          next_fragment: 1,
          ..
        })
      ))
    ));
    let tail = queue.pop(false, false).unwrap();
    assert_eq!(Some(created), tail.created_at);
    assert_eq!(Some(deadline), tail.reliability.deadline());
    assert_eq!(PayloadProtocolIdentifier::Binary, tail.payload_type);
    assert_eq!(7, tail.stream_generation);
    assert_eq!(MessageId::new(1), queue.peek().unwrap().message_id);
    queue.pop(true, true).unwrap();
    assert!(queue.is_empty());
    assert_eq!(0, queue.get_num_bytes());
  }

  #[test]
  fn zero_size_data_is_not_a_reset_marker() {
    for id in [None, MessageId::new(1)] {
      let mut queue = PendingQueue::new();
      let mut data = fragment(true, true, false);
      data.message_id = id;
      data.user_data = Bytes::new();
      queue.push_message(vec![data]);
      assert_eq!(1, queue.len());
      assert_eq!(0, queue.get_num_bytes());
      assert!(queue.pop_ready_reset().is_none());
      assert_eq!(id, queue.peek().unwrap().message_id);
      queue.pop(true, false).unwrap();
      assert!(queue.is_empty());
    }
  }

  #[test]
  fn sending_or_abandoning_a_tail_preserves_the_reset_boundary() -> Result<()> {
    for unordered in [false, true] {
      for abandon in [false, true] {
        let mut queue = PendingQueue::new();
        queue.push_message(vec![
          fragment(true, false, unordered),
          fragment(false, true, unordered),
        ]);
        queue.push_reset(ResetMarker::new(0));
        let mut later = fragment(true, true, false);
        later.message_id = MessageId::new(1);
        later.stream_generation += 1;
        queue.push_message(vec![later]);

        let id = queue.pop(true, unordered).unwrap().message_id.unwrap();
        assert!(queue.pop_ready_reset().is_none());
        assert_eq!(3, queue.len());
        assert_eq!(8, queue.get_num_bytes());
        if abandon {
          assert_eq!(1, queue.drain_message(id)?.len());
          assert!(queue.drain_message(id)?.is_empty());
        } else {
          assert!(queue.pop(false, unordered).unwrap().ending_fragment);
        }
        // Neither DATA operation can consume a control marker.
        assert!(queue.peek().is_none());
        assert!(queue.pop(true, false).is_none());
        assert_eq!(0, queue.pop_ready_reset().unwrap().stream_identifier);
        assert!(queue.pop_ready_reset().is_none());
        assert_eq!(1, queue.len());
        assert_eq!(4, queue.get_num_bytes());
        assert!(queue.drain_message(id)?.is_empty());
        let later = queue.pop(true, false).unwrap();
        assert_eq!(MessageId::new(1), later.message_id);
        assert_eq!(1, later.stream_generation);
        assert!(queue.is_empty());
        assert_eq!(0, queue.get_num_bytes());
      }
    }
    Ok(())
  }

  fn wfq() -> PendingQueue {
    PendingQueue::with_scheduler(StreamScheduler::WeightedFairQueueing)
  }

  fn message(stream: u16, id: u64, pieces: &[usize]) -> Vec<ChunkPayloadData> {
    pieces
      .iter()
      .enumerate()
      .map(|(i, len)| ChunkPayloadData {
        message_id: MessageId::new(id),
        beginning_fragment: i == 0,
        ending_fragment: i + 1 == pieces.len(),
        stream_identifier: stream,
        user_data: Bytes::from(vec![0; *len]),
        ..Default::default()
      })
      .collect()
  }

  /// The resets of a request for every stream kept as a group (`push_reset_group`) leave as
  /// one marker pushed on each stream held would: checked against such markers over random
  /// writes, resets, streams taken and given up, requests, and sends (the association's
  /// loop: the resets ready, then a chunk), under each scheduler, with and without
  /// interleaving. The resets of one request that leave together are compared by count.
  #[test]
  fn a_group_of_resets_leaves_as_a_marker_on_each_stream_would() {
    const STREAMS: u64 = 6;
    let schedulers = [
      StreamScheduler::FirstComeFirstServed,
      StreamScheduler::RoundRobin,
      StreamScheduler::RoundRobinPerPacket,
      StreamScheduler::WeightedFairQueueing,
    ];
    for seed in 1..=300u64 {
      let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
      let mut next = move |bound: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % bound
      };
      let scheduler = schedulers[(seed % 4) as usize];
      let interleaving = seed % 8 >= 4;
      let mut grouped = scheduled(scheduler, interleaving);
      let mut marked = scheduled(scheduler, interleaving);
      grouped.set_packet_budget(3);
      marked.set_packet_budget(3);
      let mut alive: BTreeSet<u16> = BTreeSet::new();
      for s in 0..3 {
        grouped.stream_opened(s);
        marked.stream_opened(s);
        alive.insert(s);
      }
      let (mut next_id, mut next_rsn) = (0u64, 100u32);
      for step in 0..400 {
        let stream = next(STREAMS) as u16;
        match next(16) {
          0..=4 => {
            let pieces: &[usize] = if next(3) == 0 { &[1, 1] } else { &[1] };
            let mut chunks = message(stream, next_id, pieces);
            let unordered = next(4) == 0;
            for c in &mut chunks {
              c.unordered = unordered;
            }
            grouped.push_message(chunks.clone());
            marked.push_message(chunks);
            next_id += 1;
          }
          5 => {
            for queue in [&mut grouped, &mut marked] {
              queue.push_reset(ResetMarker::new(stream));
            }
          }
          6 => {
            grouped.stream_opened(stream);
            marked.stream_opened(stream);
            alive.insert(stream);
          }
          7 => {
            grouped.stream_closed(stream);
            marked.stream_closed(stream);
            alive.remove(&stream);
          }
          8 | 9 => {
            let count = grouped.push_reset_group(next_rsn);
            for s in &alive {
              marked.push_reset(ResetMarker {
                stream_identifier: *s,
                response_to: Some(next_rsn),
                count: 1,
                ..Default::default()
              });
            }
            assert_eq!(alive.len(), count, "seed {seed} step {step}");
            next_rsn += 1;
          }
          _ => {
            // One turn of `Association::pop_pending_data_chunks_to_send`.
            let mut turns = vec![];
            for queue in [&mut grouped, &mut marked] {
              queue.start_packet();
              let mut resets: Vec<(Option<u32>, Option<u16>, usize)> = vec![];
              while let Some(r) = queue.pop_ready_reset() {
                let stream =
                  r.response_to.is_none().then_some(r.stream_identifier);
                match resets.last_mut() {
                  Some((Some(rsn), None, n)) if r.response_to == Some(*rsn) => {
                    *n += r.count
                  }
                  _ => resets.push((r.response_to, stream, r.count)),
                }
              }
              let chunk = pop_next(queue).map(|c| {
                (c.stream_identifier, c.message_id, c.beginning_fragment)
              });
              turns.push((resets, chunk));
            }
            assert_eq!(turns[0], turns[1], "seed {seed} step {step}");
          }
        }
        assert_eq!(marked.len(), grouped.len(), "seed {seed} step {step}");
        for s in 0..STREAMS as u16 {
          assert_eq!(
            marked.holds_stream(s),
            grouped.holds_stream(s),
            "seed {seed} step {step}: stream {s}"
          );
        }
      }
    }
  }

  fn pop_next(queue: &mut PendingQueue) -> Option<ChunkPayloadData> {
    let next = queue.peek()?;
    let (beginning, unordered) = (next.beginning_fragment, next.unordered);
    queue.pop(beginning, unordered)
  }

  #[test]
  fn busy_streams_share_the_bytes_sent_within_one_message() {
    let mut queue = wfq();
    for i in 0..64 {
      queue.push_message(message(1, 2 * i, &[16 * 1024]));
      queue.push_message(message(2, 2 * i + 1, &[4 * 1024]));
    }
    let mut sent = [0usize; 3];
    while sent[2] < 64 * 4 * 1024 {
      let c = pop_next(&mut queue).unwrap();
      sent[c.stream_identifier as usize] += c.user_data.len();
      assert!(sent[1].abs_diff(sent[2]) <= 16 * 1024, "{sent:?}");
    }
  }

  #[test]
  fn first_come_first_served_sends_in_arrival_order() {
    let mut queue = PendingQueue::new();
    for i in 0..4 {
      queue.push_message(message(1, 2 * i, &[16 * 1024]));
      queue.push_message(message(2, 2 * i + 1, &[4 * 1024]));
    }
    let order: Vec<_> = std::iter::from_fn(|| pop_next(&mut queue))
      .map(|c| c.stream_identifier)
      .collect();
    assert_eq!(vec![1, 2, 1, 2, 1, 2, 1, 2], order);
  }

  #[test]
  fn a_keystroke_waits_for_the_message_in_flight_and_at_most_one_more_per_busy_stream()
   {
    let mut queue = wfq();
    for i in 0..8 {
      queue.push_message(message(1, 2 * i, &[4 * 1024; 4]));
      queue.push_message(message(2, 2 * i + 1, &[4 * 1024]));
    }
    for _ in 0..5 {
      pop_next(&mut queue).unwrap();
    }
    let in_flight = queue.is_mid_message();
    queue.push_message(message(3, 100, &[10]));

    let mut ahead = 0;
    let keystroke = loop {
      let c = pop_next(&mut queue).unwrap();
      if c.stream_identifier == 3 {
        break c;
      }
      ahead += c.user_data.len();
    };
    assert!(
      in_flight,
      "the keystroke arrives while a 16 KiB message is part sent"
    );
    assert_eq!(10, keystroke.user_data.len());
    assert!(
      ahead <= 3 * 4 * 1024 + 16 * 1024 + 4 * 1024,
      "{ahead} bytes went first"
    );
  }

  #[test]
  fn weights_share_the_bytes_in_proportion() {
    let mut queue = wfq();
    queue.set_weight(1, 512);
    queue.set_weight(2, 256);
    for i in 0..300 {
      queue.push_message(message(1, 2 * i, &[1024]));
      queue.push_message(message(2, 2 * i + 1, &[1024]));
    }
    let mut sent = [0usize; 3];
    for _ in 0..300 {
      let c = pop_next(&mut queue).unwrap();
      sent[c.stream_identifier as usize] += c.user_data.len();
    }
    assert!(sent[1].abs_diff(2 * sent[2]) <= 2 * 1024, "{sent:?}");
  }

  #[test]
  fn a_reset_waits_only_for_its_own_streams_messages() {
    let mut queue = wfq();
    queue.push_message(message(1, 0, &[100]));
    queue.push_reset(ResetMarker::new(1));
    for i in 1..10 {
      queue.push_message(message(2, i, &[100]));
    }

    assert!(
      queue.pop_ready_reset().is_none(),
      "the stream's message first"
    );
    assert_eq!(1, pop_next(&mut queue).unwrap().stream_identifier);
    // The reset is ready with nine messages of stream 2 still queued.
    assert_eq!(1, queue.pop_ready_reset().unwrap().stream_identifier);
    assert_eq!(2, pop_next(&mut queue).unwrap().stream_identifier);
    assert_eq!(8, queue.len());
  }

  #[test]
  fn draining_drops_the_message_the_scheduler_would_send_next() -> Result<()> {
    let mut queue = wfq();
    queue.push_message(message(1, 0, &[1024; 4]));
    queue.push_message(message(2, 1, &[8 * 1024]));
    assert_eq!(1, pop_next(&mut queue).unwrap().stream_identifier);

    let next = queue.peek().unwrap().message_id.unwrap();
    assert_eq!(MessageId::new(0), Some(next));
    assert_eq!(3, queue.drain_message(next)?.len());
    assert!(!queue.is_mid_message());
    assert_eq!(2, pop_next(&mut queue).unwrap().stream_identifier);
    assert!(queue.is_empty());
    assert_eq!(0, queue.get_num_bytes());
    Ok(())
  }
  // ---- the stream schedulers of RFC 8260 section 3 ---------------------------------------

  fn scheduled(scheduler: StreamScheduler, interleaving: bool) -> PendingQueue {
    let mut queue = PendingQueue::with_scheduler(scheduler);
    queue.set_interleaving(interleaving);
    queue
  }

  fn streams_in_order(queue: &mut PendingQueue) -> Vec<u16> {
    std::iter::from_fn(|| pop_next(queue))
      .map(|c| c.stream_identifier)
      .collect()
  }

  /// The queues of RFC 8260 Figures 1 and 2: streams 0 and 2 each hold one message of
  /// three chunks, stream 1 three messages of one chunk.
  fn figure_queues(queue: &mut PendingQueue) {
    queue.push_message(message(0, 0, &[100; 3]));
    for id in 1..=3 {
      queue.push_message(message(1, id, &[100]));
    }
    queue.push_message(message(2, 4, &[100; 3]));
  }

  /// RFC 8260 Figure 1: round robin without interleaving cycles the streams a message at
  /// a time.
  #[test]
  fn round_robin_without_interleaving_sends_as_figure_1() {
    let mut queue = scheduled(StreamScheduler::RoundRobin, false);
    figure_queues(&mut queue);
    assert_eq!(
      vec![0, 0, 0, 1, 2, 2, 2, 1, 1],
      streams_in_order(&mut queue)
    );
  }

  /// RFC 8260 Figure 2: round robin with interleaving cycles the streams a chunk at a
  /// time, and each stream still sends one message after the other.
  #[test]
  fn round_robin_with_interleaving_sends_as_figure_2() {
    let mut queue = scheduled(StreamScheduler::RoundRobin, true);
    figure_queues(&mut queue);
    let mut order = vec![];
    while let Some(c) = pop_next(&mut queue) {
      order.push((c.stream_identifier, c.message_id.unwrap()));
    }
    let id = |n| MessageId::new(n).unwrap();
    assert_eq!(
      vec![
        (0, id(0)),
        (1, id(1)),
        (2, id(4)),
        (0, id(0)),
        (1, id(2)),
        (2, id(4)),
        (0, id(0)),
        (1, id(3)),
        (2, id(4)),
      ],
      order
    );
  }

  /// RFC 8260 3.1: first come, first served is the order of writing, and interleaving
  /// changes nothing about it.
  #[test]
  fn first_come_first_served_is_the_same_with_interleaving() {
    for interleaving in [false, true] {
      let mut queue =
        scheduled(StreamScheduler::FirstComeFirstServed, interleaving);
      figure_queues(&mut queue);
      assert_eq!(
        vec![0, 0, 0, 1, 1, 1, 2, 2, 2],
        streams_in_order(&mut queue),
        "interleaving: {interleaving}"
      );
    }
  }

  /// RFC 8260 3.3: round robin per packet changes stream only when a packet is full, so
  /// a packet holds chunks of one stream.
  #[test]
  fn round_robin_per_packet_fills_a_packet_from_one_stream() {
    // Room for three chunks of 100 bytes (116 on the wire each).
    let budget = 3 * 116 + 50;
    let mut queue = scheduled(StreamScheduler::RoundRobinPerPacket, false);
    queue.set_packet_budget(budget);
    for id in 0..6 {
      queue.push_message(message(1, id, &[100]));
      queue.push_message(message(2, 10 + id, &[100]));
    }
    assert_eq!(
      vec![1, 1, 1, 2, 2, 2, 1, 1, 1, 2, 2, 2],
      streams_in_order(&mut queue)
    );

    // With interleaving a message larger than a packet gives the next packet away.
    let mut queue = scheduled(StreamScheduler::RoundRobinPerPacket, true);
    queue.set_packet_budget(budget);
    queue.push_message(message(1, 0, &[100; 6]));
    for id in 1..=3 {
      queue.push_message(message(2, id, &[100]));
    }
    assert_eq!(
      vec![1, 1, 1, 2, 2, 2, 1, 1, 1],
      streams_in_order(&mut queue)
    );

    // Without it the message is finished first: its fragments need consecutive TSNs.
    let mut queue = scheduled(StreamScheduler::RoundRobinPerPacket, false);
    queue.set_packet_budget(budget);
    queue.push_message(message(1, 0, &[100; 6]));
    for id in 1..=3 {
      queue.push_message(message(2, id, &[100]));
    }
    assert_eq!(
      vec![1, 1, 1, 1, 1, 1, 2, 2, 2],
      streams_in_order(&mut queue)
    );

    // A packet that is closed half full (the window stopped the sender) ends the turn.
    let mut queue = scheduled(StreamScheduler::RoundRobinPerPacket, false);
    queue.set_packet_budget(budget);
    for id in 0..4 {
      queue.push_message(message(1, id, &[100]));
      queue.push_message(message(2, 10 + id, &[100]));
    }
    assert_eq!(1, pop_next(&mut queue).unwrap().stream_identifier);
    queue.start_packet();
    assert_eq!(vec![2, 2, 2, 1, 1, 1, 2], streams_in_order(&mut queue));
  }

  /// RFC 8260 3.4: the stream with the higher priority is scheduled first; streams of the
  /// same priority take turns. With interleaving a large message of lower priority does
  /// not delay a message of higher priority; without, only the message already begun does.
  #[test]
  fn the_priority_scheduler_serves_the_highest_priority_first() {
    let mut queue = scheduled(StreamScheduler::Priority, false);
    queue.set_weight(1, 128);
    queue.set_weight(2, 512);
    queue.set_weight(3, 512);
    for id in 0..3 {
      queue.push_message(message(1, id, &[100]));
      queue.push_message(message(2, 10 + id, &[100]));
      queue.push_message(message(3, 20 + id, &[100]));
    }
    assert_eq!(
      vec![2, 3, 2, 3, 2, 3, 1, 1, 1],
      streams_in_order(&mut queue)
    );

    for (interleaving, expected) in [
      (true, vec![1, 1, 2, 2, 1, 1, 1, 1]),
      (false, vec![1, 1, 1, 1, 1, 1, 2, 2]),
    ] {
      let mut queue = scheduled(StreamScheduler::Priority, interleaving);
      queue.set_weight(1, 128);
      queue.set_weight(2, 1024);
      queue.push_message(message(1, 0, &[100; 6]));
      let mut order = vec![
        pop_next(&mut queue).unwrap().stream_identifier,
        pop_next(&mut queue).unwrap().stream_identifier,
      ];
      queue.push_message(message(2, 1, &[100; 2]));
      order.extend(streams_in_order(&mut queue));
      assert_eq!(expected, order, "interleaving: {interleaving}");
    }

    // A priority set while the stream waits applies to what it has queued.
    let mut queue = scheduled(StreamScheduler::Priority, false);
    queue.push_message(message(1, 0, &[100]));
    queue.push_message(message(2, 1, &[100]));
    queue.set_weight(2, 1024);
    assert_eq!(vec![2, 1], streams_in_order(&mut queue));
  }

  /// RFC 8260 3.5: fair capacity gives the streams equal shares of the bytes, whatever
  /// the sizes of their messages and whatever their priorities.
  #[test]
  fn fair_capacity_gives_every_stream_the_same_bytes() {
    for interleaving in [false, true] {
      let mut queue = scheduled(StreamScheduler::FairCapacity, interleaving);
      queue.set_weight(1, 1024);
      for id in 0..40 {
        queue.push_message(message(1, id, &[500, 500]));
      }
      for id in 0..400 {
        queue.push_message(message(2, 1000 + id, &[100]));
      }
      let mut sent = [0usize; 3];
      while sent[1] < 30_000 {
        let c = pop_next(&mut queue).unwrap();
        sent[c.stream_identifier as usize] += c.user_data.len();
        assert!(
          sent[1].abs_diff(sent[2]) <= 1000,
          "interleaving {interleaving}: {sent:?}"
        );
      }
    }
  }

  /// RFC 8260 3.6 with interleaving: the weights share the capacity chunk by chunk, so the
  /// small messages of one stream pass through the middle of a large message of another.
  #[test]
  fn weighted_fair_queueing_interleaves_small_messages_with_a_large_one() {
    let mut queue = scheduled(StreamScheduler::WeightedFairQueueing, true);
    queue.push_message(message(1, 0, &[1000; 64]));
    for _ in 0..4 {
      assert_eq!(1, pop_next(&mut queue).unwrap().stream_identifier);
    }
    for id in 1..=10 {
      queue.push_message(message(2, id, &[100]));
    }
    let order = streams_in_order(&mut queue);
    let last_small = order.iter().rposition(|s| *s == 2).unwrap();
    let large_chunks_before =
      order[..last_small].iter().filter(|s| **s == 1).count();
    assert!(
      large_chunks_before <= 2,
      "{large_chunks_before} chunks of the large message went before the small ones"
    );
    assert_eq!(60, order.iter().filter(|s| **s == 1).count());

    // And in proportion to the weights: 512 against 256 is two bytes for one.
    let mut queue = scheduled(StreamScheduler::WeightedFairQueueing, true);
    queue.set_weight(1, 512);
    queue.set_weight(2, 256);
    queue.push_message(message(1, 0, &[1000; 300]));
    queue.push_message(message(2, 1, &[1000; 300]));
    let mut sent = [0usize; 3];
    for _ in 0..300 {
      let c = pop_next(&mut queue).unwrap();
      sent[c.stream_identifier as usize] += c.user_data.len();
    }
    assert!(sent[1].abs_diff(2 * sent[2]) <= 2000, "{sent:?}");
  }

  /// A stream sends one message at a time under every scheduler, with interleaving too
  /// (RFC 8260 2.2.2), and a reset waits for its own stream only.
  #[test]
  fn every_scheduler_keeps_a_streams_messages_whole_and_in_order() {
    for scheduler in [
      StreamScheduler::FirstComeFirstServed,
      StreamScheduler::RoundRobin,
      StreamScheduler::RoundRobinPerPacket,
      StreamScheduler::Priority,
      StreamScheduler::FairCapacity,
      StreamScheduler::WeightedFairQueueing,
    ] {
      for interleaving in [false, true] {
        let mut queue = scheduled(scheduler, interleaving);
        queue.set_packet_budget(400);
        let mut id = 0;
        for round in 0..5usize {
          for stream in 1..=4u16 {
            let pieces =
              vec![50 * stream as usize; 1 + (round + stream as usize) % 4];
            queue.push_message(message(stream, id, &pieces));
            id += 1;
          }
        }
        queue.push_reset(ResetMarker::new(3));
        let (bytes, len) = (queue.get_num_bytes(), queue.len());

        let mut last: FxHashMap<u16, (MessageId, bool)> = FxHashMap::default();
        let (mut popped_bytes, mut popped, mut reset_seen) = (0, 0, false);
        loop {
          if let Some(reset) = queue.pop_ready_reset() {
            assert_eq!(3, reset.stream_identifier);
            assert!(
              !queue.streams.contains_key(&3),
              "{scheduler:?}: the reset left before its stream's messages"
            );
            reset_seen = true;
            popped += 1;
            continue;
          }
          let Some(c) = pop_next(&mut queue) else {
            break;
          };
          let message_id = c.message_id.unwrap();
          if let Some((previous, ended)) = last.get(&c.stream_identifier) {
            if *ended {
              assert!(c.beginning_fragment && message_id != *previous);
            } else {
              assert!(
                !c.beginning_fragment && message_id == *previous,
                "{scheduler:?}: two messages of a stream in process"
              );
            }
          } else {
            assert!(c.beginning_fragment);
          }
          if !interleaving && !c.ending_fragment {
            let next = queue.peek().unwrap();
            assert_eq!(
              Some(message_id),
              next.message_id,
              "{scheduler:?}: another message between the fragments"
            );
          }
          last.insert(c.stream_identifier, (message_id, c.ending_fragment));
          popped_bytes += c.user_data.len();
          popped += 1;
        }
        assert!(reset_seen, "{scheduler:?}");
        assert_eq!((bytes, len), (popped_bytes, popped), "{scheduler:?}");
        assert!(queue.is_empty() && queue.streams.is_empty());
        assert!(
          queue.heads.is_empty()
            && queue.cold.as_ref().is_none_or(|c| c.resets.is_empty())
        );
        assert!(!queue.is_mid_message());
      }
    }
  }

  /// Lazy numbering against numbering at once (perf-1): a stream gone numbered all its
  /// queued messages, and an SSN/TSN reset numbered every queued message with numbers
  /// again. Random writes, sends, streams gone and resets over 4 stream numbers; every
  /// message leaves with the numbers the eager scheme gave it, and each reset leaves each
  /// stream the same counters.
  #[test]
  fn numbering_as_messages_reach_the_head_numbers_as_numbering_at_once_did() {
    #[derive(Clone, Debug)]
    struct Model {
      id: u64,
      generation: u64,
      unordered: bool,
      numbers: Option<(u16, u32)>,
    }
    for seed in 1..=200u64 {
      let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
      let mut next = move |bound: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % bound
      };
      let mut queue = PendingQueue::new();
      let mut model: BTreeMap<u16, VecDeque<Model>> = BTreeMap::new();
      let mut live: FxHashMap<u16, u64> =
        (0..4).map(|s| (s, u64::from(s))).collect();
      let mut counters: FxHashMap<(u16, u64), NumberCounters> =
        FxHashMap::default();
      let mut next_generation = 4u64;
      let mut next_id = 0u64;
      for _ in 0..400 {
        let stream = next(4) as u16;
        match next(10) {
          0..=3 => {
            let generation = live[&stream];
            let unordered = next(3) == 0;
            let pieces: &[usize] = if next(4) == 0 { &[1, 1] } else { &[1] };
            let mut chunks = message(stream, next_id, pieces);
            for c in &mut chunks {
              c.stream_generation = generation;
              c.unordered = unordered;
              c.numbers_pending = true;
            }
            queue.push_message(chunks);
            model.entry(stream).or_default().push_back(Model {
              id: next_id,
              generation,
              unordered,
              numbers: None,
            });
            next_id += 1;
          }
          4..=6 => {
            // `Association::number_next_message`, then the chunk leaves.
            let Some(c) = queue.peek() else { continue };
            let (s, generation) = (c.stream_identifier, c.stream_generation);
            if c.numbers_pending
              && c.beginning_fragment
              && live[&s] == generation
            {
              let numbers = counters.entry((s, generation)).or_default();
              let mut given = None;
              queue.number_head(s, generation, |u| {
                let n = numbers.take(u);
                given = Some(n);
                n
              });
              let front =
                model.get_mut(&s).and_then(|q| q.front_mut()).unwrap();
              if front.numbers.is_none() {
                front.numbers = given;
              }
            }
            let c = pop_next(&mut queue).expect("a chunk");
            let q = model.get_mut(&c.stream_identifier).unwrap();
            let front = q.front().unwrap().clone();
            assert_eq!(c.message_id, MessageId::new(front.id), "seed {seed}");
            match front.numbers {
              None => assert!(c.numbers_pending, "seed {seed}"),
              Some(numbers) => assert_eq!(
                (false, numbers),
                (c.numbers_pending, (c.stream_sequence_number, c.mid)),
                "seed {seed}: message {}",
                front.id
              ),
            }
            if c.ending_fragment {
              q.pop_front();
            }
          }
          7 | 8 => {
            // The stream goes (`Association::unregister_stream`).
            let generation = live[&stream];
            let mut numbers =
              counters.remove(&(stream, generation)).unwrap_or_default();
            queue.retire(stream, generation, numbers);
            for m in model.entry(stream).or_default().iter_mut() {
              if m.numbers.is_none() && m.generation == generation {
                m.numbers = Some(numbers.take(m.unordered));
              }
            }
            live.insert(stream, next_generation);
            next_generation += 1;
          }
          _ => {
            // An SSN/TSN reset (nothing part sent).
            if queue.is_mid_message() {
              continue;
            }
            let mut expected = vec![];
            for (s, q) in &mut model {
              let mut numbers = NumberCounters::default();
              let mut any = false;
              for m in q.iter_mut() {
                if let Some((ssn, _)) = m.numbers {
                  let (new_ssn, mid) = numbers.take(m.unordered);
                  m.numbers =
                    Some((if m.unordered { ssn } else { new_ssn }, mid));
                  any = true;
                }
              }
              if any {
                expected.push((*s, numbers));
              }
            }
            assert_eq!(expected, queue.renumber(), "seed {seed}");
            counters.clear();
            for (s, numbers) in expected {
              counters.insert((s, live[&s]), numbers);
            }
          }
        }
      }
    }
  }
}
