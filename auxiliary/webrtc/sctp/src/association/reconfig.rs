//! Stream re-configuration (RFC 6525): the RE-CONFIG chunk, this side's requests and the
//! peer's.
//!
//! This side has one request in flight (5.1.1); the others wait in a queue. A received
//! request is identified by its Re-configuration Request Sequence Number: one seen before is
//! answered again as it was, one too old to tell is answered "Error - Bad Sequence Number".

use held_reset::TsnArc;

use super::*;
use crate::param::param_add_streams_request::ParamAddStreamsRequest;
use crate::param::param_incoming_reset_request::ParamIncomingResetRequest;
use crate::param::param_ssn_tsn_reset_request::ParamSsnTsnResetRequest;
use crate::queue::payload_queue::PayloadQueue;

/// RFC 6525 5.1.4: "Only one SSN/TSN Reset Request SHOULD be sent within 30 seconds".
pub(crate) const MIN_TSN_RESET_INTERVAL: Duration = Duration::from_secs(30);

/// How far around the request sequence numbers already seen a peer's request is taken as
/// new. A peer that follows RFC 6525 5.1.1 sends each number once the one before it is
/// answered; one that keeps several requests in flight has them reordered by the network at
/// most this far apart.
const PEER_RSN_WINDOW: u32 = 64;

/// The outcome of a stream re-configuration (RFC 6525 section 6.1 describes these as socket
/// events).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReconfigEvent {
  /// The peer performed the reset of these outgoing streams this side asked for: each sends
  /// from Stream Sequence Number 0 again. No stream listed means all of them.
  OutgoingStreamsReset {
    /// The streams that were reset.
    streams: Vec<StreamId>,
  },
  /// The peer did not perform a reset of outgoing streams this side asked for; the streams
  /// go on with the sequence numbers they had.
  OutgoingStreamsResetFailed {
    /// The streams named by the request.
    streams: Vec<StreamId>,
    /// The peer denied the request, as opposed to reporting an error.
    denied: bool,
  },
  /// The peer answered a request to reset its outgoing streams
  /// ([`Association::request_incoming_stream_reset`]) without resetting them: it refused,
  /// or it had nothing to do.
  IncomingStreamsResetNotPerformed {
    /// The streams named by the request.
    streams: Vec<StreamId>,
    /// The peer denied the request.
    denied: bool,
  },
  /// The peer asked this side to reset these outgoing streams (all when none is listed),
  /// and this side is doing so.
  OutgoingResetRequestedByPeer {
    /// The streams named by the peer.
    streams: Vec<StreamId>,
  },
  /// The TSNs of both directions and the Stream Sequence Numbers of every stream started
  /// over, at this side's request or at the peer's.
  AssociationReset {
    /// The TSN of the next DATA chunk this side sends.
    local_next_tsn: u32,
    /// The TSN of the next DATA chunk the peer sends.
    remote_next_tsn: u32,
  },
  /// The peer did not perform the SSN/TSN reset this side asked for.
  AssociationResetFailed {
    /// The peer denied the request.
    denied: bool,
  },
  /// The number of streams changed: the counts the association has now.
  StreamsAdded {
    /// Streams the peer may send on.
    inbound_streams: u16,
    /// Streams this side may send on.
    outbound_streams: u16,
  },
  /// The peer did not add the streams this side asked for.
  AddStreamsFailed {
    /// The peer denied the request.
    denied: bool,
  },
}

/// A re-configuration request of this side's own (RFC 6525 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnRequest {
  /// Outgoing SSN Reset Request (5.1.2). Each stream comes with the generation of the
  /// stream that asked, `None` for a stream this side holds no state for. No stream at all
  /// is a reset of every stream.
  OutgoingReset {
    streams: Vec<(u16, Option<u64>)>,
    /// The peer's Incoming SSN Reset Request this answers (5.1.2 A4).
    response_to: Option<u32>,
  },
  /// Incoming SSN Reset Request (5.1.3).
  IncomingReset { streams: Vec<u16> },
  /// SSN/TSN Reset Request (5.1.4).
  SsnTsnReset,
  /// Add Outgoing Streams Request (5.1.5).
  AddOutgoingStreams(u16),
  /// Add Incoming Streams Request (5.1.6).
  AddIncomingStreams(u16),
}

/// An Incoming SSN Reset Request of the peer that this side performs: the reset of each of
/// its streams waits in the send queue behind the data written before it.
#[derive(Debug, Clone)]
pub(crate) struct IncomingResetWaiting {
  /// The stream numbers as the peer listed them, copied into the answer (5.1.2 A4).
  streams: Vec<u16>,
  /// The streams whose turn in the send queue has not come yet.
  markers_left: usize,
  /// The streams this side holds, with their generations.
  generations: Vec<(u16, Option<u64>)>,
}

/// A peer's Outgoing SSN Reset Request performed once and kept for streams that still hold
/// data the application has not read (RFC 6525 5.2.2). Its list is the streams still to drain
/// when it was kept; each is taken out as it is reset.
#[derive(Debug, Default)]
pub(crate) struct DeferredList {
  /// The streams of the list still named, each with its first place in the list.
  first_at: FxHashMap<u16, usize>,
  /// The streams named that no longer await draining, by first place: those the next
  /// perform resets, in the list's order.
  ready: BTreeMap<usize, u16>,
  /// A request for every stream: it names, besides `first_at`, the streams still awaiting
  /// draining that began to before `drain_epoch` passed this
  /// (`EveryStreamIndex::drain_entered`), in the order of their numbers, which is the order a
  /// copy of `draining_streams` had. A
  /// stream of those that stops awaiting draining joins `first_at`, its number for its
  /// place. Copying the streams instead cost each such request the streams still to drain
  /// (up to 65,535), and a peer may keep 64 of them.
  cut: Option<u64>,
  /// The streams named by `cut` and not yet in `first_at`.
  implicit: usize,
}

/// What the resets of every stream (RFC 6525 5.2.2, 5.2.7) visit instead of every stream
/// (perf-1 follow-up, S4), and the count of streams the reset of every stream leaves pending.
/// Lives inside the lazily boxed [`ReconfigState`] so associations that never perform RFC 6525
/// stream re-configuration pay 0 heap bytes for it.
#[derive(Debug, Default)]
pub(crate) struct EveryStreamIndex {
  /// Counts the streams that began to await draining (`draining_streams`) after
  /// `ReconfigState` was initialized.
  pub(super) drain_epoch: u64,
  /// Of each stream that began to await draining while `ReconfigState` existed,
  /// `drain_epoch` when it began to await draining (streams already draining before
  /// `ReconfigState` was initialized have implicit epoch `0`).
  pub(super) drain_entered: FxHashMap<StreamId, u64>,
  /// The peer's Outgoing SSN Reset Requests for every stream kept for the streams still to
  /// drain (`deferred_resets` with a `cut`): each names the streams that were draining when
  /// it was kept, by when they began to, rather than in a copy of them.
  pub(super) kept: FxHashSet<u32>,
  /// The streams that may have an outgoing reset pending set on their own, or writes held
  /// for one (a superset): what an answer to this side's reset of every stream visits
  /// (`finish_outgoing_reset`).
  pub(super) reset_flagged: BTreeSet<StreamId>,
  /// The streams whose outgoing Stream Sequence Number or Message Identifiers may be past 0
  /// (a superset): what a performed reset of every stream visits as well.
  pub(super) outgoing_numbered: BTreeSet<StreamId>,
  /// The streams whose outgoing reset `Association::all_streams_reset` leaves pending.
  pub(super) all_streams_pending: usize,
}

/// Lazily allocated RFC 6525 stream re-configuration state for [`Association`].
/// Allocated only on the first RE-CONFIG request/response or stream reset so idle and
/// steady-state non-reset DataChannel peers pay 8 bytes inline and 0 heap bytes.
#[derive(Default)]
pub(crate) struct ReconfigState {
  /// The request in flight, by its sequence number, as the chunk that is retransmitted.
  /// RFC 6525 5.1.1: there is at most one.
  pub(super) reconfigs: HashMap<u32, ChunkReconfig>,
  /// What the request in flight asks for.
  pub(super) reconfig_in_flight: Option<OwnRequest>,
  /// Requests waiting for the one in flight to be answered.
  pub(super) reconfig_queue: VecDeque<OwnRequest>,
  /// The streams of the request at the back of `reconfig_queue` as a set, when it is an
  /// Outgoing SSN Reset Request other streams may be added to (`None`: not built, or none).
  pub(super) queued_back_streams: Option<FxHashSet<(u16, Option<u64>)>>,
  /// The peer's Outgoing SSN Reset Requests not performed yet: its TSN is not reached, or
  /// the application has not read what the streams hold.
  pub(super) reconfig_requests: HashMap<u32, ParamOutgoingResetRequest>,
  /// The stream numbers of each request in `reconfig_requests`, as a set: whether a request
  /// names a stream is asked for each DATA chunk (perf-1: it was a pass over the list).
  pub(super) reconfig_request_streams: FxHashMap<u32, FxHashSet<u16>>,
  /// The peer's requests answered for good, each with the chunk it was answered with: a
  /// retransmission gets the same chunk again (RFC 6525 5.2.1).
  pub(super) completed_reconfig_requests: VecDeque<(u32, ChunkReconfig)>,
  /// The peer's Incoming SSN Reset Requests being answered: the Outgoing SSN Reset Request
  /// that answers one goes out when the data queued on its streams has been sent.
  pub(super) incoming_resets_waiting: HashMap<u32, IncomingResetWaiting>,
  /// The peer's Outgoing SSN Reset Requests in `reconfig_requests` performed once and kept
  /// for streams still to drain, by request sequence number.
  pub(super) deferred_resets: FxHashMap<u32, DeferredList>,
  /// The requests of `deferred_resets` naming each stream.
  pub(super) deferred_listing: FxHashMap<StreamId, FxHashSet<u32>>,
  /// What a reset of every stream visits (`EveryStreamIndex`).
  pub(super) every_stream: EveryStreamIndex,
}

impl ReconfigState {
  pub(super) fn is_empty(&self) -> bool {
    self.reconfigs.is_empty()
      && self.reconfig_in_flight.is_none()
      && self.reconfig_queue.is_empty()
      && self.queued_back_streams.is_none()
      && self.reconfig_requests.is_empty()
      && self.reconfig_request_streams.is_empty()
      && self.completed_reconfig_requests.is_empty()
      && self.incoming_resets_waiting.is_empty()
      && self.deferred_resets.is_empty()
      && self.deferred_listing.is_empty()
      && self.every_stream.kept.is_empty()
      && self.every_stream.reset_flagged.is_empty()
      && self.every_stream.outgoing_numbered.is_empty()
      && self.every_stream.all_streams_pending == 0
  }

  pub(super) fn shrink_idle(&mut self) {
    if self.reconfigs.is_empty() && self.reconfigs.capacity() > 0 {
      self.reconfigs = HashMap::default();
    }
    if self.reconfig_queue.is_empty() && self.reconfig_queue.capacity() > 0 {
      self.reconfig_queue = VecDeque::new();
    }
    if self.reconfig_requests.is_empty()
      && self.reconfig_requests.capacity() > 0
    {
      self.reconfig_requests = HashMap::default();
    }
    if self.reconfig_request_streams.is_empty()
      && self.reconfig_request_streams.capacity() > 0
    {
      self.reconfig_request_streams = FxHashMap::default();
    }
    if self.completed_reconfig_requests.is_empty()
      && self.completed_reconfig_requests.capacity() > 0
    {
      self.completed_reconfig_requests = VecDeque::new();
    }
    if self.incoming_resets_waiting.is_empty()
      && self.incoming_resets_waiting.capacity() > 0
    {
      self.incoming_resets_waiting = HashMap::default();
    }
    if self.deferred_resets.is_empty() && self.deferred_resets.capacity() > 0 {
      self.deferred_resets = FxHashMap::default();
    }
    if self.deferred_listing.is_empty() && self.deferred_listing.capacity() > 0
    {
      self.deferred_listing = FxHashMap::default();
    }
    if self.every_stream.drain_entered.is_empty()
      && self.every_stream.drain_entered.capacity() > 0
    {
      self.every_stream.drain_entered = FxHashMap::default();
    }
    if self.every_stream.kept.is_empty()
      && self.every_stream.kept.capacity() > 0
    {
      self.every_stream.kept = FxHashSet::default();
    }
    if self.every_stream.reset_flagged.is_empty() {
      self.every_stream.reset_flagged = BTreeSet::new();
    }
    if self.every_stream.outgoing_numbered.is_empty() {
      self.every_stream.outgoing_numbered = BTreeSet::new();
    }
  }
}

/// What a received RE-CONFIG chunk is answered with.
#[derive(Default)]
pub(crate) struct ReconfigAnswer {
  responses: Vec<ParamReconfigResponse>,
  /// Streams whose outgoing direction this side resets in turn (RFC 8831 6.7).
  echo: Vec<u16>,
  /// Answers given before, sent again as they were (RFC 6525 5.2.1).
  repeats: Vec<ChunkReconfig>,
}

impl ReconfigAnswer {
  fn respond(&mut self, rsn: u32, result: ReconfigResult) {
    self.responses.push(ParamReconfigResponse {
      reconfig_response_sequence_number: rsn,
      result,
      next_tsns: None,
    });
  }
}

/// How a request of the peer's stands, by its sequence number.
enum PeerRequest {
  New,
  /// Accepted and not performed yet.
  Deferred,
  /// Answered for good, with this chunk.
  Answered(ChunkReconfig),
  /// Not a number the peer can be using now.
  Bad,
}

/// Puts DATA chunks in TSN order (serial number arithmetic, RFC 9260 1.6: they lie within
/// one receive window of each other).
fn sort_by_tsn(chunks: &mut [ChunkPayloadData]) {
  let Some(base) = chunks
    .iter()
    .map(|c| c.tsn)
    .reduce(|a, b| if sna32lt(b, a) { b } else { a })
  else {
    return;
  };
  chunks.sort_by_key(|c| c.tsn.wrapping_sub(base));
}

#[cfg(test)]
thread_local! {
    /// Work of the re-configuration bookkeeping on this thread; see [`reset_work`].
    static RESET_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `n` units of the re-configuration bookkeeping: a stored request looked at, a
/// stream number looked up or removed, a stream or a held chunk looked at for release.
fn work(n: usize) {
  #[cfg(test)]
  RESET_WORK.with(|w| w.set(w.get() + n));
  let _ = n;
}

/// Units of re-configuration bookkeeping so far on this thread ([`work`]). The cost tests
/// bound it per chunk.
#[cfg(test)]
pub(crate) fn reset_work() -> usize {
  RESET_WORK.with(|w| w.get())
}

/// Which held DATA a change of the stored reset requests may release.
pub(crate) enum ReleaseCandidates<'a> {
  /// The arc the every-stream requests leave released widened from `before` to `after`:
  /// the chunks in the TSNs gained that no request naming their stream holds.
  Widened { before: TsnArc, after: TsnArc },
  /// The streams a request named.
  Streams(&'a [u16]),
}

/// RFC 6525 3.1: the ten combinations of parameters a RE-CONFIG chunk may hold.
fn allowed_combination(a: u16, b: Option<u16>) -> bool {
  match b {
    None => matches!(a, 13..=18),
    Some(b) => matches!(
      (a.min(b), a.max(b)),
      (13, 14) | (17, 18) | (13, 16) | (16, 16)
    ),
  }
}

impl Association {
  /// Whether the peer announced the stream re-configuration extension (RFC 6525 5.1.1).
  /// Without it no stream can be reset, which closing a WebRTC data channel needs.
  pub fn peer_supports_reconfig(&self) -> bool {
    self.peer_supports_reconfig
  }

  /// Asks the peer to reset some of its outgoing streams, this side's incoming ones (RFC
  /// 6525 5.1.3); no stream listed asks for all of them. The peer answers by resetting
  /// them, which arrives as a reset of each stream, or by refusing
  /// ([`ReconfigEvent::IncomingStreamsResetNotPerformed`]).
  pub fn request_incoming_stream_reset(
    &mut self,
    streams: &[StreamId],
  ) -> Result<()> {
    self.check_reconfig_allowed()?;
    self.queue_own_request(OwnRequest::IncomingReset {
      streams: streams.to_vec(),
    })
  }

  /// Asks for the TSNs of both directions and the Stream Sequence Numbers of every stream
  /// to start over (RFC 6525 5.1.4). Nothing new is sent from now until the peer has
  /// answered ([`ReconfigEvent::AssociationReset`] or
  /// [`ReconfigEvent::AssociationResetFailed`]); what is written meanwhile is queued. The
  /// request goes out once everything sent so far is acknowledged.
  ///
  /// Refused within 30 seconds of the last such request.
  pub fn request_ssn_tsn_reset(&mut self, now: Instant) -> Result<()> {
    self.check_reconfig_allowed()?;
    if self.tsn_reset_requested {
      return Err(Error::OtherSctpErr(
        "an SSN/TSN reset is already under way".into(),
      ));
    }
    if self.last_tsn_reset_request.is_some_and(|last| {
      now.saturating_duration_since(last) < MIN_TSN_RESET_INTERVAL
    }) {
      return Err(Error::OtherSctpErr(
        "one SSN/TSN reset per 30 seconds (RFC 6525 5.1.4)".into(),
      ));
    }
    self.queue_own_request(OwnRequest::SsnTsnReset)?;
    self.tsn_reset_requested = true;
    self.last_tsn_reset_request = Some(now);
    Ok(())
  }

  /// Asks for `count` more outgoing streams (RFC 6525 5.1.5). They may be used once the
  /// peer has accepted ([`ReconfigEvent::StreamsAdded`]), and not before.
  pub fn add_outgoing_streams(&mut self, count: u16) -> Result<()> {
    self.check_reconfig_allowed()?;
    if count == 0
      || self
        .my_max_num_outbound_streams
        .checked_add(count)
        .is_none()
    {
      return Err(Error::ErrStreamCreateFailed);
    }
    self.queue_own_request(OwnRequest::AddOutgoingStreams(count))
  }

  /// Asks the peer to add `count` outgoing streams of its own, this side's incoming ones
  /// (RFC 6525 5.1.6). A peer that agrees adds them with a request of its own; asking
  /// raises this side's inbound limit ([`set_stream_limits`](Self::set_stream_limits)) to
  /// make room for them.
  pub fn add_incoming_streams(&mut self, count: u16) -> Result<()> {
    self.check_reconfig_allowed()?;
    let Some(total) = self
      .my_max_num_inbound_streams
      .checked_add(count)
      .filter(|_| count != 0)
    else {
      return Err(Error::ErrStreamCreateFailed);
    };
    self.queue_own_request(OwnRequest::AddIncomingStreams(count))?;
    self.configured_inbound_streams =
      self.configured_inbound_streams.max(total);
    Ok(())
  }

  /// Sets how many streams this association may grow to when the peer asks for more (RFC
  /// 6525 5.2.5, 5.2.6: "a limit that should be configurable by the application"): a
  /// request that would take the inbound or the outbound count past its limit is denied.
  /// The limits start as the counts the association was configured with
  /// ([`TransportConfig::with_max_num_inbound_streams`],
  /// [`TransportConfig::with_max_num_outbound_streams`]). Streams the association already
  /// has are not taken away.
  pub fn set_stream_limits(&mut self, max_inbound: u16, max_outbound: u16) {
    self.configured_inbound_streams = max_inbound;
    self.configured_outbound_streams = max_outbound;
  }

  /// RFC 6525 5.1.1: no re-configuration request is sent to a peer that did not announce
  /// the extension, and the application is told so.
  fn check_reconfig_allowed(&self) -> Result<()> {
    if self.state() != AssociationState::Established {
      return Err(Error::ErrResetPacketInStateNotExist);
    }
    if !self.peer_supports_reconfig {
      return Err(Error::OtherSctpErr(
        "the peer does not support stream re-configuration (RFC 6525 5.1.1)"
          .into(),
      ));
    }
    Ok(())
  }

  /// Whether new DATA is held back for an SSN/TSN reset (RFC 6525 5.1.4 C2), this side's
  /// own or the peer's.
  pub(crate) fn sending_suspended(&self) -> bool {
    self.tsn_reset_requested || self.deferred_tsn_reset.is_some()
  }

  /// Queues the reset of an outgoing stream (RFC 6525 5.1.2). It waits in the send queue
  /// behind the data written before it, so the request's "Sender's Last Assigned TSN"
  /// covers that data; its retransmission timer starts when the request is sent.
  pub(crate) fn send_reset_request(
    &mut self,
    _now: Instant,
    stream_identifier: StreamId,
  ) -> Result<()> {
    self.check_reconfig_allowed()?;
    let mut generation = 0;
    if let Some(s) = self.streams.get(&stream_identifier) {
      generation = s.generation;
      // 5.1.2 A1: from now on new data of this stream gets no sequence number.
      self.set_outgoing_reset_pending(stream_identifier, true);
    }
    self.pending_queue.push_reset(ResetMarker {
      stream_identifier,
      generation,
      response_to: None,
      count: 1,
    });
    self.awake_write_loop();

    Ok(())
  }

  /// Puts a request in the queue behind the one in flight. A reset of outgoing streams
  /// joins the one waiting at the end of the queue.
  fn queue_own_request(&mut self, request: OwnRequest) -> Result<()> {
    self.queue_own_request_bounded(request, true)
  }

  fn queue_own_request_bounded(
    &mut self,
    request: OwnRequest,
    bounded: bool,
  ) -> Result<()> {
    if let OwnRequest::OutgoingReset {
      streams,
      response_to: None,
    } = &request
      && let Some(reconfig) = self.reconfig.as_mut()
      && let Some(OwnRequest::OutgoingReset {
        streams: waiting,
        response_to: None,
      }) = reconfig.reconfig_queue.back_mut()
      && !waiting.is_empty()
      && !streams.is_empty()
    {
      // Looked up in the set of the waiting request's streams (perf-1: each stream was
      // searched for in its list, per stream of each peer reset echoed into it).
      let known = reconfig
        .queued_back_streams
        .get_or_insert_with(|| waiting.iter().copied().collect());
      for stream in streams {
        work(1);
        if known.insert(*stream) {
          waiting.push(*stream);
        }
      }
      return Ok(());
    }
    if bounded
      && self
        .reconfig
        .as_ref()
        .is_some_and(|r| r.reconfig_queue.len() >= MAX_OUTSTANDING_RECONFIGS)
    {
      return Err(Error::OtherSctpErr(
        "too many re-configuration requests are waiting".into(),
      ));
    }
    self.push_back_own_request(request);
    self.awake_write_loop();
    Ok(())
  }

  /// Queues `request` last; `queued_back_streams` follows the request at the back.
  fn push_back_own_request(&mut self, request: OwnRequest) {
    let reconfig = self.reconfig_mut();
    reconfig.queued_back_streams = match &request {
      OwnRequest::OutgoingReset {
        streams,
        response_to: None,
      } => Some(streams.iter().copied().collect()),
      _ => None,
    };
    reconfig.reconfig_queue.push_back(request);
  }

  /// A stream reset reached the head of the send queue: the data written before it has
  /// been sent, and the reset can be asked for.
  pub(crate) fn on_reset_marker_ready(&mut self, marker: ResetMarker) {
    let Some(rsn) = marker.response_to else {
      // Asked for by `Stream::stop`, which has changed the stream already: not refused
      // for a full queue.
      let _ = self.queue_own_request_bounded(
        OwnRequest::OutgoingReset {
          streams: vec![(marker.stream_identifier, Some(marker.generation))],
          response_to: None,
        },
        false,
      );
      return;
    };
    // One stream of an Incoming SSN Reset Request the peer sent, or the streams of one for
    // every stream that had nothing queued, together.
    work(1);
    let ready_waiting = self.reconfig.as_mut().and_then(|reconfig| {
      let waiting = reconfig.incoming_resets_waiting.get_mut(&rsn)?;
      waiting.markers_left = waiting.markers_left.saturating_sub(marker.count);
      (waiting.markers_left == 0).then(|| waiting.clone())
    });
    // The request stays on record, as one being worked on, until its answer leaves.
    if let Some(waiting) = ready_waiting {
      self.answer_incoming_reset(rsn, waiting);
    }
  }

  /// RFC 6525 5.2.3 F1: the Outgoing SSN Reset Request that answers the peer's Incoming
  /// SSN Reset Request `rsn`. It is the answer, so it is not refused for a full queue.
  fn answer_incoming_reset(&mut self, rsn: u32, waiting: IncomingResetWaiting) {
    // 5.1.2 A4: the stream numbers are copied from the peer's request. `generations`
    // says which of them this side holds.
    // The first generation noted for each stream, by stream (perf-1: each stream of the
    // request was looked for in the list).
    let mut generations: FxHashMap<u16, Option<u64>> = FxHashMap::default();
    for (held, generation) in &waiting.generations {
      work(1);
      generations.entry(*held).or_insert(*generation);
    }
    let streams = waiting
      .streams
      .iter()
      .map(|id| {
        work(1);
        (*id, generations.get(id).copied().flatten())
      })
      .collect();
    self.push_back_own_request(OwnRequest::OutgoingReset {
      streams,
      response_to: Some(rsn),
    });
  }

  /// The most stream numbers one Outgoing or Incoming SSN Reset Request holds: what fits a
  /// packet.
  fn max_streams_per_request(&self) -> usize {
    if self.mtu == 0 {
      return usize::MAX;
    }
    // Common header, chunk header, the largest request parameter header.
    ((self.mtu as usize)
      .saturating_sub(COMMON_HEADER_SIZE as usize + CHUNK_HEADER_SIZE + 16)
      / 2)
      .max(1)
  }

  /// The next request, if none is in flight and one waits (RFC 6525 5.1.1).
  pub(crate) fn next_reconfig_request(
    &mut self,
    now: Instant,
  ) -> Option<Packet> {
    let limit = self.max_streams_per_request();
    let can_send_ssn_tsn =
      self.inflight_queue.is_empty() && !self.pending_queue.is_mid_message();
    let request = {
      let reconfig = self.reconfig.as_mut()?;
      if !reconfig.reconfigs.is_empty() {
        return None;
      }
      if matches!(reconfig.reconfig_queue.front()?, OwnRequest::SsnTsnReset)
        && !can_send_ssn_tsn
      {
        // 5.1.4 C2: the sender has no outstanding TSNs.
        return None;
      }
      let mut request = reconfig.reconfig_queue.pop_front()?;
      // The request taken was the one at the back: its set goes with it, and what is left
      // of it, put back, is at the back.
      let back_set = if reconfig.reconfig_queue.is_empty() {
        reconfig.queued_back_streams.take()
      } else {
        None
      };
      match &mut request {
        OwnRequest::OutgoingReset {
          streams,
          response_to: None,
        } if streams.len() > limit => {
          let rest = streams.split_off(limit);
          if let Some(mut set) = back_set {
            // The streams sent now leave the set, one by one (not a rebuild).
            for stream in streams.iter() {
              set.remove(stream);
            }
            reconfig.queued_back_streams = Some(set);
          }
          reconfig
            .reconfig_queue
            .push_front(OwnRequest::OutgoingReset {
              streams: rest,
              response_to: None,
            });
        }
        OwnRequest::IncomingReset { streams } if streams.len() > limit => {
          let rest = streams.split_off(limit);
          reconfig
            .reconfig_queue
            .push_front(OwnRequest::IncomingReset { streams: rest });
        }
        _ => {}
      }
      request
    };
    if request == OwnRequest::SsnTsnReset {
      self.last_tsn_reset_request = Some(now);
    }
    let (rsn, param) = self.own_request_param(&request);
    debug!(
      "[{}] sending RECONFIG: rsn={} {:?}",
      self.side, rsn, request
    );
    let chunk = ChunkReconfig {
      param_a: Some(param),
      param_b: None,
    };
    if let OwnRequest::OutgoingReset {
      response_to: Some(answered),
      ..
    } = &request
    {
      // This request is the answer to the peer's Incoming SSN Reset Request: a
      // retransmission of that one gets it again (5.2.1).
      if let Some(reconfig) = self.reconfig.as_mut() {
        reconfig.incoming_resets_waiting.remove(answered);
      }
      self.remember_answer(*answered, chunk.clone());
    }
    let reconfig = self.reconfig_mut();
    reconfig.reconfigs.insert(rsn, chunk.clone());
    reconfig.reconfig_in_flight = Some(request);
    self.reconfig_in_progress = false;
    // 5.1.1: the timer starts when the request is sent.
    self.timers.stop(Timer::Reconfig);
    self
      .timers
      .start(Timer::Reconfig, now, self.rto_mgr.get_rto());
    Some(self.create_packet(PacketChunks::single(chunk)))
  }

  /// Builds the parameter of `request`, with the next request sequence number (RFC 6525
  /// 5.1.2 A2, 5.1.3 B1, 5.1.4 C1).
  fn own_request_param(
    &mut self,
    request: &OwnRequest,
  ) -> (u32, Box<dyn Param>) {
    let rsn = self.generate_next_rsn();
    let param: Box<dyn Param> = match request {
      OwnRequest::OutgoingReset {
        streams,
        response_to,
      } => Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: rsn,
        // 5.1.2 A4: the peer's request this answers, or else the peer's next
        // expected request sequence number minus 1.
        reconfig_response_sequence_number: response_to.unwrap_or_else(|| {
          self
            .peer_rsn_window
            .map_or(0, |(_, next)| next.wrapping_sub(1))
        }),
        // 5.1.2 A3.
        sender_last_tsn: self.my_next_tsn.wrapping_sub(1),
        stream_identifiers: streams.iter().map(|(id, _)| *id).collect(),
      }),
      OwnRequest::IncomingReset { streams } => {
        Box::new(ParamIncomingResetRequest {
          reconfig_request_sequence_number: rsn,
          stream_identifiers: streams.clone(),
        })
      }
      OwnRequest::SsnTsnReset => Box::new(ParamSsnTsnResetRequest {
        reconfig_request_sequence_number: rsn,
      }),
      OwnRequest::AddOutgoingStreams(count) => {
        Box::new(ParamAddStreamsRequest {
          incoming: false,
          reconfig_request_sequence_number: rsn,
          number_of_new_streams: *count,
        })
      }
      OwnRequest::AddIncomingStreams(count) => {
        Box::new(ParamAddStreamsRequest {
          incoming: true,
          reconfig_request_sequence_number: rsn,
          number_of_new_streams: *count,
        })
      }
    };
    (rsn, param)
  }

  /// RFC 6525 5.2.1: a RE-CONFIG chunk. Each parameter is processed, and what is returned
  /// goes back in one chunk.
  pub(crate) fn handle_reconfig(
    &mut self,
    c: &ChunkReconfig,
  ) -> Result<Vec<Packet>> {
    trace!("[{}] handle_reconfig", self.side);

    let params: Vec<&Box<dyn Param>> =
      [&c.param_a, &c.param_b].into_iter().flatten().collect();
    let types: Vec<u16> =
      params.iter().map(|p| u16::from(p.header().typ)).collect();
    let known = |t: &u16| matches!(*t, 13..=18);
    if types.iter().all(known)
      && let Some(first) = types.first()
      && !allowed_combination(*first, types.get(1).copied())
    {
      // 3.1: a combination that is not allowed is answered with an ERROR chunk,
      // "Protocol Violation", and none of it is performed.
      warn!(
        "[{}] RE-CONFIG with parameters {:?}: not an allowed combination",
        self.side, types
      );
      self.report_error(Self::protocol_violation(
        "RE-CONFIG: parameter combination not allowed (RFC 6525 3.1)",
      ));
      return Ok(vec![]);
    }

    let mut answer = ReconfigAnswer::default();
    let mut held_request = false;
    for param in params {
      // RFC 6525 4, RFC 9260 3.2.1: a parameter that is not recognized ends the
      // processing of this chunk (its type's upper bits are 00), and of nothing else.
      if !self.handle_reconfig_param(param, &mut answer)? {
        break;
      }
      held_request |= u16::from(param.header().typ) != 16;
    }
    if held_request
      && matches!(
        self.state(),
        AssociationState::Established
          | AssociationState::ShutdownPending
          | AssociationState::ShutdownReceived
      )
    {
      // 5.2.1: a chunk with a request is acknowledged with a SACK as well, which
      // hurries along whatever the request waits for.
      self.immediate_ack_triggered = true;
    }
    Ok(self.reconfig_answer_packets(answer))
  }

  /// Handles one parameter of a RE-CONFIG chunk. `Ok(false)`: the parameter is not one
  /// this side knows, and the rest of the chunk is not processed.
  #[allow(clippy::borrowed_box)]
  fn handle_reconfig_param(
    &mut self,
    raw: &Box<dyn Param>,
    answer: &mut ReconfigAnswer,
  ) -> Result<bool> {
    let any = raw.as_any();
    if let Some(p) = any.downcast_ref::<ParamReconfigResponse>() {
      self.handle_reconfig_response(p);
      return Ok(true);
    }
    let rsn = if let Some(p) = any.downcast_ref::<ParamOutgoingResetRequest>() {
      // 5.2.2 E1: the request can be the answer to an Incoming SSN Reset Request of
      // this side's.
      self.acknowledge_incoming_reset_request(
        p.reconfig_response_sequence_number,
      );
      p.reconfig_request_sequence_number
    } else if let Some(p) = any.downcast_ref::<ParamIncomingResetRequest>() {
      p.reconfig_request_sequence_number
    } else if let Some(p) = any.downcast_ref::<ParamSsnTsnResetRequest>() {
      p.reconfig_request_sequence_number
    } else if let Some(p) = any.downcast_ref::<ParamAddStreamsRequest>() {
      p.reconfig_request_sequence_number
    } else {
      debug!("[{}] ignoring RE-CONFIG parameter {}", self.side, raw);
      return Ok(false);
    };

    // 5.2.1: the request sequence number says whether this is a request seen before.
    match self.classify_peer_request(rsn) {
      PeerRequest::Deferred => {
        if self.deferred_tsn_reset == Some(rsn) {
          // The retransmission of an SSN/TSN Reset Request that waited for this
          // side's outstanding DATA: perhaps it can be performed now.
          let performed = self.perform_deferred_tsn_reset();
          if performed.is_empty() {
            answer.respond(rsn, ReconfigResult::InProgress);
          } else if let Some((_, chunk)) =
            self.reconfig.as_ref().and_then(|r| {
              r.completed_reconfig_requests
                .iter()
                .find(|(done, _)| *done == rsn)
            })
          {
            answer.repeats.push(chunk.clone());
          }
        } else {
          answer.respond(rsn, ReconfigResult::InProgress);
        }
        return Ok(true);
      }
      PeerRequest::Answered(chunk) => {
        answer.repeats.push(chunk);
        return Ok(true);
      }
      PeerRequest::Bad => {
        debug!(
          "[{}] RE-CONFIG request {} is not a sequence number the peer can be using",
          self.side, rsn
        );
        answer.respond(rsn, ReconfigResult::ErrorBadSequenceNumber);
        return Ok(true);
      }
      PeerRequest::New => self.note_peer_request(rsn),
    }

    if let Some(p) = any.downcast_ref::<ParamOutgoingResetRequest>() {
      let pending_len = self
        .reconfig
        .as_ref()
        .map_or(0, |r| r.reconfig_requests.len());
      if pending_len >= MAX_PENDING_RECONFIG_REQUESTS {
        debug!(
          "[{}] deny reset request rsn={}: {} requests already pending",
          self.side, rsn, pending_len
        );
        answer.respond(rsn, ReconfigResult::Denied);
        return Ok(true);
      }
      self.store_reset_request(rsn, p.clone());
      let (result, mut echo) = self.perform_peer_outgoing_reset(rsn, true);
      answer.respond(rsn, result);
      answer.echo.append(&mut echo);
    } else if let Some(p) = any.downcast_ref::<ParamIncomingResetRequest>() {
      self.handle_incoming_reset_request(p, answer);
    } else if any.downcast_ref::<ParamSsnTsnResetRequest>().is_some() {
      self.handle_tsn_reset_request(rsn, answer);
    } else if let Some(p) = any.downcast_ref::<ParamAddStreamsRequest>() {
      self.handle_add_streams_request(p, answer);
    }
    Ok(true)
  }

  fn classify_peer_request(&self, rsn: u32) -> PeerRequest {
    if self.deferred_tsn_reset == Some(rsn) {
      return PeerRequest::Deferred;
    }
    if let Some(reconfig) = self.reconfig.as_ref() {
      if reconfig.reconfig_requests.contains_key(&rsn)
        || reconfig.incoming_resets_waiting.contains_key(&rsn)
      {
        return PeerRequest::Deferred;
      }
      if let Some((_, chunk)) = reconfig
        .completed_reconfig_requests
        .iter()
        .find(|(done, _)| *done == rsn)
      {
        return PeerRequest::Answered(chunk.clone());
      }
    }
    match self.peer_rsn_window {
      // No handshake told the peer's first number: the first request tells it.
      None => PeerRequest::New,
      Some((lowest, next)) => {
        if sna32gte(rsn, lowest)
          && sna32lt(rsn, next.wrapping_add(PEER_RSN_WINDOW))
        {
          PeerRequest::New
        } else {
          PeerRequest::Bad
        }
      }
    }
  }

  /// Takes `rsn` as a request sequence number the peer has used.
  fn note_peer_request(&mut self, rsn: u32) {
    let (mut lowest, mut next) = self.peer_rsn_window.unwrap_or((rsn, rsn));
    if sna32gte(rsn, next) {
      next = rsn.wrapping_add(1);
    }
    if next.wrapping_sub(lowest) > PEER_RSN_WINDOW {
      lowest = next.wrapping_sub(PEER_RSN_WINDOW);
    }
    self.peer_rsn_window = Some((lowest, next));
  }

  /// Remembers the chunk a request was answered with for good.
  fn remember_answer(&mut self, rsn: u32, chunk: ChunkReconfig) {
    let completed = &mut self.reconfig_mut().completed_reconfig_requests;
    completed.retain(|(done, _)| *done != rsn);
    if completed.len() >= MAX_COMPLETED_RECONFIG_REQUESTS {
      completed.pop_front();
    }
    completed.push_back((rsn, chunk));
  }

  /// Turns what a RE-CONFIG chunk is answered with into packets: the responses in one
  /// chunk (RFC 6525 5.2.1), with this side's own reset of the same streams when it can go
  /// along (3.1, combination 9).
  pub(crate) fn reconfig_answer_packets(
    &mut self,
    answer: ReconfigAnswer,
  ) -> Vec<Packet> {
    let mut packets: Vec<Packet> = answer
      .repeats
      .into_iter()
      .map(|chunk| self.create_packet(PacketChunks::single(chunk)))
      .collect();

    let mut bundled: Option<(u32, OwnRequest, Box<dyn Param>)> = None;
    if !answer.echo.is_empty() {
      let own = OwnRequest::OutgoingReset {
        streams: answer.echo.iter().map(|id| (*id, None)).collect(),
        response_to: None,
      };
      let idle_own = self
        .reconfig
        .as_ref()
        .is_none_or(|r| r.reconfigs.is_empty() && r.reconfig_queue.is_empty());
      if answer.responses.len() == 1
        && idle_own
        && self.peer_supports_reconfig
        && answer.echo.len() <= self.max_streams_per_request()
      {
        let (rsn, param) = self.own_request_param(&own);
        bundled = Some((rsn, own, param));
      } else if self.queue_own_request(own).is_err() {
        debug!(
          "[{}] resetStream(): not echoing reset of {:?}, {} requests waiting",
          self.side,
          answer.echo,
          self.reconfig.as_ref().map_or(0, |r| r.reconfig_queue.len())
        );
      }
    }

    if answer.responses.is_empty() {
      return packets;
    }
    let finals: Vec<u32> = answer
      .responses
      .iter()
      .filter(|r| r.result != ReconfigResult::InProgress)
      .map(|r| r.reconfig_response_sequence_number)
      .collect();
    let mut params: Vec<Box<dyn Param>> = answer
      .responses
      .into_iter()
      .map(|r| Box::new(r) as Box<dyn Param>)
      .collect();
    let mut in_flight = None;
    if let Some((rsn, own, param)) = bundled {
      params.push(param);
      in_flight = Some((rsn, own));
    }
    let mut params = params.into_iter();
    let chunk = ChunkReconfig {
      param_a: params.next(),
      param_b: params.next(),
    };
    debug!("[{}] RESET RESPONSE: {}", self.side, chunk);
    for rsn in finals {
      self.remember_answer(rsn, chunk.clone());
    }
    if let Some((rsn, own)) = in_flight {
      // The request is retransmitted with the response it left with.
      let reconfig = self.reconfig_mut();
      reconfig.reconfigs.insert(rsn, chunk.clone());
      reconfig.reconfig_in_flight = Some(own);
      self.reconfig_in_progress = false;
    }
    packets.push(self.create_packet(PacketChunks::single(chunk)));
    packets
  }

  /// Whether stream `id` still holds a complete message the application has not
  /// collected, so a reset naming it cannot be performed yet.
  ///
  /// Only *readable* data counts: an incomplete fragment set can never be
  /// completed once the peer has reset, so it is discardable and must not
  /// hold the reset open forever.
  ///
  /// Nor does data on a stream the application has stopped reading (`Stream::stop`, or
  /// `Stream::close`: the close of a data channel): reads of it fail, so nothing would ever
  /// drain it, and the reset that completes the close (RFC 8831 6.7) would wait for good,
  /// with the stream id never freed and the bytes never given back to the window. That data
  /// is abandoned with the stream ("[RFC6525] also guarantees that all the messages are
  /// delivered (or abandoned) before the stream is reset"): its channel is closed.
  fn awaits_drain(&self, id: StreamId) -> bool {
    self.streams.get(&id).is_some_and(|s| {
      let still_read = matches!(
        s.state,
        RecvSendState::Readable | RecvSendState::ReadWritable
      );
      still_read && s.reassembly_queue.is_readable()
    })
  }

  /// Streams named by `streams` that still hold a complete message the application has
  /// not collected ([`Self::awaits_drain`]), in their order.
  fn streams_awaiting_drain(&self, streams: &[u16]) -> Vec<StreamId> {
    streams
      .iter()
      .copied()
      .filter(|id| self.awaits_drain(*id))
      .collect()
  }

  /// Brings `draining_streams` and `undrained_streams` up to date for stream `id`, and the
  /// streams of the deferred requests that can be performed (perf-1: a deferred request
  /// looked at each of its streams again each time one of them drained). Called after every
  /// change of what makes a stream await draining: its reassembly queue (`reindex_stream`),
  /// its read direction, its existence.
  pub(crate) fn note_drain_state(&mut self, id: StreamId) {
    let (stream_exists, draining) = match self.streams.get(&id) {
      Some(s) => {
        let still_read = matches!(
          s.state,
          RecvSendState::Readable | RecvSendState::ReadWritable
        );
        (true, still_read && s.reassembly_queue.is_readable())
      }
      None => (false, false),
    };
    self.note_drain_state_with(id, stream_exists, draining);
  }

  pub(crate) fn note_drain_state_with(
    &mut self,
    id: StreamId,
    stream_exists: bool,
    draining: bool,
  ) {
    let changed = if draining {
      self.draining_streams.insert(id)
    } else {
      self.draining_streams.remove(&id)
    };
    if !draining && stream_exists {
      self.undrained_streams.insert(id);
    } else {
      self.undrained_streams.remove(&id);
    }
    if !changed {
      return;
    }
    let Some(reconfig) = self.reconfig.as_mut() else {
      return;
    };
    if draining {
      reconfig.every_stream.drain_epoch += 1;
      reconfig
        .every_stream
        .drain_entered
        .insert(id, reconfig.every_stream.drain_epoch);
    } else {
      let entered =
        reconfig.every_stream.drain_entered.remove(&id).unwrap_or(0);
      if !reconfig.every_stream.kept.is_empty() {
        self.list_kept_every_stream_requests(id, entered);
      }
    }
    if let Some(reconfig) = self.reconfig.as_deref_mut()
      && !reconfig.deferred_listing.is_empty()
      && let Some(rsns) = reconfig.deferred_listing.get(&id)
    {
      for rsn in rsns {
        work(1);
        if let Some(list) = reconfig.deferred_resets.get_mut(rsn)
          && let Some(&at) = list.first_at.get(&id)
        {
          if draining {
            list.ready.remove(&at);
          } else {
            list.ready.insert(at, id);
          }
        }
      }
    }
  }

  /// Stream `id`, which began to await draining at `entered` and no longer does, joins the
  /// lists of the kept every-stream requests that named it by that (`DeferredList::cut`), as
  /// a stream of a copied list would have stayed in it.
  fn list_kept_every_stream_requests(&mut self, id: StreamId, entered: u64) {
    let Some(reconfig) = self.reconfig.as_deref_mut() else {
      return;
    };
    let rsns: Vec<u32> = reconfig.every_stream.kept.iter().copied().collect();
    for rsn in rsns {
      work(1);
      let Some(list) = reconfig.deferred_resets.get_mut(&rsn) else {
        continue;
      };
      if list.cut.is_some_and(|cut| entered <= cut) {
        list.first_at.insert(id, usize::from(id));
        list.implicit -= 1;
        reconfig.deferred_listing.entry(id).or_default().insert(rsn);
        reconfig
          .reconfig_request_streams
          .entry(rsn)
          .or_default()
          .insert(id);
      }
    }
  }

  /// Whether the stored request `rsn` is for every stream: it lists none, and is not one
  /// kept for the streams still to drain (which names those).
  fn is_every_stream_request(
    &self,
    rsn: u32,
    p: &ParamOutgoingResetRequest,
  ) -> bool {
    p.stream_identifiers.is_empty()
      && self
        .reconfig
        .as_ref()
        .is_none_or(|r| !r.every_stream.kept.contains(&rsn))
  }

  /// RFC 6525 5.2.2: performs the peer's Outgoing SSN Reset Request stored as `rsn` as far
  /// as it can be performed now. Returns the result to answer with and the streams whose
  /// outgoing direction this side resets in turn.
  ///
  /// `fresh`: the request was stored by the chunk being handled, just before. Storing it
  /// only holds more, so performing it (dropping it, or keeping the streams still to drain)
  /// releases nothing that was held before the chunk: no release is looked for.
  ///
  /// A request for every stream is performed on the streams in order, those still to drain
  /// left out, from the sets kept of both (perf-1: every stream was collected and sorted for
  /// each request, also one whose TSN was not reached). A request performed before, kept for
  /// the streams still to drain, performs only those of its streams that no longer are
  /// (`DeferredList::ready`), and keeps the others where they are.
  fn perform_peer_outgoing_reset(
    &mut self,
    rsn: u32,
    fresh: bool,
  ) -> (ReconfigResult, Vec<u16>) {
    let Some(reconfig) = self.reconfig.as_ref() else {
      return (ReconfigResult::InProgress, vec![]);
    };
    let Some(stored) = reconfig.reconfig_requests.get(&rsn) else {
      return (ReconfigResult::InProgress, vec![]);
    };
    let sender_last_tsn = stored.sender_last_tsn;
    let deferred = reconfig.deferred_resets.contains_key(&rsn);
    // RFC 6525 5.2.2: a request without stream numbers is for every stream.
    let every_stream = !deferred && stored.stream_identifiers.is_empty();
    let drain_epoch = reconfig.every_stream.drain_epoch;
    let every_arc_before = self.every_stream_arc();
    // A request for every stream kept for the streams still to drain names them by when
    // they began to (`DeferredList::cut`), not in a copy.
    let every_kept_for =
      every_stream.then_some((drain_epoch, self.draining_streams.len()));
    if !sna32lte(sender_last_tsn, self.peer_last_tsn) {
      debug!(
        "[{}] resetStream(): senderLastTSN={} > peer_last_tsn={}",
        self.side, sender_last_tsn, self.peer_last_tsn
      );
      return (ReconfigResult::InProgress, vec![]);
    }
    // The reset numbers the streams from 0 again: what a FORWARD TSN skipped on one this
    // side never created is void.
    //
    // The streams to perform, in the order of the request, and those still to drain (kept
    // in its list when it was deferred before).
    let (to_reset, draining, named): (Vec<u16>, Option<Vec<u16>>, Vec<u16>) =
      if every_stream {
        // A new map, not `clear` (which costs the capacity a peer once filled).
        if let Some(r) = self.recovery.as_mut() {
          r.skipped_on_absent_streams = FxHashMap::default();
        }
        let to_reset: Vec<u16> =
          self.undrained_streams.iter().copied().collect();
        #[cfg(test)]
        {
          // The sets are what a pass over every stream finds.
          let draining: Vec<u16> =
            self.draining_streams.iter().copied().collect();
          let mut all: Vec<u16> = self.streams.keys().copied().collect();
          all.sort_unstable();
          let (d, r): (Vec<u16>, Vec<u16>) =
            all.into_iter().partition(|id| self.awaits_drain(*id));
          assert_eq!((&d, &r), (&draining, &to_reset), "drain sets");
        }
        // The streams still to drain are not copied (`every_kept_for`).
        (to_reset, Some(vec![]), vec![])
      } else if deferred {
        let to_reset: Vec<u16> = self
          .reconfig
          .as_ref()
          .and_then(|r| r.deferred_resets.get(&rsn))
          .map(|list| list.ready.values().copied().collect())
          .unwrap_or_default();
        #[cfg(test)]
        if let Some(list) = self
          .reconfig
          .as_ref()
          .and_then(|r| r.deferred_resets.get(&rsn))
          && list.first_at.len() <= 256
        {
          // The streams ready are what a pass over the request's streams finds (for
          // the short lists of most tests: the cost tests' long ones would take long).
          let mut listed: Vec<(usize, u16)> =
            list.first_at.iter().map(|(id, at)| (*at, *id)).collect();
          listed.sort_unstable();
          let ready: Vec<u16> = listed
            .into_iter()
            .map(|(_, id)| id)
            .filter(|id| !self.awaits_drain(*id))
            .collect();
          assert_eq!(ready, to_reset, "streams of request {rsn} ready");
        }
        // Each stream still to drain exists, so nothing is remembered for it as skipped.
        if let Some(r) = self.recovery.as_mut() {
          for id in &to_reset {
            work(1);
            r.skipped_on_absent_streams.remove(&(*id, false));
            r.skipped_on_absent_streams.remove(&(*id, true));
          }
        }
        (to_reset, None, vec![])
      } else {
        let named = self
          .reconfig
          .as_ref()
          .and_then(|r| r.reconfig_requests.get(&rsn))
          .map(|p| p.stream_identifiers.clone())
          .unwrap_or_default();
        // Each stream named is taken out by key (perf-1: a pass over every stream
        // remembered, each looked for in the list).
        if let Some(r) = self.recovery.as_mut() {
          for id in &named {
            work(1);
            r.skipped_on_absent_streams.remove(&(*id, false));
            r.skipped_on_absent_streams.remove(&(*id, true));
          }
        }
        let draining = self.streams_awaiting_drain(&named);
        // A set to look the streams up in (perf-1: each looked for in the list).
        let draining_set: FxHashSet<u16> = draining.iter().copied().collect();
        let mut seen = FxHashSet::default();
        let to_reset = named
          .iter()
          .copied()
          .filter(|id| {
            work(1);
            !draining_set.contains(id) && seen.insert(*id)
          })
          .collect();
        (to_reset, Some(draining), named)
      };
    debug!(
      "[{}] resetStream(): senderLastTSN={} <= peer_last_tsn={}",
      self.side, sender_last_tsn, self.peer_last_tsn
    );

    let mut sis_to_reset = vec![];
    for id in &to_reset {
      work(1);
      if let Some(stream) = self.streams.get(id) {
        // RFC 8831 section 6.7: the receiver of a reset resets its own outgoing
        // stream too, unless it already has (the peer's request is then the
        // second half of a close this side started). Echoing it again would
        // send a reset after the stream id is free, and reset the next channel
        // that takes the id.
        let outgoing_open = !stream.reset_started_under(self.all_streams_reset);
        if outgoing_open {
          if self.pending_queue.holds_stream(*id) {
            // What the application wrote to the stream before now is still
            // to be sent, all or part of it without a TSN. RFC 6525 5.1.2 A3
            // makes the request's Sender's Last Assigned TSN "the next TSN
            // the sender assigns minus 1", and RFC 8831 6.7 relies on it:
            // "[RFC6525] also guarantees that all the messages are delivered
            // (or abandoned) before the stream is reset". Sent at once, the
            // reset would leave that data after the Sender's Last Assigned
            // TSN, where the peer takes it for data of the stream after the
            // reset (5.2.2 E2, E4): the rest of a message half sent there
            // waits in front of the next channel on the stream for good. So
            // the reset waits behind it in the send queue, as a reset this
            // side asks for itself does (`send_reset_request`).
            let generation = stream.generation;
            self.pending_queue.push_reset(ResetMarker {
              stream_identifier: *id,
              generation,
              response_to: None,
              count: 1,
            });
            self.awake_write_loop();
          } else {
            sis_to_reset.push(*id);
          }
        }
        self.unregister_stream(*id, AssociationError::Reset);
      } else if self.my_max_num_inbound_streams == 0
        || *id < self.my_max_num_inbound_streams
      {
        // A stream this side never sent or received on (a pre-negotiated data
        // channel left idle) has no state here, but the application still
        // holds it: report the reset, and reset the outgoing direction too.
        // An id past the negotiated stream count names no such channel.
        sis_to_reset.push(*id);
        self.events.push_back(Event::AssociationLost {
          reason: AssociationError::Reset,
          id: *id,
        });
      }
    }

    let mut result = ReconfigResult::SuccessPerformed;
    let kept_every = every_kept_for.filter(|(_, draining)| *draining > 0);
    match (draining, kept_every) {
      (_, Some((cut, count))) => {
        debug!(
          "[{}] resetStream(): deferring reset of {} streams, application has not drained",
          self.side, count
        );
        result = ReconfigResult::InProgress;
        self.keep_every_stream_request(rsn, cut, count);
      }
      (Some(draining), None) if draining.is_empty() => {
        self.drop_reset_request(rsn)
      }
      (Some(draining), None) => {
        debug!(
          "[{}] resetStream(): deferring reset of {:?}, application has not drained",
          self.side, draining
        );
        result = ReconfigResult::InProgress;
        // Keep only the streams still waiting, so a retry performs each reset once.
        self.defer_reset_request(rsn, draining);
      }
      (None, None) => {
        if self.forget_streams_reset(rsn, &to_reset) {
          self.drop_reset_request(rsn);
        } else {
          debug!(
            "[{}] resetStream(): reset {} still waits for the application to drain",
            self.side, rsn
          );
          result = ReconfigResult::InProgress;
        }
      }
    }
    // 5.2.2 E4: the DATA that was held for the streams now reset is processed. Only
    // the streams of this request can have any released: no other request changed (of a
    // deferred request, only the streams it reset now: it names the others as before).
    // An every-stream request releases something only if the TSNs the every-stream
    // requests leave released moved (perf-1: every stream holding held DATA was
    // looked at for each).
    if fresh {
    } else if every_stream {
      let every_arc_after = self.every_stream_arc();
      if every_arc_after != every_arc_before {
        self.release_held_reset_data(ReleaseCandidates::Widened {
          before: every_arc_before,
          after: every_arc_after,
        });
      }
    } else if deferred {
      self.release_held_reset_data(ReleaseCandidates::Streams(&to_reset));
    } else {
      self.release_held_reset_data(ReleaseCandidates::Streams(&named));
    }

    (result, sis_to_reset)
  }

  /// Keeps the stored request `rsn` for the streams of it still to drain, `draining`, in
  /// the request's order. Its list is not changed again: each stream is taken out of the
  /// request as it is reset ([`Self::forget_streams_reset`]).
  fn defer_reset_request(&mut self, rsn: u32, draining: Vec<u16>) {
    let mut first_at = FxHashMap::default();
    let p = {
      let reconfig = self.reconfig_mut();
      for (at, id) in draining.iter().enumerate() {
        if let std::collections::hash_map::Entry::Vacant(e) =
          first_at.entry(*id)
        {
          e.insert(at);
          reconfig
            .deferred_listing
            .entry(*id)
            .or_default()
            .insert(rsn);
        }
      }
      reconfig
        .reconfig_requests
        .get(&rsn)
        .map(|p| ParamOutgoingResetRequest {
          stream_identifiers: draining,
          ..p.clone()
        })
    };
    if let Some(p) = p {
      self.store_reset_request(rsn, p);
    }
    self.reconfig_mut().deferred_resets.insert(
      rsn,
      DeferredList {
        first_at,
        ready: BTreeMap::new(),
        cut: None,
        implicit: 0,
      },
    );
  }

  /// Keeps the stored request `rsn` for every stream for the `count` streams still to drain:
  /// those that began to before `drain_epoch` passed `cut` (`DeferredList::cut`). What
  /// [`Self::defer_reset_request`] does with a copy of them, without the copy: the request
  /// names them from now on, so the reps of those holding DATA back are brought up to date.
  fn keep_every_stream_request(&mut self, rsn: u32, cut: u64, count: usize) {
    debug_assert_eq!(
      count,
      self.draining_streams.len(),
      "the streams still to drain"
    );
    let reconfig = self.reconfig_mut();
    reconfig.every_stream.kept.insert(rsn);
    reconfig.deferred_resets.insert(
      rsn,
      DeferredList {
        cut: Some(cut),
        implicit: count,
        ..DeferredList::default()
      },
    );
    if self.held_reset_data.is_empty() {
      return;
    }
    // The streams both to drain and holding DATA back, from the smaller of the two.
    let touched: Vec<StreamId> =
      if self.draining_streams.len() <= self.held_reset_data.stream_count() {
        self
          .draining_streams
          .iter()
          .copied()
          .filter(|id| {
            work(1);
            self.held_reset_data.holds_stream(*id)
          })
          .collect()
      } else {
        self
          .held_reset_data
          .streams()
          .into_iter()
          .filter(|id| {
            work(1);
            self.draining_streams.contains(id)
          })
          .collect()
      };
    for id in touched {
      self.refresh_held_reps(id);
    }
  }

  /// Takes the streams `reset` out of the deferred request `rsn`. Returns whether no stream
  /// of it is left.
  fn forget_streams_reset(&mut self, rsn: u32, reset: &[u16]) -> bool {
    let Some(reconfig) = self.reconfig.as_deref_mut() else {
      return true;
    };
    let Some(list) = reconfig.deferred_resets.get_mut(&rsn) else {
      return true;
    };
    for id in reset {
      work(1);
      if let Some(at) = list.first_at.remove(id) {
        list.ready.remove(&at);
      }
      if let Some(rsns) = reconfig.deferred_listing.get_mut(id) {
        rsns.remove(&rsn);
        if rsns.is_empty() {
          reconfig.deferred_listing.remove(id);
        }
      }
      if let Some(named) = reconfig.reconfig_request_streams.get_mut(&rsn) {
        named.remove(id);
      }
    }
    // The reps of the streams reset are brought up to date by the release that follows.
    list.first_at.is_empty() && list.implicit == 0
  }

  /// Whether DATA chunk `d` waits for a reset that is not performed yet: the peer sent it
  /// after the request (RFC 6525 5.2.2 E2), so it belongs to the stream as it is after the
  /// reset. Also everything received while this side's own SSN/TSN reset is in flight,
  /// which is sorted out when the answer says where the peer's new TSNs start.
  pub(crate) fn holds_for_reset(&self, d: &ChunkPayloadData) -> bool {
    let Some(reconfig) = self.reconfig.as_ref() else {
      return false;
    };
    if matches!(reconfig.reconfig_in_flight, Some(OwnRequest::SsnTsnReset)) {
      return true;
    }
    reconfig.reconfig_requests.iter().any(|(rsn, p)| {
      work(1);
      sna32gt(d.tsn, p.sender_last_tsn)
        && (self.is_every_stream_request(*rsn, p)
          || self.request_names(*rsn, d.stream_identifier))
    })
  }

  /// Whether the stored request `rsn` names stream `id` (an empty list names none here).
  fn request_names(&self, rsn: u32, id: StreamId) -> bool {
    let Some(reconfig) = self.reconfig.as_ref() else {
      return false;
    };
    reconfig
      .reconfig_request_streams
      .get(&rsn)
      .is_some_and(|streams| streams.contains(&id))
      || !reconfig.every_stream.kept.is_empty()
        && reconfig
          .deferred_resets
          .get(&rsn)
          .and_then(|list| list.cut)
          .is_some_and(|cut| {
            self.draining_streams.contains(&id)
              && reconfig
                .every_stream
                .drain_entered
                .get(&id)
                .copied()
                .unwrap_or(0)
                <= cut
          })
  }

  /// Stores the peer's request `p` as `rsn`, replacing one stored under it.
  fn store_reset_request(&mut self, rsn: u32, p: ParamOutgoingResetRequest) {
    work(p.stream_identifiers.len());
    let named: FxHashSet<u16> = p.stream_identifiers.iter().copied().collect();
    let replaced = {
      let reconfig = self.reconfig_mut();
      let replaced = reconfig.reconfig_request_streams.insert(rsn, named);
      reconfig.reconfig_requests.insert(rsn, p);
      replaced
    };
    // The streams named before and now: the requests naming them changed.
    let mut touched = self.streams_holding_reset_data(replaced.as_ref());
    touched.extend(
      self.streams_holding_reset_data(
        self
          .reconfig
          .as_ref()
          .and_then(|r| r.reconfig_request_streams.get(&rsn)),
      ),
    );
    for id in touched {
      self.refresh_held_reps(id);
    }
  }

  fn drop_reset_request(&mut self, rsn: u32) {
    let named = {
      let Some(reconfig) = self.reconfig.as_deref_mut() else {
        return;
      };
      reconfig.reconfig_requests.remove(&rsn);
      reconfig.every_stream.kept.remove(&rsn);
      if let Some(list) = reconfig.deferred_resets.remove(&rsn) {
        // A kept every-stream request goes once it names no stream (`forget_streams_reset`).
        debug_assert_eq!(
          0, list.implicit,
          "request {rsn} still names streams to drain"
        );
        for id in list.first_at.keys() {
          if let Some(rsns) = reconfig.deferred_listing.get_mut(id) {
            rsns.remove(&rsn);
            if rsns.is_empty() {
              reconfig.deferred_listing.remove(id);
            }
          }
        }
      }
      reconfig.reconfig_request_streams.remove(&rsn)
    };
    for id in self.streams_holding_reset_data(named.as_ref()) {
      self.refresh_held_reps(id);
    }
  }

  /// The streams of `named` holding DATA back for a reset.
  fn streams_holding_reset_data(
    &self,
    named: Option<&FxHashSet<u16>>,
  ) -> Vec<StreamId> {
    if self.held_reset_data.is_empty() {
      return vec![];
    }
    named
      .into_iter()
      .flatten()
      .copied()
      .filter(|id| self.held_reset_data.holds_stream(*id))
      .collect()
  }

  /// Brings the reps of stream `id`'s held DATA up to date ([`HeldResetData::set_reps`]).
  pub(crate) fn refresh_held_reps(&mut self, id: StreamId) {
    let (mut every, mut named) = (TsnArc::ALL, TsnArc::ALL);
    if let Some(reconfig) = self.reconfig.as_ref() {
      for (rsn, p) in &reconfig.reconfig_requests {
        let arc = TsnArc::released_by(p.sender_last_tsn);
        if self.is_every_stream_request(*rsn, p) {
          every = every.intersect(arc);
        } else if self.request_names(*rsn, id) {
          named = named.intersect(arc);
        }
      }
    }
    self.held_reset_data.set_reps(id, every, named);
  }

  /// The TSNs no stored every-stream request holds.
  fn every_stream_arc(&self) -> TsnArc {
    let Some(reconfig) = self.reconfig.as_ref() else {
      return TsnArc::ALL;
    };
    reconfig
      .reconfig_requests
      .iter()
      .filter(|(rsn, p)| self.is_every_stream_request(**rsn, p))
      .fold(TsnArc::ALL, |arc, (_, p)| {
        work(1);
        arc.intersect(TsnArc::released_by(p.sender_last_tsn))
      })
  }

  /// The TSNs of stream `id` that no stored request holds (see `holds_for_reset`).
  fn released_tsns(&self, id: StreamId) -> TsnArc {
    let mut arc = TsnArc::ALL;
    if let Some(reconfig) = self.reconfig.as_ref() {
      for (rsn, p) in &reconfig.reconfig_requests {
        work(1);
        if self.is_every_stream_request(*rsn, p) || self.request_names(*rsn, id)
        {
          arc = arc.intersect(TsnArc::released_by(p.sender_last_tsn));
        }
      }
    }
    arc
  }

  /// Delivers the held DATA that no deferred reset holds any more, of the `candidates`
  /// streams: those whose requests changed. Every other held chunk was held before the
  /// change and is held still (each change of the stored requests is followed by this, and
  /// a chunk is held when it arrives only if a request holds it). While this side's SSN/TSN
  /// reset is in flight every chunk is held.
  pub(crate) fn release_held_reset_data(
    &mut self,
    candidates: ReleaseCandidates<'_>,
  ) {
    if self.held_reset_data.is_empty()
      || self.reconfig.as_ref().is_some_and(|r| {
        matches!(r.reconfig_in_flight, Some(OwnRequest::SsnTsnReset))
      })
    {
      return;
    }
    let streams: Vec<StreamId> = match candidates {
      // The every-stream arc was empty: no rep was kept (it has no ends to be widened
      // from), and every stream holding DATA is looked at. Stored every-stream requests
      // are all waiting for TSNs within 2^31 past the cumulative TSN, so they leave at
      // least the TSN after it released; only TSNs moved by an SSN/TSN reset (5.2.4,
      // 5.2.7) can leave requests whose arcs do not meet.
      ReleaseCandidates::Widened { before, .. } if before.is_empty() => {
        self.held_reset_data.streams()
      }
      // Only streams with a chunk in the TSNs gained that no request naming them holds
      // can have one released, and the first such chunk of each is a rep.
      ReleaseCandidates::Widened { before, after } => self
        .held_reset_data
        .streams_with_reps_in(&after.gained_over(before), || work(1)),
      ReleaseCandidates::Streams(named) => {
        let mut seen = FxHashSet::default();
        named
          .iter()
          .copied()
          .filter(|id| {
            work(1);
            seen.insert(*id) && self.held_reset_data.holds_stream(*id)
          })
          .collect()
      }
    };
    let mut released = vec![];
    for id in streams {
      work(1);
      let arc = self.released_tsns(id);
      if !arc.is_empty() {
        released.extend(self.held_reset_data.take_in(id, arc, || work(1)));
      }
      self.refresh_held_reps(id);
    }
    #[cfg(test)]
    {
      // What a pass over every stream holding DATA, with every stored request, would
      // still release: nothing.
      for id in self.held_reset_data.streams() {
        let (mut every, mut named) = (TsnArc::ALL, TsnArc::ALL);
        if let Some(reconfig) = self.reconfig.as_ref() {
          for (rsn, p) in &reconfig.reconfig_requests {
            let arc = TsnArc::released_by(p.sender_last_tsn);
            if self.is_every_stream_request(*rsn, p) {
              every = every.intersect(arc);
            } else if self.request_names(*rsn, id) {
              named = named.intersect(arc);
            }
          }
        }
        assert!(
          !self.held_reset_data.holds_in(id, every.intersect(named)),
          "stream {id} holds DATA no request holds"
        );
      }
    }
    // In TSN order, as they would have been processed had they not waited: a fragment
    // goes to its stream after the one before it in its message.
    sort_by_tsn(&mut released);
    for d in released {
      self.reassembly_bytes =
        self.reassembly_bytes.saturating_sub(d.user_data.len());
      self.deliver_to_stream(&d);
    }
  }

  /// Performs the stored reset requests whose sender's last TSN the cumulative TSN reached
  /// since it stood at `prev_peer_last_tsn`.
  pub(crate) fn reset_streams_reached_since(
    &mut self,
    prev_peer_last_tsn: u32,
    reply: &mut Vec<Packet>,
  ) -> Result<()> {
    if self.peer_last_tsn == prev_peer_last_tsn {
      return Ok(());
    }
    let Some(reconfig) = self.reconfig.as_ref() else {
      return Ok(());
    };
    if reconfig.reconfig_requests.is_empty() {
      return Ok(());
    }
    let peer_last_tsn = self.peer_last_tsn;
    let mut reached: Vec<u32> = reconfig
      .reconfig_requests
      .iter()
      .filter(|(_, p)| {
        sna32gt(p.sender_last_tsn, prev_peer_last_tsn)
          && sna32lte(p.sender_last_tsn, peer_last_tsn)
      })
      .map(|(rsn, _)| *rsn)
      .collect();
    reached.sort_unstable();
    for rsn in reached {
      // Performed late, the reset is answered as one performed at once is: with this
      // side's own reset of the streams (RFC 8831 6.7). Each stream is performed (and
      // unregistered) once, so none is answered twice; a stream still to drain is
      // answered by `retry_deferred_resets`.
      let mut answer = ReconfigAnswer::default();
      let (result, mut echo) = self.perform_peer_outgoing_reset(rsn, false);
      answer.respond(rsn, result);
      answer.echo.append(&mut echo);
      reply.append(&mut self.reconfig_answer_packets(answer));
    }
    Ok(())
  }

  /// Re-run any reset request that was answered In Progress because
  /// `stream_identifier` still had data the application had not collected
  /// Called when that stream drains.
  ///
  /// The reply is queued like any other control packet; a request naming
  /// several streams is retried as a whole and simply defers again if another
  /// of its streams is still readable.
  pub(crate) fn retry_deferred_resets(&mut self, stream_identifier: StreamId) {
    let Some(reconfig) = self.reconfig.as_ref() else {
      return;
    };
    // By number, not copied (perf-1: each request's list was copied for each retry).
    let mut pending: Vec<u32> = reconfig
      .reconfig_requests
      .keys()
      .filter(|rsn| {
        work(1);
        self.request_names(**rsn, stream_identifier)
      })
      .copied()
      .collect();
    if pending.is_empty() {
      return;
    }
    pending.sort_unstable();

    for rsn in pending {
      let mut answer = ReconfigAnswer::default();
      let (result, mut echo) = self.perform_peer_outgoing_reset(rsn, false);
      answer.respond(rsn, result);
      answer.echo.append(&mut echo);
      for packet in self.reconfig_answer_packets(answer) {
        self.control_queue.push_back(packet);
      }
    }
    self.awake_write_loop();
  }

  /// RFC 6525 5.2.3: the peer asks this side to reset outgoing streams.
  fn handle_incoming_reset_request(
    &mut self,
    p: &ParamIncomingResetRequest,
    answer: &mut ReconfigAnswer,
  ) {
    let rsn = p.reconfig_request_sequence_number;
    let wanted = &p.stream_identifiers;

    // "If the Outgoing SSN Reset Request Parameter that was just sent completely
    // overlaps the received Incoming SSN Reset Request Parameter, respond ... Nothing to
    // do".
    if let Some(OwnRequest::OutgoingReset { streams, .. }) = self
      .reconfig
      .as_ref()
      .and_then(|r| r.reconfig_in_flight.as_ref())
    {
      // The streams sent as a set (perf-1: each stream wanted was looked for in the list).
      let covered = streams.is_empty()
        || !wanted.is_empty() && {
          let sent: FxHashSet<u16> = streams
            .iter()
            .map(|(sent, _)| {
              work(1);
              *sent
            })
            .collect();
          wanted.iter().all(|id| {
            work(1);
            sent.contains(id)
          })
        };
      if covered {
        answer.respond(rsn, ReconfigResult::SuccessNop);
        return;
      }
    }

    if wanted.is_empty() {
      self.handle_incoming_reset_of_every_stream(rsn, answer);
      return;
    }

    // The streams of the request this side holds and sends on.
    let mut held: Vec<u16> = {
      let mut seen = FxHashSet::default();
      wanted
        .iter()
        .copied()
        .filter(|id| seen.insert(*id) && self.streams.contains_key(id))
        .collect()
    };
    held.sort_unstable();

    // "the Incoming request will arrive after the Outgoing SSN Reset Request just
    // completed. In such a case, all of the streams being requested will be already set
    // to 0": nothing to do. A stream this side holds no state for has sent nothing.
    let all = self.all_streams_reset;
    let untouched = held.iter().all(|id| {
      self
        .streams
        .get(id)
        .is_some_and(|s| s.sequence_number == 0 && !s.reset_pending_under(all))
    });
    if untouched {
      answer.respond(rsn, ReconfigResult::SuccessNop);
      return;
    }
    if self.reconfig.as_ref().is_some_and(|r| {
      r.incoming_resets_waiting.len() >= MAX_PENDING_RECONFIG_REQUESTS
        || r.reconfig_queue.len() >= MAX_OUTSTANDING_RECONFIGS
    }) {
      answer.respond(rsn, ReconfigResult::Denied);
      return;
    }

    // F1: the answer is an Outgoing SSN Reset Request for the same streams. Each stream
    // is reset when the data written before now has been sent (5.1.2 A3), and takes no
    // new sequence numbers until the peer has answered (A1).
    let mut waiting = IncomingResetWaiting {
      streams: wanted.clone(),
      markers_left: 0,
      generations: vec![],
    };
    for id in held {
      let Some(generation) = self.streams.get(&id).map(|s| s.generation) else {
        continue;
      };
      waiting.generations.push((id, Some(generation)));
      self.set_outgoing_reset_pending(id, true);
      if let Some(s) = self.streams.get_mut(&id) {
        // As after `Stream::stop`: this side has reset its direction of the stream,
        // so the peer's own reset of it (RFC 8831 6.7) is not answered with another.
        // The peer's direction is not touched (5.2.3): it stays readable, and what it
        // holds is delivered before the peer's reset is performed (5.2.2).
        s.outgoing_reset_started = true;
      }
      waiting.markers_left += 1;
      self.pending_queue.push_reset(ResetMarker {
        stream_identifier: id,
        generation,
        response_to: Some(rsn),
        count: 1,
      });
    }
    self.events.push_back(Event::Reconfig(
      ReconfigEvent::OutgoingResetRequestedByPeer {
        streams: wanted.clone(),
      },
    ));
    let ready = waiting.markers_left == 0;
    self
      .reconfig_mut()
      .incoming_resets_waiting
      .insert(rsn, waiting.clone());
    if ready {
      self.answer_incoming_reset(rsn, waiting);
    }
    self.awake_write_loop();
  }

  /// RFC 6525 5.2.3 for a request naming no stream: every stream this side holds. Done as
  /// for a request naming them all, each stream in turn, with the work of it kept to O(1):
  /// whether any stream has sent or has a reset pending is kept up to date as streams change
  /// (`no_stream_touched`), the streams' flags are set as a whole (`all_streams_reset`), and
  /// their resets wait in the send queue as one group (`PendingQueue::push_reset_group`).
  /// No stream is copied into the answer, so the streams' generations are not noted.
  fn handle_incoming_reset_of_every_stream(
    &mut self,
    rsn: u32,
    answer: &mut ReconfigAnswer,
  ) {
    #[cfg(test)]
    {
      let all = self.all_streams_reset;
      let all_streams_pending = self
        .reconfig
        .as_ref()
        .map_or(0, |r| r.every_stream.all_streams_pending);
      let untouched = self
        .streams
        .values()
        .all(|s| s.sequence_number == 0 && !s.reset_pending_under(all));
      let counted = all_streams_pending == 0
        && self.maybe_touched.iter().all(|id| {
          self.streams.get(id).is_none_or(|s| {
            s.sequence_number == 0 && !s.reset_pending_under(all)
          })
        });
      assert_eq!(untouched, counted, "streams touched");
      assert_eq!(
        self
          .streams
          .values()
          .filter(|s| all.is_some_and(|(generation, clock)| {
            s.generation < generation && s.pending_clock < clock
          }))
          .count(),
        all_streams_pending,
        "streams pending for every-stream reset"
      );
    }
    // "the Incoming request will arrive after the Outgoing SSN Reset Request just
    // completed. In such a case, all of the streams being requested will be already set
    // to 0": nothing to do.
    if self.no_stream_touched() {
      answer.respond(rsn, ReconfigResult::SuccessNop);
      return;
    }
    if self.reconfig.as_ref().is_some_and(|r| {
      r.incoming_resets_waiting.len() >= MAX_PENDING_RECONFIG_REQUESTS
        || r.reconfig_queue.len() >= MAX_OUTSTANDING_RECONFIGS
    }) {
      answer.respond(rsn, ReconfigResult::Denied);
      return;
    }
    // F1: the answer is an Outgoing SSN Reset Request for every stream, sent when each
    // stream has sent the data written to it before now (5.1.2 A3). Each takes no new
    // sequence numbers until the peer has answered (A1), and has its direction reset, as
    // after `Stream::stop`: the peer's own reset of it is not answered with another (RFC
    // 8831 6.7).
    let markers_left = self.pending_queue.push_reset_group(rsn);
    self.reset_flag_clock += 1;
    self.all_streams_reset =
      Some((self.next_stream_generation, self.reset_flag_clock));
    let stream_count = self.streams.len();
    self.reconfig_mut().every_stream.all_streams_pending = stream_count;
    let waiting = IncomingResetWaiting {
      streams: vec![],
      markers_left,
      generations: vec![],
    };
    self.events.push_back(Event::Reconfig(
      ReconfigEvent::OutgoingResetRequestedByPeer { streams: vec![] },
    ));
    let ready = waiting.markers_left == 0;
    self
      .reconfig_mut()
      .incoming_resets_waiting
      .insert(rsn, waiting.clone());
    if ready {
      self.answer_incoming_reset(rsn, waiting);
    }
    self.awake_write_loop();
  }

  /// Whether no stream has a Stream Sequence Number past 0 or an outgoing reset pending.
  /// The streams of `maybe_touched` found with neither leave it, each once.
  fn no_stream_touched(&mut self) -> bool {
    if self
      .reconfig
      .as_ref()
      .is_some_and(|r| r.every_stream.all_streams_pending > 0)
    {
      return false;
    }
    let mut untouched = vec![];
    let mut touched = false;
    for id in &self.maybe_touched {
      work(1);
      if self
        .streams
        .get(id)
        .is_some_and(|s| s.sequence_number != 0 || s.outgoing_reset_pending)
      {
        touched = true;
        break;
      }
      untouched.push(*id);
    }
    for id in untouched {
      self.maybe_touched.remove(&id);
    }
    !touched
  }

  /// Whether `s`'s outgoing reset is pending by the peer's request for every stream.
  pub(crate) fn covered_by_all_streams_reset(&self, s: &StreamState) -> bool {
    self.all_streams_reset.is_some_and(|(generation, clock)| {
      s.generation < generation && s.pending_clock < clock
    })
  }

  /// Sets or clears the outgoing reset pending of stream `id` on its own (RFC 6525 5.1.2
  /// A1, 5.2.7 H3, H4).
  pub(crate) fn set_outgoing_reset_pending(
    &mut self,
    id: StreamId,
    pending: bool,
  ) {
    let covered = self
      .streams
      .get(&id)
      .is_some_and(|s| self.covered_by_all_streams_reset(s));
    if !self.streams.contains_key(&id) {
      return;
    }
    if covered && let Some(reconfig) = self.reconfig.as_mut() {
      reconfig.every_stream.all_streams_pending -= 1;
    }
    self.reset_flag_clock += 1;
    let clock = self.reset_flag_clock;
    if let Some(s) = self.streams.get_mut(&id) {
      s.outgoing_reset_pending = pending;
      s.pending_clock = clock;
    }
    if pending {
      self.maybe_touched.insert(id);
      self.reconfig_mut().every_stream.reset_flagged.insert(id);
    }
  }

  /// RFC 6525 5.2.2 E1: an Outgoing SSN Reset Request whose Response Sequence Number is
  /// that of this side's Incoming SSN Reset Request in flight is the answer to it.
  fn acknowledge_incoming_reset_request(&mut self, rsn: u32) {
    if let Some(reconfig) = self.reconfig.as_mut()
      && matches!(
        reconfig.reconfig_in_flight,
        Some(OwnRequest::IncomingReset { .. })
      )
      && reconfig.reconfigs.remove(&rsn).is_some()
    {
      reconfig.reconfig_in_flight = None;
      self.reconfig_in_progress = false;
      self.timers.stop(Timer::Reconfig);
    }
  }

  /// RFC 6525 5.2.4: the peer asks for an SSN/TSN reset.
  fn handle_tsn_reset_request(
    &mut self,
    rsn: u32,
    answer: &mut ReconfigAnswer,
  ) {
    // Both sides asked at once: each would stop sending and wait for the other.
    if self.tsn_reset_requested {
      answer.respond(rsn, ReconfigResult::ErrorRequestAlreadyInProgress);
      return;
    }
    if let Some(earlier) = self.deferred_tsn_reset
      && earlier != rsn
    {
      answer.respond(rsn, ReconfigResult::ErrorRequestAlreadyInProgress);
      return;
    }
    self.deferred_tsn_reset = Some(rsn);
    let performed = self.perform_deferred_tsn_reset();
    if performed.is_empty() {
      // G3 takes everything this side sent as acknowledged. Rather than give up DATA
      // the peer may not have, the reset waits until it is acknowledged; no new DATA
      // is sent meanwhile.
      answer.respond(rsn, ReconfigResult::InProgress);
    } else if let Some((_, chunk)) = self.reconfig.as_ref().and_then(|r| {
      r.completed_reconfig_requests
        .iter()
        .find(|(done, _)| *done == rsn)
    }) {
      answer.repeats.push(chunk.clone());
    }
  }

  /// Performs the peer's SSN/TSN reset that waited for this side's outstanding DATA, if
  /// there is one and nothing is outstanding now. Returns the packet with the response.
  pub(crate) fn perform_deferred_tsn_reset(&mut self) -> Vec<Packet> {
    let Some(rsn) = self.deferred_tsn_reset else {
      return vec![];
    };
    if !self.inflight_queue.is_empty() || self.pending_queue.is_mid_message() {
      return vec![];
    }
    self.deferred_tsn_reset = None;

    // G1: the TSN the peer sends next: the smallest TSN this side has not acknowledged,
    // plus 2^31, so that anything of the old numbering still on its way is behind it.
    let receiver_next_tsn =
      self.peer_last_tsn.wrapping_add(1).wrapping_add(1 << 31);
    // G2: this side goes on from the highest TSN it sent, plus 1.
    let sender_next_tsn = self.my_next_tsn;
    // G3: a SACK for everything sent. Nothing is outstanding.
    // G4: a FORWARD TSN, all streams, up to the Receiver's Next TSN minus 1.
    let prev_peer_last_tsn = self.peer_last_tsn;
    self.payload_queue = PayloadQueue::new();
    self.peer_last_tsn = receiver_next_tsn.wrapping_sub(1);
    let mut packets = vec![];
    let _ = self.reset_streams_reached_since(prev_peer_last_tsn, &mut packets);
    // G5.
    self.reset_all_sequence_numbers();
    // The DATA held for the requests the TSN reached was released as each was performed
    // (`reset_streams_reached_since`); the requests left did not change, and hold what
    // they held (perf-1: every stream holding DATA was looked at again here, with every
    // stored request, and none could release anything).

    let chunk = ChunkReconfig {
      param_a: Some(Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::SuccessPerformed,
        next_tsns: Some((sender_next_tsn, receiver_next_tsn)),
      })),
      param_b: None,
    };
    self.remember_answer(rsn, chunk.clone());
    self
      .events
      .push_back(Event::Reconfig(ReconfigEvent::AssociationReset {
        local_next_tsn: sender_next_tsn,
        remote_next_tsn: receiver_next_tsn,
      }));
    packets.push(self.create_packet(PacketChunks::single(chunk)));
    self.awake_write_loop();
    packets
  }

  /// RFC 6525 5.2.4 G5, 5.2.7 H5: the next expected and the outgoing Stream Sequence
  /// Numbers of every stream are 0. The ordered messages still queued are numbered again.
  ///
  /// Only the streams whose numbers or queue changed since the last time are visited
  /// (`numbering_dirty`: every other stream's numbers are 0 already and its queue holds no
  /// numbered state); of those, a stream is announced Readable, and reindexed, only when
  /// the reset changed what its queue holds (perf-1: every stream was visited, announced
  /// again when readable and checked again for parts, per SSN/TSN reset). If the
  /// threshold for parts moved, the streams readable in parts are checked again.
  fn reset_all_sequence_numbers(&mut self) {
    // A new map, not `clear` (which costs the capacity a peer once filled).
    if let Some(r) = self.recovery.as_mut() {
      r.skipped_on_absent_streams = FxHashMap::default();
    }
    let threshold_before = self.partial_delivery_threshold();
    let ids = std::mem::take(&mut self.numbering_dirty);
    for id in ids {
      work(1);
      if let Some(s) = self.streams.get_mut(&id) {
        let changes = s.reassembly_queue.reset_changes_held_data();
        let bytes_before = s.get_num_bytes_in_reassembly_queue();
        s.reassembly_queue.reset_sequence_numbers();
        s.reset_outgoing_numbers();
        if changes {
          if s.reassembly_queue.is_readable() {
            self
              .events
              .push_back(Event::Stream(StreamEvent::Readable { id }));
          }
          self.reindex_stream(id, bytes_before);
        }
      }
    }
    if self.partial_delivery_threshold() != threshold_before {
      self.recheck_part_readable();
    }
    // The messages still queued take the first numbers of their streams, and the streams
    // go on from there.
    for (id, next) in self.pending_queue.renumber() {
      if let Some(s) = self.streams.get_mut(&id) {
        self.numbering_dirty.insert(id);
        self.maybe_touched.insert(id);
        s.sequence_number = next.ssn;
        s.ordered_mid = next.ordered_mid;
        s.unordered_mid = next.unordered_mid;
        if let Some(reconfig) = self.reconfig.as_mut() {
          reconfig.every_stream.outgoing_numbered.insert(id);
        }
      }
    }
  }

  /// RFC 6525 5.2.5, 5.2.6: the peer adds outgoing streams, or asks this side to.
  fn handle_add_streams_request(
    &mut self,
    p: &ParamAddStreamsRequest,
    answer: &mut ReconfigAnswer,
  ) {
    let rsn = p.reconfig_request_sequence_number;
    let count = p.number_of_new_streams;
    if !p.incoming {
      // 5.2.6: the peer's Add Outgoing Streams Request is how it performs an Add
      // Incoming Streams Request of this side's, which is thereby answered.
      if let Some(reconfig) = self.reconfig.as_mut()
        && matches!(
          reconfig.reconfig_in_flight,
          Some(OwnRequest::AddIncomingStreams(_))
        )
      {
        reconfig.reconfigs.clear();
        reconfig.reconfig_in_flight = None;
        self.reconfig_in_progress = false;
        self.timers.stop(Timer::Reconfig);
      }
      // 5.2.5: the new inbound streams are added, each expecting SSN 0, unless that
      // passes the limit the application configured.
      let total = self.my_max_num_inbound_streams.checked_add(count);
      match total {
        Some(total) if total <= self.configured_inbound_streams => {
          if count == 0 {
            answer.respond(rsn, ReconfigResult::SuccessNop);
            return;
          }
          self.my_max_num_inbound_streams = total;
          self
            .events
            .push_back(Event::Reconfig(ReconfigEvent::StreamsAdded {
              inbound_streams: self.my_max_num_inbound_streams,
              outbound_streams: self.my_max_num_outbound_streams,
            }));
          answer.respond(rsn, ReconfigResult::SuccessPerformed);
        }
        _ => answer.respond(rsn, ReconfigResult::Denied),
      }
      return;
    }

    // 5.2.6: the peer wants more streams from this side: denied, or done with an Add
    // Outgoing Streams Request of this side's own.
    let total = self.my_max_num_outbound_streams.checked_add(count);
    let allowed =
      total.is_some_and(|total| total <= self.configured_outbound_streams);
    if !allowed || !self.peer_supports_reconfig {
      answer.respond(rsn, ReconfigResult::Denied);
    } else if count == 0 {
      answer.respond(rsn, ReconfigResult::SuccessNop);
    } else if self
      .queue_own_request(OwnRequest::AddOutgoingStreams(count))
      .is_ok()
    {
      answer.respond(rsn, ReconfigResult::SuccessPerformed);
    } else {
      answer.respond(rsn, ReconfigResult::Denied);
    }
  }

  /// RFC 6525 5.2.7: a Re-configuration Response.
  fn handle_reconfig_response(&mut self, p: &ParamReconfigResponse) {
    let rsn = p.reconfig_response_sequence_number;
    let Some(reconfig) = self.reconfig.as_mut() else {
      return;
    };
    // H1: a response for no request in flight is done with.
    if !reconfig.reconfigs.contains_key(&rsn) {
      return;
    }
    if p.result == ReconfigResult::InProgress {
      // H2: the timer starts again, and its next expiry is not counted as an error.
      self.restart_reconfig_timer = true;
      self.reconfig_in_progress = true;
      return;
    }
    reconfig.reconfigs.remove(&rsn);
    let request = reconfig.reconfig_in_flight.take();
    self.timers.stop(Timer::Reconfig);
    self.reconfig_in_progress = false;
    let Some(request) = request else {
      return;
    };
    let success = matches!(
      p.result,
      ReconfigResult::SuccessPerformed | ReconfigResult::SuccessNop
    );
    let denied = p.result == ReconfigResult::Denied;
    match request {
      OwnRequest::OutgoingReset { streams, .. } => {
        // H3, H4: on success the streams send from SSN 0; either way sequence
        // numbers are assigned again and the data that was queued goes out.
        self.finish_outgoing_reset(&streams, success);
        let streams = streams.into_iter().map(|(id, _)| id).collect();
        self.events.push_back(Event::Reconfig(if success {
          ReconfigEvent::OutgoingStreamsReset { streams }
        } else {
          ReconfigEvent::OutgoingStreamsResetFailed { streams, denied }
        }));
      }
      OwnRequest::IncomingReset { streams } => {
        // A peer that performs the request answers with an Outgoing SSN Reset
        // Request (5.2.2 E1); a response says it did not.
        self.events.push_back(Event::Reconfig(
          ReconfigEvent::IncomingStreamsResetNotPerformed { streams, denied },
        ));
      }
      OwnRequest::SsnTsnReset => {
        self.finish_tsn_reset(success.then_some(p.next_tsns).flatten(), denied)
      }
      OwnRequest::AddOutgoingStreams(count) => {
        if success {
          // H6: the streams exist from the positive response on.
          self.my_max_num_outbound_streams =
            self.my_max_num_outbound_streams.saturating_add(count);
          self
            .events
            .push_back(Event::Reconfig(ReconfigEvent::StreamsAdded {
              inbound_streams: self.my_max_num_inbound_streams,
              outbound_streams: self.my_max_num_outbound_streams,
            }));
        } else {
          self.events.push_back(Event::Reconfig(
            ReconfigEvent::AddStreamsFailed { denied },
          ));
        }
      }
      OwnRequest::AddIncomingStreams(_) => {
        if !success {
          self.events.push_back(Event::Reconfig(
            ReconfigEvent::AddStreamsFailed { denied },
          ));
        }
      }
    }
    self.awake_write_loop();
  }

  /// RFC 6525 5.2.7 H3, H4: the peer answered the reset of these outgoing streams.
  fn finish_outgoing_reset(
    &mut self,
    streams: &[(u16, Option<u64>)],
    success: bool,
  ) {
    if streams.is_empty() {
      self.finish_outgoing_reset_of_every_stream(success);
      return;
    }
    for (id, generation) in streams.iter().copied() {
      work(1);
      if self
        .streams
        .get(&id)
        .is_none_or(|s| generation != Some(s.generation))
      {
        // The stream that asked is gone; this one is another use of its number.
        continue;
      }
      self.finish_stream_reset(id, success);
    }
  }

  /// The reset of every outgoing stream was answered: each stream's pending reset is cleared,
  /// its numbers start over if the peer performed it, and the writes held for it are queued.
  /// Done for the streams it changes only (perf-1 follow-up, S4: every stream was visited for
  /// each answer, and a peer that asks for the reset of every stream and answers it at once
  /// can repeat both). The flags set as a whole (`all_streams_reset`) are cleared as a whole;
  /// a stream with a flag of its own or writes held is in `reset_flagged`, one whose numbers
  /// may be past 0 in `outgoing_numbered`; any other stream would be left as it is. The
  /// streams are visited in the order of their numbers (the writes held of several streams
  /// are queued in that order; it was the order of the stream map).
  fn finish_outgoing_reset_of_every_stream(&mut self, success: bool) {
    if let Some((generation, _)) = self.all_streams_reset {
      // No stream's flag is set by it from now on (`covered_by_all_streams_reset`); the
      // generation still says which streams it reset (`reset_started_under`).
      self.all_streams_reset = Some((generation, 0));
    }
    let ids = if let Some(reconfig) = self.reconfig.as_mut() {
      reconfig.every_stream.all_streams_pending = 0;
      let mut ids = std::mem::take(&mut reconfig.every_stream.reset_flagged);
      if success {
        ids.append(&mut std::mem::take(
          &mut reconfig.every_stream.outgoing_numbered,
        ));
      }
      ids
    } else {
      BTreeSet::new()
    };
    for id in ids {
      work(1);
      if self.streams.contains_key(&id) {
        self.finish_stream_reset(id, success);
      }
    }
  }

  /// RFC 6525 5.2.7 H3, H4 for stream `id`, whose reset was answered.
  fn finish_stream_reset(&mut self, id: StreamId, success: bool) {
    self.set_outgoing_reset_pending(id, false);
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if success {
      s.reset_outgoing_numbers();
      if let Some(reconfig) = self.reconfig.as_mut() {
        reconfig.every_stream.outgoing_numbered.remove(&id);
      }
    }
    let held = std::mem::take(&mut s.held_writes);
    if let Some(reconfig) = self.reconfig.as_mut() {
      reconfig.every_stream.reset_flagged.remove(&id);
    }
    // They are numbered as they leave the queue, from the numbers just reset (or
    // kept, when the peer did not perform the reset).
    for chunks in held {
      self.held_write_count = self.held_write_count.saturating_sub(1);
      self.pending_queue.push_message(chunks);
    }
  }

  /// RFC 6525 5.2.7 H5: the peer answered this side's SSN/TSN Reset Request. `next_tsns`
  /// is the Sender's Next TSN and the Receiver's Next TSN of a successful response.
  fn finish_tsn_reset(&mut self, next_tsns: Option<(u32, u32)>, denied: bool) {
    self.tsn_reset_requested = false;
    let mut held = self.held_reset_data.take_all();
    sort_by_tsn(&mut held);
    let release = |this: &mut Self, chunks: Vec<ChunkPayloadData>| {
      for d in chunks {
        this.reassembly_bytes =
          this.reassembly_bytes.saturating_sub(d.user_data.len());
        this.deliver_to_stream(&d);
      }
    };
    let Some((sender_next_tsn, receiver_next_tsn)) = next_tsns else {
      release(self, held);
      self.events.push_back(Event::Reconfig(
        ReconfigEvent::AssociationResetFailed { denied },
      ));
      return;
    };

    // What arrived while the request was in flight: the peer's DATA from before its
    // reset is delivered first, what it sent after belongs to the streams as reset.
    let (after, before): (Vec<_>, Vec<_>) = held
      .into_iter()
      .partition(|d| sna32gte(d.tsn, sender_next_tsn));
    release(self, before);

    // "new data MUST be sent from the Receiver's Next TSN, beginning with SSN 0 for all
    // outgoing streams".
    self.inflight_queue = PayloadQueue::for_sending();
    self.my_next_tsn = receiver_next_tsn;
    self.cumulative_tsn_ack_point = receiver_next_tsn.wrapping_sub(1);
    self.advanced_peer_tsn_ack_point = self.cumulative_tsn_ack_point;
    self.min_tsn2measure_rtt = receiver_next_tsn;
    if let Some(r) = self.recovery.as_mut() {
      r.fwd_tsn_stream_map.clear();
      r.i_fwd_tsn_stream_map.clear();
    }
    self.will_send_forward_tsn = false;
    self.forward_tsn_due_at = None;
    self.timers.stop(Timer::T3RTX);
    // "All incoming streams MUST be reset to 0 as the next expected SSN. The peer will
    // send DATA chunks starting with the Sender's Next TSN."
    let last_before = sender_next_tsn.wrapping_sub(1);
    if sna32lt(self.peer_last_tsn, last_before) {
      while let Some(front) = self.payload_queue.front() {
        if !sna32lte(front, last_before)
          || self.payload_queue.pop(front).is_none()
        {
          break;
        }
      }
      self.peer_last_tsn = last_before;
    }
    self.reset_all_sequence_numbers();
    release(self, after);

    self
      .events
      .push_back(Event::Reconfig(ReconfigEvent::AssociationReset {
        local_next_tsn: receiver_next_tsn,
        remote_next_tsn: sender_next_tsn,
      }));
  }
}
