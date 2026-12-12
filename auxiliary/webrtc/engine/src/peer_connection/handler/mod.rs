pub(crate) mod datachannel;
pub(crate) mod declared_cname;
pub(crate) mod demuxer;
pub(crate) mod dtls;
pub(crate) mod endpoint;
pub(crate) mod ice;
pub(crate) mod interceptor;
pub(crate) mod previous_association_path;
pub(crate) mod sctp;
pub(crate) mod sdes_send_policy;
pub(crate) mod srtp;
pub(crate) mod transport_set;

use std::collections::VecDeque;
use std::time::Instant;

use ::interceptor::Packet;
use log::debug;
use log::warn;
use shared::TaggedBytesMut;
use shared::error::Error;
use shared::error::flatten_errs;

use crate::peer_connection::RTCPeerConnection;
use crate::peer_connection::event::RTCEventInternal;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::event::RTCPeerConnectionIceEvent;
use crate::peer_connection::event::RTCTransportEventKind;
use crate::peer_connection::event::TaggedRTCEvent;
use crate::peer_connection::handler::datachannel::DataChannelHandler;
use crate::peer_connection::handler::datachannel::DataChannelHandlerContext;
use crate::peer_connection::handler::demuxer::DemuxerHandler;
use crate::peer_connection::handler::demuxer::DemuxerHandlerContext;
use crate::peer_connection::handler::dtls::DtlsHandler;
use crate::peer_connection::handler::endpoint::EndpointHandler;
use crate::peer_connection::handler::endpoint::EndpointHandlerContext;
use crate::peer_connection::handler::ice::IceHandler;
use crate::peer_connection::handler::interceptor::InterceptorHandler;
use crate::peer_connection::handler::interceptor::InterceptorHandlerContext;
use crate::peer_connection::handler::sctp::SctpHandler;
use crate::peer_connection::handler::sctp::SctpHandlerContext;
use crate::peer_connection::handler::srtp::SrtpHandler;
use crate::peer_connection::handler::transport_set::TransportId;
use crate::peer_connection::handler::transport_set::TransportSet;
use crate::peer_connection::message::RTCMessage;
use crate::peer_connection::message::TaggedRTCMessage;
use crate::peer_connection::message::internal::ApplicationMessage;
use crate::peer_connection::message::internal::DTLSMessage;
use crate::peer_connection::message::internal::DataChannelEvent;
use crate::peer_connection::message::internal::RTCMessageInternal;
use crate::peer_connection::message::internal::RTPMessage;
use crate::peer_connection::message::internal::TaggedRTCMessageInternal;
use crate::peer_connection::observability::CapturePoint;
use crate::peer_connection::state::peer_connection_state::RTCPeerConnectionState;
use crate::peer_connection::state::signaling_state::RTCSignalingState;
use crate::peer_connection::transport::RTCDtlsRole;
use crate::peer_connection::transport::RTCDtlsTransportState;
use crate::peer_connection::transport::dtls::SrtpRekeying;
use crate::peer_connection::transport::sctp::SctpPath;
use crate::peer_connection::transport::sctp::SctpRoute;
use crate::statistics::accumulator::RTCStatsAccumulator;

/// Helper macro that processes a list of handlers with code blocks
macro_rules! process_handler_list {
    (call_macro: process_handler!($self:expr, $handler:ident, $code:block), [$($getter:ident),+]) => {{
        $(
            {
                let mut $handler = $self.$getter();
                $code
            }
        )+
    }};
}

pub(crate) struct PipelineContext {
  // Handler contexts
  pub(crate) demuxer_handler_context: DemuxerHandlerContext,
  /// The ICE, DTLS and SRTP contexts, one set per transport.
  pub(crate) transports: TransportSet,
  pub(crate) sctp_handler_context: SctpHandlerContext,
  pub(crate) datachannel_handler_context: DataChannelHandlerContext,
  pub(crate) interceptor_handler_context: InterceptorHandlerContext,
  pub(crate) endpoint_handler_context: EndpointHandlerContext,

  // Pipeline
  /// Media (RTP/RTCP) ready for the application.
  ///
  /// Split from data-channel output deliberately. Back-pressure is applied by *not draining
  /// a queue* — that is what grows [`Self::data_read_outs`], bounds the SCTP drain,
  /// lowers `a_rwnd` and throttles the peer. While both kinds shared one queue, a caller
  /// applying that back-pressure necessarily stopped draining media too, so a slow
  /// data-channel consumer froze video on the same connection for as long as it stalled —
  /// video that arrives over SRTP and is subject to none of SCTP's flow control.
  pub(crate) media_read_outs: VecDeque<TaggedRTCMessage>,
  /// Data-channel messages ready for the application.
  ///
  /// Its length *is* the back-pressure signal the SCTP handler bounds against, so a caller
  /// that declines to drain it throttles the peer — and nothing else. No counter to keep in
  /// step with it: the queue is the count.
  pub(crate) data_read_outs: VecDeque<TaggedRTCMessage>,
  pub(crate) write_outs: VecDeque<TaggedBytesMut>,
  pub(crate) event_outs: VecDeque<RTCPeerConnectionEvent>,

  // Statistics accumulator
  pub(crate) stats: RTCStatsAccumulator,

  /// The `iceConnectionState` last announced: the aggregate over the transports (W3C
  /// 4.3.4), told when it changes.
  pub(crate) announced_ice_connection_state:
    crate::peer_connection::state::ice_connection_state::RTCIceConnectionState,

  /// The newest instant the pipeline has been given, through a datagram, a write or a timeout.
  ///
  /// `close()` takes no time of its own, and this crate reads no clock, so the `close_notify`
  /// it sends is stamped with this.
  pub(crate) now: Instant,

  /// The DTLS datagrams written lately that carry an SCTP packet larger than its
  /// association's path MTU with DATA in it: a fragment made before the path MTU was
  /// reduced, which SCTP does not cut again, so the IP layer has to (RFC 9260 section 6.9).
  /// Kept as a hash of the datagram, the newest [`FRAGMENTABLE_KEPT`] of them, for
  /// [`RTCPeerConnection::dont_fragment`](crate::peer_connection::RTCPeerConnection::dont_fragment).
  pub(crate) fragmentable_datagrams: VecDeque<u64>,

  /// The event log, plaintext capture and `tracing` span ([`crate::observability`]).
  pub(crate) observability: crate::observability::ObservabilityState,

  /// The queues a pass of the pipeline carries messages on, kept between passes (empty) so
  /// that a pass does not allocate them again.
  pub(crate) scratch: PipelineScratch,

  /// Set after connection / data-channel open and on connected idle wakes so
  /// `shrink_empty_queues()` runs once outbound transmits have fully drained.
  pub(crate) shrink_on_idle: bool,

  /// Most recent instant of application data/media read or write; used to avoid shrinking
  /// queues during active traffic while shrinking both peers promptly once idle.
  pub(crate) last_app_activity: Option<Instant>,
}

/// The queues of [`PipelineContext::scratch`]. Each is taken for a pass and given back empty;
/// a pass that runs inside another (it finds one taken) works with a new one.
#[derive(Default)]
pub(crate) struct PipelineScratch {
  /// The write pass's messages above SRTP.
  pub(crate) wouts: VecDeque<TaggedRTCMessageInternal>,
  /// The write pass's messages of each transport, SRTP and below.
  pub(crate) per_transport: Vec<VecDeque<TaggedRTCMessageInternal>>,
  /// The DTLS datagrams the write pass made of the data transport's SCTP packets.
  pub(crate) protected: VecDeque<TaggedRTCMessageInternal>,
  /// What DTLS made of one SCTP packet.
  pub(crate) written: Vec<TaggedRTCMessageInternal>,
  /// The read pass's messages.
  pub(crate) routs: VecDeque<TaggedRTCMessageInternal>,
  /// The datagrams `route_stream_writes` keeps for `poll_write`.
  pub(crate) kept_writes: VecDeque<TaggedBytesMut>,
  /// The event pass's events.
  pub(crate) eouts:
    VecDeque<crate::peer_connection::event::TaggedRTCEventInternal>,
}

/// How many [`PipelineContext::fragmentable_datagrams`] are remembered: more than one flush
/// of an association writes.
pub(crate) const FRAGMENTABLE_KEPT: usize = 1024;

impl PipelineContext {
  /// Restores any deduplicated certificate stats DER slices from transport 0's live chains.
  pub(crate) fn hydrate_certificate_ders(&mut self) {
    let Some(bundle) = self.transports.iter().next() else {
      return;
    };
    let dtls_transport = &bundle.dtls_handler_context.dtls_transport;
    let local_chain = dtls_transport
      .certificates
      .first()
      .map(|c| c.dtls_certificate.certificate.as_slice())
      .unwrap_or(&[]);
    let remote_chain = dtls_transport.remote_certificates.as_slice();
    for cert in self.stats.certificates.values_mut() {
      if cert.der.is_none()
        && let Some((is_remote, idx)) = cert.der_source
      {
        let raw = if is_remote {
          remote_chain.get(idx as usize).map(Vec::as_slice)
        } else {
          local_chain.get(idx as usize).map(AsRef::as_ref)
        };
        if let Some(bytes) = raw {
          cert.der = Some(std::sync::Arc::from(bytes));
          cert.der_source = None;
        }
      }
    }
  }

  pub(crate) fn observe(&mut self, now: Instant) {
    self.now = self.now.max(now);
  }

  /// The hash [`Self::fragmentable_datagrams`] keeps of a DTLS datagram.
  pub(crate) fn datagram_hash(dtls_datagram: &[u8]) -> u64 {
    use std::hash::Hash;
    use std::hash::Hasher;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dtls_datagram.hash(&mut hasher);
    hasher.finish()
  }

  /// Releases heap capacity retained by empty pipeline and handler queues after the
  /// connection handshake completes. Only shrinks queues that are currently empty, so active
  /// traffic paths are unaffected while idle connections avoid retaining ~30–50 KiB of unused
  /// `VecDeque<TaggedRTCMessageInternal>` handshake buffers.
  pub(crate) fn shrink_empty_queues(&mut self) {
    fn shrink_deque<T>(q: &mut VecDeque<T>) {
      if q.is_empty() && q.capacity() > 0 {
        *q = VecDeque::new();
      }
    }
    fn shrink_vec<T>(v: &mut Vec<T>) {
      if v.is_empty() && v.capacity() > 0 {
        *v = Vec::new();
      }
    }

    shrink_deque(&mut self.demuxer_handler_context.read_outs);
    shrink_deque(&mut self.demuxer_handler_context.write_outs);
    shrink_deque(&mut self.demuxer_handler_context.event_outs);

    for bundle in self.transports.iter_mut() {
      shrink_deque(&mut bundle.ice_handler_context.read_outs);
      shrink_deque(&mut bundle.ice_handler_context.write_outs);
      shrink_deque(&mut bundle.ice_handler_context.event_outs);
      bundle.ice_handler_context.ice_transport.agent.shrink_idle();

      shrink_deque(&mut bundle.dtls_handler_context.read_outs);
      shrink_deque(&mut bundle.dtls_handler_context.write_outs);
      shrink_deque(&mut bundle.dtls_handler_context.event_outs);
      shrink_vec(&mut bundle.dtls_handler_context.timeout_remotes);
      shrink_vec(&mut bundle.dtls_handler_context.events_scratch);
      shrink_vec(&mut bundle.dtls_handler_context.messages_scratch);
      if let Some(ep) = bundle
        .dtls_handler_context
        .dtls_transport
        .dtls_endpoint
        .as_mut()
      {
        ep.shrink_idle_peer_connection();
      }

      bundle.srtp_handler_context.shrink_idle();
    }

    // On single-transport connections, deduplicate certificate stats DER buffers against the
    // live local/remote chains already held by `DtlsTransport`, re-hydrating on `get_stats()`.
    if self.transports.len() == 1 {
      let dtls_transport =
        &self.transports.active().dtls_handler_context.dtls_transport;
      let local_chain = dtls_transport
        .certificates
        .first()
        .map(|c| c.dtls_certificate.certificate.as_slice())
        .unwrap_or(&[]);
      let remote_chain = dtls_transport.remote_certificates.as_slice();
      for cert in self.stats.certificates.values_mut() {
        let Some(der) = cert.der.as_deref() else {
          continue;
        };
        if let Some(idx) = local_chain.iter().position(|c| c.as_ref() == der)
          && let Ok(idx) = u16::try_from(idx)
        {
          cert.der = None;
          cert.der_source = Some((false, idx));
        } else if let Some(idx) =
          remote_chain.iter().position(|c| c.as_slice() == der)
          && let Ok(idx) = u16::try_from(idx)
        {
          cert.der = None;
          cert.der_source = Some((true, idx));
        }
      }
    }

    shrink_deque(&mut self.sctp_handler_context.read_outs);
    shrink_deque(&mut self.sctp_handler_context.write_outs);
    shrink_deque(&mut self.sctp_handler_context.event_outs);
    self.sctp_handler_context.shrink_idle();
    for assoc in self
      .sctp_handler_context
      .sctp_transport
      .sctp_associations
      .values_mut()
    {
      assoc.shrink_idle();
    }

    shrink_deque(&mut self.datachannel_handler_context.read_outs);
    shrink_deque(&mut self.datachannel_handler_context.pending_writes);
    shrink_deque(&mut self.datachannel_handler_context.write_outs);
    shrink_deque(&mut self.datachannel_handler_context.event_outs);

    shrink_deque(&mut self.interceptor_handler_context.read_outs);
    shrink_deque(&mut self.interceptor_handler_context.write_outs);
    shrink_deque(&mut self.interceptor_handler_context.event_outs);

    shrink_deque(&mut self.endpoint_handler_context.read_outs);
    shrink_deque(&mut self.endpoint_handler_context.write_outs);
    shrink_deque(&mut self.endpoint_handler_context.event_outs);

    shrink_deque(&mut self.media_read_outs);
    shrink_deque(&mut self.data_read_outs);
    shrink_deque(&mut self.write_outs);
    shrink_deque(&mut self.event_outs);

    shrink_deque(&mut self.scratch.wouts);
    for q in &mut self.scratch.per_transport {
      shrink_deque(q);
    }
    shrink_deque(&mut self.scratch.protected);
    shrink_vec(&mut self.scratch.written);
    shrink_deque(&mut self.scratch.routs);
    shrink_deque(&mut self.scratch.kept_writes);
    shrink_deque(&mut self.scratch.eouts);
  }

  /// Whether `packet`, an SCTP packet about to be protected by DTLS, is one SCTP sends
  /// larger than its association's path MTU allows, with a DATA or I-DATA chunk in it: a
  /// fragment made before a path MTU reduction (RFC 9260 section 6.9: "Once a user message
  /// is fragmented, it cannot be re-fragmented. Instead, if the PMTU has been reduced, then
  /// IP fragmentation MUST be used"). A probe of path MTU discovery (HEARTBEAT and PAD) is
  /// larger too, and is not one.
  pub(crate) fn is_pre_reduction_fragment(&self, packet: &[u8]) -> bool {
    let Some(path_mtu) = self
      .sctp_handler_context
      .sctp_transport
      .sctp_associations
      .values()
      .map(|association| association.path_mtu() as usize)
      .max()
    else {
      return false;
    };
    if packet.len() <= path_mtu {
      return false;
    }
    // The chunks after the 12-byte common header (RFC 9260 section 3): type, flags,
    // length, each padded to four bytes. DATA is 0, I-DATA 64 (RFC 8260).
    let mut at = 12;
    while at + 4 <= packet.len() {
      let kind = packet[at];
      let length =
        u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
      if kind == 0 || kind == 64 {
        return true;
      }
      if length < 4 {
        return false;
      }
      at += length.div_ceil(4) * 4;
    }
    false
  }
}

/// The longest a DTLS server waits for the client's SRTP re-keying offer before asking itself
/// (`SettingEngineBuilder::with_srtp_rekeying_dtls_client_first`): long enough for an offer
/// made at the same packet count to reach it over a usual signalling path, short against the
/// time a re-keying takes on a slow one.
pub(crate) const SRTP_REKEYING_SERVER_WAIT: std::time::Duration =
  std::time::Duration::from_millis(500);

/// A re-keying margin under this, at the lifetime warning, is logged: an offer and answer, ICE
/// checks and a DTLS handshake may not fit (seconds through TURN or with loss).
const SRTP_REKEYING_TIGHT_MARGIN: std::time::Duration =
  std::time::Duration::from_secs(2);

#[cfg(test)]
thread_local! {
    /// How many passes of the write pipeline this thread ran (`flush_writes`), for the test
    /// that a caller draining `poll_write` does not run one per datagram.
    pub(crate) static WRITE_PASSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Set by a test to have every pass run, due or not (`write_pass_due`, `read_pass_due`,
    /// `event_pass_due` say `true`), to check that one left out would have done nothing.
    pub(crate) static FORCE_PASSES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How many of those passes went over the handlers (the rest found nothing due:
    /// `write_pass_due`).
    pub(crate) static WRITE_PASSES_RUN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How many read passes with nothing handed in were left out (`read_pass_due`).
    pub(crate) static READ_PASSES_LEFT_OUT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How many event sweeps were left out (`event_pass_due`).
    pub(crate) static EVENT_PASSES_LEFT_OUT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
impl RTCPeerConnection {
  /*
   Pipeline Flow (Read Path):
   Raw Bytes -> Demuxer -> ICE -> DTLS -> SCTP -> DataChannel -> SRTP -> Interceptor -> Endpoint -> Application

   Pipeline Flow (Write Path):
   Application -> Endpoint -> Interceptor -> SRTP -> DataChannel -> SCTP -> DTLS -> ICE -> Demuxer -> Raw Bytes
  */

  /// An event leaves for the application. A local candidate's `OnIceCandidateEvent` is the
  /// application's to trickle: from here on the candidate counts as conveyed and the agent
  /// pairs it (RFC 8838 section 10).
  /// W3C webrtc-pc "Updating the Negotiation-Needed flag": the event is fired by a queued
  /// task, which checks again when it runs: "If connection.[[IsClosed]] is true, abort these
  /// steps", "If connection.[[SignalingState]] is not "stable", abort these steps", and "If
  /// the result of checking if negotiation is needed is false, clear the negotiation-needed
  /// flag ... and abort these steps". The engine queues the event when the flag is set; the
  /// application reading it is when the task runs. One whose reason went in between (a
  /// rollback brought the connection back to stable with a renewal still wanted, and the
  /// answer to the peer's colliding offer gave the renewal before the application looked) is
  /// not handed out: an offer made for it would be a needless exchange. The flag
  /// (`is_negotiation_ongoing`) is cleared when the check finds nothing to negotiate, and set
  /// again, with a new event, when the connection is next stable with something to.
  fn negotiation_needed_withdrawn(&self, evt: &RTCPeerConnectionEvent) -> bool {
    matches!(evt, RTCPeerConnectionEvent::OnNegotiationNeededEvent)
      && (!self.is_negotiation_ongoing
        || self.signaling_state != RTCSignalingState::Stable
        || self.peer_connection_state == RTCPeerConnectionState::Closed)
  }

  fn hand_out_event(
    &mut self,
    evt: RTCPeerConnectionEvent,
  ) -> RTCPeerConnectionEvent {
    self.observe_event(&evt);
    if let RTCPeerConnectionEvent::OnIceCandidateEvent(
      RTCPeerConnectionIceEvent {
        candidate: Some(candidate),
        ice_transport,
        ..
      },
    ) = &evt
    {
      // The candidate is of the transport the event names (each transport has its own
      // agent, RFC 9429 section 5.2.1), or else of the one whose ufrag it carries; the
      // transports share their ufrag unless `with_unique_transport_credentials`.
      let ufrag = candidate.username_fragment.clone();
      for bundle in self.pipeline_context.transports.iter_mut() {
        let ice = &mut bundle.ice_handler_context.ice_transport;
        let its = match ice_transport {
          Some(id) => *id == ice.id,
          None => ufrag
            .as_ref()
            .is_none_or(|u| *u == ice.agent.get_local_credentials().ufrag),
        };
        if its {
          ice.agent.local_candidate_conveyed(&candidate.id);
        }
      }
    }
    if matches!(
      &evt,
      RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
        RTCPeerConnectionState::Connected
      ) | RTCPeerConnectionEvent::OnDataChannel(
        crate::peer_connection::event::RTCDataChannelEvent::OnOpen(_)
          | crate::peer_connection::event::RTCDataChannelEvent::OnDataChannel(
            _
          )
      )
    ) {
      self.pipeline_context.shrink_on_idle = true;
      self.pipeline_context.shrink_empty_queues();
      self.evict_idle_descriptions();
    }
    evt
  }

  /// Drops the cached parsed SDP ASTs on stable, connected idle peer connections (~4.5 KiB
  /// live heap saved per peer). All internal readers re-parse transparently on demand via
  /// `RTCSessionDescription::parsed_cow` / `parsed_owned` / `ensure_parsed_mut`.
  pub(crate) fn evict_idle_descriptions(&mut self) {
    if self.signaling_state == RTCSignalingState::Stable
      && self.pending_local_description.is_none()
      && self.pending_remote_description.is_none()
    {
      if let Some(desc) = self.current_local_description.as_mut() {
        desc.evict_parsed();
      }
      if let Some(desc) = self.current_remote_description.as_mut() {
        desc.evict_parsed();
      }
    }
  }

  pub(crate) fn get_demuxer_handler(&mut self) -> DemuxerHandler<'_> {
    DemuxerHandler::new(
      &mut self.pipeline_context.demuxer_handler_context,
      &mut self.pipeline_context.stats,
    )
  }

  pub(crate) fn get_ice_handler(&mut self) -> IceHandler<'_> {
    IceHandler::new(
      &mut self
        .pipeline_context
        .transports
        .active_mut()
        .ice_handler_context,
      &mut self.pipeline_context.stats,
    )
  }

  pub(crate) fn get_dtls_handler(&mut self) -> DtlsHandler<'_> {
    DtlsHandler::new(
      &mut self
        .pipeline_context
        .transports
        .active_mut()
        .dtls_handler_context,
      &mut self.pipeline_context.stats,
    )
  }

  /// Next media (RTP/RTCP) message for the application, if any.
  ///
  /// Never affected by data-channel back-pressure. Media arrives over SRTP and is subject to
  /// none of SCTP's flow control, so a caller throttling a slow data-channel consumer must
  /// still be able to deliver video — draining this is how.
  ///
  /// Most callers should use [`poll_read`](sansio::Protocol::poll_read), which interleaves
  /// media and data-channel messages by the instant each was observed. Reach for this split
  /// pair only to drain one kind without the other.
  #[doc(hidden)]
  pub fn poll_media_read(&mut self) -> Option<TaggedRTCMessage> {
    self.pipeline_context.media_read_outs.pop_front()
  }

  /// Next data-channel message for the application, if any.
  ///
  /// **Declining to call this is how back-pressure is applied.** Undrained messages leave
  /// bytes in SCTP's reassembly queue, which lowers the receiver-window credit advertised in
  /// every SACK, which tells the peer to slow down. Stop calling it while the application is
  /// behind, resume when it catches up.
  ///
  /// Most callers should use [`poll_read`](sansio::Protocol::poll_read), which interleaves
  /// media and data-channel messages by the instant each was observed; declining to call
  /// *that* applies the same back-pressure. Reach for this split pair only to drain one kind
  /// without the other.
  #[doc(hidden)]
  pub fn poll_data_read(&mut self) -> Option<TaggedRTCMessage> {
    self.pipeline_context.data_read_outs.pop_front()
  }

  pub(crate) fn get_sctp_handler(&mut self) -> SctpHandler<'_> {
    // The SCTP handler bounds how much it pulls out of the reassembly queues against what
    // the application has not yet consumed. That backlog lives here, not in the handler's
    // own `read_outs` — the pipeline empties that within a single `handle_read` — and it
    // is data-channel output only, so unrelated media cannot throttle SCTP.
    let downstream_backlog = self.pipeline_context.data_read_outs.len();
    // The path under SCTP is looked at again only when ICE selected a pair or a DTLS
    // handshake completed since it was last looked at: a comparison, not work, per call.
    let selected_pair_changes = self
      .pipeline_context
      .transports
      .data_transport()
      .ice_handler_context
      .selected_pair_changes;
    let path = self
      .pipeline_context
      .sctp_handler_context
      .take_path_refresh(selected_pair_changes)
      .then(|| self.sctp_path());
    let mut handler = SctpHandler::new(
      &mut self.pipeline_context.sctp_handler_context,
      downstream_backlog,
    );
    if let Some(path) = path {
      handler.apply_path(path);
    }
    handler
  }

  /// What lies under the SCTP association: the selected candidate pair (its address
  /// family, its transport, whether this side's candidate is relayed) and what the DTLS
  /// version and cipher suite add to a record, with the pair's route, which tells one path
  /// from another. `None` while no pair is selected.
  fn sctp_path(&self) -> Option<(SctpPath, SctpRoute)> {
    let data = self.pipeline_context.transports.data_transport();
    let (local, remote) = data
      .ice_handler_context
      .ice_transport
      .agent
      .get_selected_candidate_pair()?;
    // The record overhead of the version and suite negotiated (a DTLS 1.3 record is
    // smaller than a DTLS 1.2 one).
    let dtls_record_overhead = data
      .dtls_handler_context
      .dtls_transport
      .dtls_endpoint
      .as_ref()
      .and_then(|endpoint| {
        endpoint.record_overhead(shared::TransportContext::default().peer_addr)
      })
      .unwrap_or(SctpPath::DEFAULT_DTLS_RECORD_OVERHEAD);
    let tcp = local.network_type().is_tcp();
    Some((
      SctpPath {
        ipv6: remote.addr().is_ipv6(),
        tcp,
        relayed: local.candidate_type()
          == ::ice::candidate::CandidateType::Relay,
        dtls_record_overhead,
      },
      SctpRoute {
        local: local.base_addr(),
        remote: remote.addr(),
        tcp,
      },
    ))
  }

  pub(crate) fn get_datachannel_handler(&mut self) -> DataChannelHandler<'_> {
    // Read the Copy values before `&mut self.data_channels` borrows self mutably. The
    // handler needs the DTLS role to give stream ids the parity RFC 8832 §6 requires, and
    // the negotiated stream count to bound them.
    let dtls_role = self
      .pipeline_context
      .transports
      .data_transport()
      .dtls_handler_context
      .dtls_transport
      .role();
    let max_channels = self.sctp_transport().max_channels();
    DataChannelHandler::new(
      &mut self.pipeline_context.datachannel_handler_context,
      &mut self.data_channels,
      &mut self.pipeline_context.stats,
      self.setting_engine.data_channel.dcep_handshake_timeout,
      dtls_role,
      max_channels,
    )
    .with_open_on_open_sent(self.setting_engine.data_channel_send_before_ack)
  }

  pub(crate) fn get_srtp_handler(&mut self) -> SrtpHandler<'_> {
    SrtpHandler::new(
      &mut self
        .pipeline_context
        .transports
        .active_mut()
        .srtp_handler_context,
    )
  }

  pub(crate) fn get_interceptor_handler(&mut self) -> InterceptorHandler<'_> {
    let transports = &self.pipeline_context.transports;
    let rtp_session = (transports.len() > 1).then(|| transports.active_id().0);
    InterceptorHandler::new(
      &mut self.pipeline_context.interceptor_handler_context,
      &mut self.rtp_transceivers,
      &self.media_engine,
      &mut self.interceptor,
      &mut self.pipeline_context.stats,
      rtp_session,
    )
  }

  pub(crate) fn get_endpoint_handler(&mut self) -> EndpointHandler<'_> {
    EndpointHandler::new(
      &mut self.pipeline_context.endpoint_handler_context,
      &mut self.rtp_transceivers,
      &mut self.pipeline_context.stats,
    )
  }

  /// Runs every handler's pending writes down the pipeline into `write_outs`, where
  /// [`poll_write`](sansio::Protocol::poll_write) hands them out.
  /// Queues a data channel's close behind the messages the application has already sent on
  /// it: they enter the pipeline at the endpoint too, and a close that went straight to the
  /// channel reset its SCTP stream ahead of them (RFC 8831 section 6.7: the reset follows the
  /// data), so the peer received none of it.
  pub(crate) fn write_data_channel_close(
    &mut self,
    data_channel_id: crate::data_channel::RTCDataChannelId,
  ) -> Result<(), Error> {
    let now = self.pipeline_context.now;
    self
      .pipeline_context
      .datachannel_handler_context
      .pending_writes
      .push_back(TaggedRTCMessageInternal {
        now,
        transport: Default::default(),
        message: RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
          ApplicationMessage {
            data_channel_id,
            data_channel_event: DataChannelEvent::Close,
          },
        )),
      });
    Ok(())
  }

  #[inline]
  fn apply_sctp_buffer_releases(&mut self) {
    let releases =
      &mut self.pipeline_context.sctp_handler_context.buffer_releases;
    if releases.is_empty() {
      return;
    }
    for (stream_id, n_bytes) in releases.drain(..) {
      if let Some(dc) = self.data_channels.get_by_stream_mut(&stream_id) {
        dc.outstanding_bytes = dc.outstanding_bytes.saturating_sub(n_bytes);
      }
    }
  }

  pub(crate) fn flush_writes(&mut self) {
    use sansio::Protocol;
    #[cfg(test)]
    WRITE_PASSES.with(|passes| passes.set(passes.get() + 1));
    // Nothing any handler would hand on or change: the pass is left out (every
    // `poll_write` that finds the queue empty asks for one).
    if !self.write_pass_due() {
      return;
    }
    #[cfg(test)]
    WRITE_PASSES_RUN.with(|passes| passes.set(passes.get() + 1));

    #[cfg(test)]
    let force = FORCE_PASSES.with(|force| force.get());
    #[cfg(not(test))]
    let force = false;

    let single_transport = self.pipeline_context.transports.len() == 1;
    let ids = if single_transport {
      None
    } else {
      Some(self.pipeline_context.transports.ids())
    };
    let data = self.pipeline_context.transports.data_transport_id();
    let mut per_transport = if single_transport {
      Vec::new()
    } else {
      let mut pt =
        std::mem::take(&mut self.pipeline_context.scratch.per_transport);
      pt.resize_with(ids.as_ref().unwrap().len(), VecDeque::new);
      pt
    };
    let mut single_wouts = if single_transport {
      std::mem::take(&mut self.pipeline_context.scratch.wouts)
    } else {
      VecDeque::new()
    };

    // The stages above SRTP are the connection's media path: run them only when there is
    // media/RTCP work, so pure data-channel writes bypass Endpoint, Interceptor, and SRTP.
    let media_above_srtp_due = force
      || !self
        .pipeline_context
        .endpoint_handler_context
        .write_outs
        .is_empty()
      || !self
        .pipeline_context
        .interceptor_handler_context
        .write_outs
        .is_empty()
      || (self
        .pipeline_context
        .interceptor_handler_context
        .is_dtls_handshake_complete
        && !self.interceptor.write_quiescent())
      || self
        .pipeline_context
        .interceptor_handler_context
        .cold
        .as_ref()
        .is_some_and(|c| !c.rtcp_leaving.is_empty());

    if media_above_srtp_due {
      // EndpointHandler::handle_write is a pure pass-through into `write_outs`: drain
      // directly into InterceptorHandler without an intermediate VecDeque round-trip.
      let mut endpoint_wouts = std::mem::take(
        &mut self.pipeline_context.endpoint_handler_context.write_outs,
      );
      let mut intermediate_wouts = if single_transport {
        std::mem::take(&mut single_wouts)
      } else {
        std::mem::take(&mut self.pipeline_context.scratch.wouts)
      };
      {
        let mut handler = self.get_interceptor_handler();
        while let Some(msg) = endpoint_wouts.pop_front() {
          if let Err(err) = handler.handle_write(msg) {
            warn!("{}.handle_write got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_write() {
          intermediate_wouts.push_back(msg);
        }
      }
      if self
        .pipeline_context
        .endpoint_handler_context
        .write_outs
        .is_empty()
      {
        self.pipeline_context.endpoint_handler_context.write_outs =
          endpoint_wouts;
      }

      if single_transport {
        let id = self.pipeline_context.transports.default_id();
        let has_fec = self
          .pipeline_context
          .interceptor_handler_context
          .cold
          .as_ref()
          .is_some_and(|c| {
            c.fec_session_map.is_some()
              && c.fec_session_transports.contains_key(&id.0)
          });
        let rtcp_allowed = self
          .pipeline_context
          .interceptor_handler_context
          .cold
          .as_ref()
          .is_some_and(|c| {
            c.rtcp_joined.contains(&id.0) || c.rtcp_leaving.contains(&id.0)
          });
        if !has_fec && rtcp_allowed {
          // Common bundled steady state: normalize any SessionRtcp in-place and hand
          // `intermediate_wouts` directly to SRTP without copying to `per_transport`.
          for msg in &mut intermediate_wouts {
            if let RTCMessageInternal::Rtp(RTPMessage::SessionRtcp(
              _,
              packets,
            )) = &mut msg.message
            {
              let packets = std::mem::take(packets);
              msg.message = RTCMessageInternal::Rtp(RTPMessage::Packet(
                Packet::Rtcp(packets),
              ));
            }
          }
          single_wouts = intermediate_wouts;
        } else {
          while let Some(mut msg) = intermediate_wouts.pop_front() {
            if let RTCMessageInternal::Rtp(RTPMessage::SessionRtcp(
              _,
              packets,
            )) = msg.message
            {
              msg.message = RTCMessageInternal::Rtp(RTPMessage::Packet(
                Packet::Rtcp(packets),
              ));
            }
            if matches!(
              &msg.message,
              RTCMessageInternal::Rtp(
                RTPMessage::Packet(Packet::Rtcp(_)) | RTPMessage::RawRtcp(_)
              )
            ) && !rtcp_allowed
            {
              debug!("RTCP for a transport without an RTP session dropped");
              continue;
            }
            if has_fec
              && let Some(map) = self
                .pipeline_context
                .interceptor_handler_context
                .cold
                .as_ref()
                .and_then(|c| c.fec_session_map)
            {
              match &mut msg.message {
                RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
                  packet,
                ))) => {
                  map.map_rtp(packet);
                }
                RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(
                  packets,
                ))) => {
                  let mapped = map.map_rtcp(packets);
                  if mapped.is_empty() {
                    continue;
                  }
                  *packets = mapped;
                }
                RTCMessageInternal::Rtp(RTPMessage::RawRtcp(raw)) => {
                  if let Ok(packets) =
                    rtcp::packet::unmarshal_lenient(&mut &raw[..])
                  {
                    let mapped = map.map_rtcp(&packets);
                    if mapped.is_empty() {
                      continue;
                    }
                    msg.message = RTCMessageInternal::Rtp(RTPMessage::Packet(
                      Packet::Rtcp(mapped),
                    ));
                  }
                }
                _ => {}
              }
            }
            single_wouts.push_back(msg);
          }
          self.pipeline_context.scratch.wouts = intermediate_wouts;
        }
      } else {
        let ids_ref = ids.as_ref().unwrap();
        // SRTP and below are each transport's: a packet goes down the transport of the m=
        // section its SSRC belongs to, data channel messages down the one SCTP runs over
        // (RFC 9143 section 9; RFC 9429 section 5.2.1: a transport per unbundled section).
        while let Some(mut msg) = intermediate_wouts.pop_front() {
          // RTCP an RTP session's instance wrote goes down that session's transport.
          let mut named = None;
          if let RTCMessageInternal::Rtp(RTPMessage::SessionRtcp(
            session,
            packets,
          )) = msg.message
          {
            named = ids_ref.iter().copied().find(|id| id.0 == session);
            msg.message = RTCMessageInternal::Rtp(RTPMessage::Packet(
              Packet::Rtcp(packets),
            ));
          }
          let id = named
            .or_else(|| self.transport_of_write(&msg))
            .unwrap_or(data);
          // RFC 3550 section 6, RFC 8834 section 4.1: RTCP belongs to an RTP session, and a
          // transport without a negotiated RTP m= section (and SRTP keys) has none. Whatever
          // RTCP is written for it (an RTCP session the application built that joins by
          // itself) does not leave.
          if matches!(
            &msg.message,
            RTCMessageInternal::Rtp(
              RTPMessage::Packet(Packet::Rtcp(_)) | RTPMessage::RawRtcp(_)
            )
          ) && !self
            .pipeline_context
            .interceptor_handler_context
            .cold
            .as_ref()
            .is_some_and(|c| {
              c.rtcp_joined.contains(&id.0) || c.rtcp_leaving.contains(&id.0)
            })
          {
            debug!("RTCP for a transport without an RTP session dropped");
            continue;
          }
          // A FEC session's transport (RFC 5109 section 14.1): the chain's SSRCs become the
          // wire's, where the FEC stream has the SSRC of the media stream it protects
          // (section 7.2), in RTP and in the session's RTCP.
          if let Some(cold) = self
            .pipeline_context
            .interceptor_handler_context
            .cold
            .as_ref()
            && let Some(map) = cold.fec_session_map
            && cold.fec_session_transports.contains_key(&id.0)
          {
            match &mut msg.message {
              RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
                packet,
              ))) => {
                map.map_rtp(packet);
              }
              RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(
                packets,
              ))) => {
                let mapped = map.map_rtcp(packets);
                if mapped.is_empty() {
                  continue;
                }
                *packets = mapped;
              }
              RTCMessageInternal::Rtp(RTPMessage::RawRtcp(raw)) => {
                if let Ok(packets) =
                  rtcp::packet::unmarshal_lenient(&mut &raw[..])
                {
                  let mapped = map.map_rtcp(&packets);
                  if mapped.is_empty() {
                    continue;
                  }
                  msg.message = RTCMessageInternal::Rtp(RTPMessage::Packet(
                    Packet::Rtcp(mapped),
                  ));
                }
              }
              _ => {}
            }
          }
          let index = ids_ref.iter().position(|t| *t == id).unwrap_or(0);
          per_transport[index].push_back(msg);
        }
        self.pipeline_context.scratch.wouts = intermediate_wouts;
      }
      // What a session that left had to say (its BYE) has been handed on.
      if let Some(cold) = self
        .pipeline_context
        .interceptor_handler_context
        .cold
        .as_mut()
      {
        cold.rtcp_leaving.clear();
      }
    }

    let transport_count = if single_transport {
      1
    } else {
      ids.as_ref().unwrap().len()
    };
    #[allow(clippy::needless_range_loop)]
    for index in 0..transport_count {
      let id = if single_transport {
        self.pipeline_context.transports.default_id()
      } else {
        ids.as_ref().unwrap()[index]
      };
      let mut wouts = if single_transport {
        std::mem::take(&mut single_wouts)
      } else {
        std::mem::take(&mut per_transport[index])
      };
      let previous = self.pipeline_context.transports.active_id();
      if !single_transport {
        self.pipeline_context.activate_transport(id);
      }

      let srtp_write_outs_empty = self
        .pipeline_context
        .transports
        .active()
        .srtp_handler_context
        .write_outs_is_empty();
      let dc_due = if id == data {
        force
          || !self
            .pipeline_context
            .datachannel_handler_context
            .pending_writes
            .is_empty()
          || !self
            .pipeline_context
            .datachannel_handler_context
            .write_outs
            .is_empty()
          || (!self.data_channels.is_empty()
            && self.data_channels.values().any(|channel| {
              channel
                .data_channel
                .as_ref()
                .is_some_and(|channel| channel.has_pending_write())
            }))
      } else {
        false
      };
      let sctp_due = if id == data {
        dc_due
          || self
            .pipeline_context
            .sctp_handler_context
            .write_due(self.data_selected_pair_changes())
      } else {
        false
      };
      let dtls_due = sctp_due
        || self
          .pipeline_context
          .transports
          .active()
          .dtls_handler_context
          .write_due();
      let ice_has_queued = {
        let ice = &self
          .pipeline_context
          .transports
          .active()
          .ice_handler_context;
        !ice.write_outs.is_empty() || ice.ice_transport.agent.may_have_write()
      };
      let demuxer_has_queued = !self
        .pipeline_context
        .demuxer_handler_context
        .write_outs
        .is_empty();

      if single_transport
        && !force
        && !wouts.is_empty()
        && srtp_write_outs_empty
        && !dtls_due
        && !ice_has_queued
        && !demuxer_has_queued
        && self.pipeline_context.observability.capture.is_none()
      {
        // Fused SRTP -> ICE -> Demuxer -> pipeline write_outs fast path for steady-state
        // bundled RTP/RTCP writes: zero intermediate VecDeque push/pops.
        while let Some(msg) = wouts.pop_front() {
          let protected =
            match self.get_srtp_handler().protect_write_direct(msg) {
              Ok(Some(m)) => m,
              Ok(None) => continue,
              Err(err) => {
                warn!("SrtpHandler.handle_write got error: {err}");
                continue;
              }
            };
          let stamped = match self.get_ice_handler().write_direct(protected) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(err) => {
              warn!("IceHandler.handle_write got error: {err}");
              continue;
            }
          };
          if let Some(raw) =
            self.get_demuxer_handler().unwrap_write_direct(stamped)
          {
            let out = if raw.transport.transport_protocol
              == shared::TransportProtocol::TCP
              && self.streams.inner.is_some()
            {
              self.take_tcp_write(id, raw)
            } else {
              Some(raw)
            };
            if let Some(out) = out {
              self.pipeline_context.write_outs.push_back(out);
            }
          }
        }
        if single_transport {
          single_wouts = wouts;
        }
        continue;
      }

      let srtp_due = force || !wouts.is_empty() || !srtp_write_outs_empty;
      if srtp_due {
        // Plaintext capture (off by default): RTP and RTCP before SRTP encrypts them.
        self.capture_outbound(id, CapturePoint::Srtp, &wouts);
        let mut handler = self.get_srtp_handler();
        while let Some(msg) = wouts.pop_front() {
          if let Err(err) = handler.handle_write(msg) {
            warn!("{}.handle_write got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_write() {
          wouts.push_back(msg);
        }
      }

      if id == data {
        if dtls_due {
          let mut dc_wouts = std::mem::take(
            &mut self
              .pipeline_context
              .datachannel_handler_context
              .pending_writes,
          );
          if dc_due {
            let mut handler = self.get_datachannel_handler();
            while let Some(msg) = dc_wouts.pop_front() {
              if let Err(err) = handler.handle_write(msg) {
                warn!("{}.handle_write got error: {}", handler.name(), err);
              }
            }
            while let Some(msg) = handler.poll_write() {
              dc_wouts.push_back(msg);
            }
          }
          if sctp_due {
            let mut handler = self.get_sctp_handler();
            while let Some(msg) = dc_wouts.pop_front() {
              if let Err(err) = handler.handle_write(msg) {
                warn!("{}.handle_write got error: {}", handler.name(), err);
              }
            }
            while let Some(msg) = handler.poll_write() {
              dc_wouts.push_back(msg);
            }
            self.apply_sctp_buffer_releases();
          }
          // Plaintext capture (off by default): SCTP packets before DTLS encrypts them.
          self.capture_outbound(id, CapturePoint::Dtls, &dc_wouts);
          // One SCTP packet at a time through DTLS, so that the datagram carrying a
          // fragment made before a path MTU reduction is known: it goes without DF
          // (`RTCPeerConnection::dont_fragment`).
          // What the DTLS handler holds already (handshake flights, alerts, timer-driven
          // retransmissions) leaves first. Only queued records are taken here and
          // between the packets: the full `poll_write`, which also queues a requested
          // close_notify, runs after the last SCTP packet, so that the alert follows the
          // data written before the close (and the association it closes is still there
          // to protect that data).
          let mut protected =
            std::mem::take(&mut self.pipeline_context.scratch.protected);
          let mut written =
            std::mem::take(&mut self.pipeline_context.scratch.written);
          {
            let mut handler = self.get_dtls_handler();
            while let Some(out) = handler.take_queued_write() {
              protected.push_back(out);
            }
          }
          while let Some(msg) = dc_wouts.pop_front() {
            let fragment = match &msg.message {
              RTCMessageInternal::Dtls(DTLSMessage::Raw(packet)) => self
                .pipeline_context
                .is_pre_reduction_fragment(packet)
                .then_some(packet.len()),
              RTCMessageInternal::Dtls(DTLSMessage::RawBytes(packet)) => self
                .pipeline_context
                .is_pre_reduction_fragment(packet)
                .then_some(packet.len()),
              _ => None,
            };
            let mut handler = self.get_dtls_handler();
            if let Err(err) = handler.handle_write(msg) {
              warn!("{}.handle_write got error: {}", handler.name(), err);
            }
            while let Some(out) = handler.take_queued_write() {
              written.push(out);
            }
            for out in written.drain(..) {
              if let (
                Some(size),
                RTCMessageInternal::Dtls(DTLSMessage::Raw(datagram)),
              ) = (fragment, &out.message)
                && datagram.len() > size
              {
                let kept = &mut self.pipeline_context.fragmentable_datagrams;
                if kept.len() >= FRAGMENTABLE_KEPT {
                  kept.pop_front();
                }
                kept.push_back(PipelineContext::datagram_hash(datagram));
              }
              protected.push_back(out);
            }
          }
          // Then what `poll_write` adds: a handshake to start, a close_notify.
          {
            let mut handler = self.get_dtls_handler();
            while let Some(out) = handler.poll_write() {
              protected.push_back(out);
            }
          }
          self.pipeline_context.scratch.written = written;
          if wouts.is_empty() {
            std::mem::swap(&mut wouts, &mut protected);
          } else {
            wouts.extend(protected.drain(..));
          }
          self.pipeline_context.scratch.protected = protected;
          if self
            .pipeline_context
            .datachannel_handler_context
            .pending_writes
            .is_empty()
          {
            self
              .pipeline_context
              .datachannel_handler_context
              .pending_writes = dc_wouts;
          }
        }
      } else if force
        || self
          .pipeline_context
          .transports
          .active()
          .dtls_handler_context
          .write_due()
      {
        let mut handler = self.get_dtls_handler();
        while let Some(msg) = wouts.pop_front() {
          if let Err(err) = handler.handle_write(msg) {
            warn!("{}.handle_write got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_write() {
          wouts.push_back(msg);
        }
      }

      let ice_has_queued = {
        let ice = &self
          .pipeline_context
          .transports
          .active()
          .ice_handler_context;
        !ice.write_outs.is_empty() || ice.ice_transport.agent.may_have_write()
      };
      let demuxer_has_queued = !self
        .pipeline_context
        .demuxer_handler_context
        .write_outs
        .is_empty();

      if !force && !ice_has_queued && !demuxer_has_queued {
        // Direct ICE + Demuxer tail: bypass 4 VecDeque push/pops per outbound packet.
        while let Some(msg) = wouts.pop_front() {
          let stamped = match self.get_ice_handler().write_direct(msg) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(err) => {
              warn!("IceHandler.handle_write got error: {err}");
              continue;
            }
          };
          if let Some(raw) =
            self.get_demuxer_handler().unwrap_write_direct(stamped)
          {
            if !single_transport {
              self
                .pipeline_context
                .transports
                .learn_path(id, &raw.transport);
            }
            let out = if raw.transport.transport_protocol
              == shared::TransportProtocol::TCP
              && self.streams.inner.is_some()
            {
              self.take_tcp_write(id, raw)
            } else {
              Some(raw)
            };
            if let Some(out) = out {
              self.pipeline_context.write_outs.push_back(out);
            }
          }
        }
      } else if !force
        && wouts.is_empty()
        && ice_has_queued
        && !demuxer_has_queued
      {
        // Direct ICE-only write tail (e.g. STUN consent checks/responses): bypass
        // `wouts` and `demuxer.write_outs` allocations completely.
        while let Some(msg) = self.get_ice_handler().poll_write() {
          if let Some(raw) = self.get_demuxer_handler().unwrap_write_direct(msg)
          {
            if !single_transport {
              self
                .pipeline_context
                .transports
                .learn_path(id, &raw.transport);
            }
            let out = if raw.transport.transport_protocol
              == shared::TransportProtocol::TCP
              && self.streams.inner.is_some()
            {
              self.take_tcp_write(id, raw)
            } else {
              Some(raw)
            };
            if let Some(out) = out {
              self.pipeline_context.write_outs.push_back(out);
            }
          }
        }
      } else {
        let ice_due = force || !wouts.is_empty() || ice_has_queued;
        if ice_due {
          let mut handler = self.get_ice_handler();
          while let Some(msg) = wouts.pop_front() {
            if let Err(err) = handler.handle_write(msg) {
              warn!("{}.handle_write got error: {}", handler.name(), err);
            }
          }
          while let Some(msg) = handler.poll_write() {
            wouts.push_back(msg);
          }
        }

        let demuxer_due = force || !wouts.is_empty() || demuxer_has_queued;
        if demuxer_due {
          let mut handler = self.get_demuxer_handler();
          while let Some(msg) = wouts.pop_front() {
            if let Err(err) = handler.handle_write(msg) {
              warn!("{}.handle_write got error: {}", handler.name(), err);
            }
          }
          while let Some(msg) = handler.poll_write() {
            wouts.push_back(msg);
          }
        }

        // Final poll write out to pipeline's write out; what leaves from one of the
        // engine's ICE-TCP candidates goes onto that transport's connection instead.
        while let Some(msg) = wouts.pop_front() {
          // What this transport sends on a local address others share is how the
          // answers on that 5-tuple find it (`TransportSet::route`, rule 2).
          if !single_transport {
            self
              .pipeline_context
              .transports
              .learn_path(id, &msg.transport);
          }
          if let RTCMessageInternal::Raw(message) = msg.message
            && let Some(out) = self.take_tcp_write(
              id,
              TaggedBytesMut {
                now: msg.now,
                transport: msg.transport,
                message,
              },
            )
          {
            self.pipeline_context.write_outs.push_back(out);
          }
        }
      }

      if !single_transport {
        self.pipeline_context.activate_transport(previous);
        per_transport[index] = wouts;
      } else {
        single_wouts = wouts;
      }
    }
    if single_transport {
      if self.pipeline_context.scratch.wouts.is_empty() {
        self.pipeline_context.scratch.wouts = single_wouts;
      }
    } else {
      self.pipeline_context.scratch.per_transport = per_transport;
    }
  }

  /// The transport an RTP or RTCP packet on its way to SRTP goes down: that of the m=
  /// section of its SSRC (the sender's or receiver's whose stream it is, or that an RTCP
  /// packet reports on). `None` for anything else, and for an SSRC no section has.
  fn transport_of_write(
    &self,
    msg: &TaggedRTCMessageInternal,
  ) -> Option<TransportId> {
    let ssrcs: Vec<u32> = match &msg.message {
      RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(packet))) => {
        vec![packet.header.ssrc]
      }
      RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(packets))) => {
        packets
          .iter()
          .flat_map(|packet| packet.destination_ssrc())
          .collect()
      }
      RTCMessageInternal::Rtp(RTPMessage::RawRtcp(raw)) => {
        let mut found = None;
        ::interceptor::rtcp_wire::for_each_subpacket(raw, |sub| {
          if found.is_some() {
            return;
          }
          if matches!(
            sub.pt,
            ::interceptor::rtcp_wire::PT_SR | ::interceptor::rtcp_wire::PT_RR
          ) {
            ::interceptor::rtcp_wire::for_each_report_block(sub, |rb| {
              if found.is_none() {
                found = self.transport_of_ssrc(rb.ssrc);
              }
            });
          }
        });
        return found;
      }
      _ => return None,
    };
    ssrcs
      .into_iter()
      .find_map(|ssrc| self.transport_of_ssrc(ssrc))
  }

  /// The transport of the m= section whose sender or receiver has `ssrc` (its media, RTX or
  /// FEC stream).
  pub(crate) fn transport_of_ssrc(&self, ssrc: u32) -> Option<TransportId> {
    let has =
      |coding: &crate::rtp_transceiver::rtp_sender::RTCRtpCodingParameters| {
        coding.ssrc == Some(ssrc)
          || coding.rtx.as_ref().is_some_and(|rtx| rtx.ssrc == ssrc)
          || coding.fec.as_ref().is_some_and(|fec| fec.ssrc == ssrc)
      };
    self
      .rtp_transceivers
      .iter()
      .find_map(|transceiver| {
        let mid = transceiver.mid().as_ref()?;
        let sends = transceiver.sender().as_ref().is_some_and(|sender| {
          sender
            .send_encodings()
            .iter()
            .any(|encoding| has(&encoding.rtp_coding_parameters))
        });
        let receives =
          transceiver.receiver().as_ref().is_some_and(|receiver| {
            receiver.get_coding_parameters().iter().any(&has)
          });
        (sends || receives)
          .then(|| self.pipeline_context.transports.transport_id_for(mid))
      })
      // The stream of a FEC session (RFC 5109 section 14.1), which the chain knows by an
      // SSRC of its own: that session's transport.
      .or_else(|| self.fec_session_transport_of_ssrc(ssrc))
  }

  /// Starts and ends each transport's RTCP session. RFC 3550 section 6: RTCP is the control
  /// protocol of an RTP session, and a WebRTC endpoint has one per transport that carries
  /// RTP m= sections (RFC 8834 sections 4.1 and 4.4; RFC 9429 section 5.2.1). A transport's
  /// session joins once both hold: a negotiated RTP section uses it (not rejected, not
  /// stopped, with a current direction, `inactive` included: RFC 3264 section 5.1 keeps RTCP
  /// for every direction) and its DTLS association has given SRTP keys, so that nothing
  /// leaves unprotected (RFC 3711 section 3.4, RFC 5764 section 4.1). It leaves, saying BYE,
  /// when the transport's last such section is gone. A data-channel-only connection has no
  /// RTP session and sends no RTCP at all.
  pub(crate) fn sync_rtcp_sessions(&mut self, now: Instant) {
    let ids = self.pipeline_context.transports.ids();
    if let Some(cold) = self
      .pipeline_context
      .interceptor_handler_context
      .cold
      .as_mut()
    {
      cold.srtp_keyed.retain(|id| ids.iter().any(|t| t.0 == *id));
    }
    let mut wanted = std::collections::BTreeMap::new();
    for id in &ids {
      let Some(bundle) = self.pipeline_context.transports.transport(*id) else {
        continue;
      };
      let has_keys = bundle.srtp_handler_context.has_srtp_keys();
      let ctx = &mut self.pipeline_context.interceptor_handler_context;
      if has_keys {
        ctx.cold_mut().srtp_keyed.insert(id.0);
      }
      if !ctx
        .cold
        .as_ref()
        .is_some_and(|c| c.srtp_keyed.contains(&id.0))
      {
        continue;
      }
      let carries_rtp = self.rtp_transceivers.iter().any(|transceiver| {
        !transceiver.stopped()
          && transceiver.current_direction()
            != crate::rtp_transceiver::RTCRtpTransceiverDirection::Unspecified
          && transceiver.mid().as_ref().is_some_and(|mid| {
            self.pipeline_context.transports.transport_id_for(mid) == *id
          })
      });
      if carries_rtp {
        if let Some(bundle_mut) =
          self.pipeline_context.transports.transport_mut(*id)
        {
          let _ = bundle_mut.srtp_handler_context.ensure_materialized();
        }
        let context = self
          .pipeline_context
          .transports
          .transport(*id)
          .and_then(|b| b.srtp_handler_context.local_srtp_context.as_deref());
        wanted.insert(
          id.0,
          (
            self::interceptor::srtcp_overhead(context),
            self::interceptor::srtp_overhead(context),
          ),
        );
      }
    }
    let joined = self
      .pipeline_context
      .interceptor_handler_context
      .cold
      .as_mut()
      .map(|c| std::mem::take(&mut c.rtcp_joined))
      .unwrap_or_default();
    let leaving: Vec<usize> = joined
      .iter()
      .copied()
      .filter(|session| !wanted.contains_key(session))
      .collect();
    let joining: Vec<(usize, (usize, usize))> = wanted
      .iter()
      .filter(|(session, _)| !joined.contains(session))
      .map(|(session, overhead)| (*session, *overhead))
      .collect();
    let mut handler = self.get_interceptor_handler();
    for session in leaving {
      // A transport that is gone takes its session with it: nothing would carry a BYE.
      if !ids.iter().any(|id| id.0 == session) {
        continue;
      }
      match handler.leave_rtcp_session(now, session) {
        Ok(()) => {
          handler.ctx_mut().cold_mut().rtcp_leaving.insert(session);
        }
        Err(err) => {
          warn!(
            "the RTCP session of transport {session} could not leave: {err}"
          )
        }
      }
    }
    for (session, (srtcp_overhead, srtp_overhead)) in joining {
      if let Err(err) =
        handler.join_rtcp_session(now, session, srtcp_overhead, srtp_overhead)
      {
        warn!("the RTCP session of transport {session} could not join: {err}");
      }
    }
    if !wanted.is_empty()
      || self
        .pipeline_context
        .interceptor_handler_context
        .cold
        .is_some()
    {
      self
        .pipeline_context
        .interceptor_handler_context
        .cold_mut()
        .rtcp_joined = wanted.into_keys().collect();
    }
  }

  /// The data transport's selected pair count, which the SCTP handler compares with the one
  /// it last saw (`get_sctp_handler`).
  fn data_selected_pair_changes(&self) -> u64 {
    self
      .pipeline_context
      .transports
      .data_transport()
      .ice_handler_context
      .selected_pair_changes
  }

  /// Whether a write pass ([`Self::flush_writes`]) could hand anything on or change
  /// anything: some handler has a message queued, or its `poll_write` would make one or
  /// change its state (a timer's retransmission waiting in the interceptor chain, a
  /// handshake or close to start, SCTP's deferred flush, a data channel's message, the
  /// path under SCTP to look at again, an RTCP session that left). Each condition is
  /// exactly what that handler's `poll_write` reads, so a pass left out when this is
  /// `false` is one that would have done nothing.
  pub(crate) fn write_pass_due(&self) -> bool {
    #[cfg(test)]
    if FORCE_PASSES.with(|force| force.get()) {
      return true;
    }
    let pc = &self.pipeline_context;
    let interceptor = &pc.interceptor_handler_context;
    if !pc.endpoint_handler_context.write_outs.is_empty()
      || !interceptor.write_outs.is_empty()
      || (interceptor.is_dtls_handshake_complete
        && !self.interceptor.write_quiescent())
      || interceptor
        .cold
        .as_ref()
        .is_some_and(|c| !c.rtcp_leaving.is_empty())
      || !pc.demuxer_handler_context.write_outs.is_empty()
      || pc
        .sctp_handler_context
        .write_due(self.data_selected_pair_changes())
      || !pc.datachannel_handler_context.pending_writes.is_empty()
      || !pc.datachannel_handler_context.write_outs.is_empty()
      || (!self.data_channels.is_empty()
        && self.data_channels.values().any(|channel| {
          channel
            .data_channel
            .as_ref()
            .is_some_and(|channel| channel.has_pending_write())
        }))
    {
      return true;
    }
    if pc.transports.len() == 1 {
      let bundle = pc.transports.default();
      return bundle.srtp_handler_context.has_write_outs()
        || bundle.dtls_handler_context.write_due()
        || !bundle.ice_handler_context.write_outs.is_empty()
        || bundle
          .ice_handler_context
          .ice_transport
          .agent
          .may_have_write();
    }
    pc.transports.iter().any(|bundle| {
      bundle.srtp_handler_context.has_write_outs()
        || bundle.dtls_handler_context.write_due()
        || !bundle.ice_handler_context.write_outs.is_empty()
        || bundle
          .ice_handler_context
          .ice_transport
          .agent
          .may_have_write()
    })
  }

  /// As [`Self::write_pass_due`], for a read pass with nothing handed in (`pump_reads(None)`).
  /// The pass also refreshes the MIDs an unknown SSRC is looked up among, which only a
  /// packet handed in reads.
  fn read_pass_due(&self) -> bool {
    #[cfg(test)]
    if FORCE_PASSES.with(|force| force.get()) {
      return true;
    }
    let pc = &self.pipeline_context;
    let interceptor = &pc.interceptor_handler_context;
    if !pc.demuxer_handler_context.read_outs.is_empty()
      || pc
        .sctp_handler_context
        .read_due(self.data_selected_pair_changes())
      || !pc.datachannel_handler_context.read_outs.is_empty()
      || !interceptor.read_outs.is_empty()
      || (interceptor.is_dtls_handshake_complete
        && !self.interceptor.read_quiescent())
      || !pc.endpoint_handler_context.read_outs.is_empty()
    {
      return true;
    }
    if pc.transports.len() == 1 {
      let bundle = pc.transports.default();
      return !bundle.ice_handler_context.read_outs.is_empty()
        || !bundle.dtls_handler_context.read_outs.is_empty()
        || bundle.srtp_handler_context.has_read_outs();
    }
    pc.transports.iter().any(|bundle| {
      !bundle.ice_handler_context.read_outs.is_empty()
        || !bundle.dtls_handler_context.read_outs.is_empty()
        || bundle.srtp_handler_context.has_read_outs()
    })
  }

  /// As [`Self::write_pass_due`], for an event sweep (`pump_events`): an event queued in
  /// some handler, one the ICE agent or an SRTP context has, or an SRTP threshold to
  /// report.
  fn event_pass_due(&self) -> bool {
    #[cfg(test)]
    if FORCE_PASSES.with(|force| force.get()) {
      return true;
    }
    let pc = &self.pipeline_context;
    if !pc.demuxer_handler_context.event_outs.is_empty()
      || pc
        .sctp_handler_context
        .event_due(self.data_selected_pair_changes())
      || !pc.datachannel_handler_context.event_outs.is_empty()
      || !pc.interceptor_handler_context.event_outs.is_empty()
      || !pc.endpoint_handler_context.event_outs.is_empty()
    {
      return true;
    }
    if pc.transports.len() == 1 {
      let bundle = pc.transports.default();
      return !bundle.ice_handler_context.event_outs.is_empty()
        || bundle.ice_handler_context.ice_transport.agent.has_event()
        || !bundle.dtls_handler_context.event_outs.is_empty()
        || bundle.srtp_handler_context.event_due();
    }
    pc.transports.iter().any(|bundle| {
      !bundle.ice_handler_context.event_outs.is_empty()
        || bundle.ice_handler_context.ice_transport.agent.has_event()
        || !bundle.dtls_handler_context.event_outs.is_empty()
        || bundle.srtp_handler_context.event_due()
    })
  }

  /// Takes the DTLS datagrams the active transport's ICE handler held from before it had a
  /// path, once it has one (RFC 8842 section 5.2: a ClientHello that overtook the answer),
  /// up the pipeline.
  pub(crate) fn release_early_dtls(&mut self) {
    let held = !self
      .pipeline_context
      .transports
      .active_mut()
      .ice_handler_context
      .early_dtls
      .is_empty();
    if held {
      self.get_ice_handler().release_early_dtls();
      self.pump_reads_on_active(None);
    }
  }

  /// Runs the pipeline's reads: `msg` up the active transport, or, without one, what every
  /// transport's handlers have queued.
  fn pump_reads(&mut self, msg: Option<TaggedRTCMessageInternal>) {
    // Nothing handed in and nothing any handler would hand on: the pass is left out.
    if msg.is_none() && !self.read_pass_due() {
      #[cfg(test)]
      READ_PASSES_LEFT_OUT.with(|passes| passes.set(passes.get() + 1));
      return;
    }
    if msg.is_some() || self.pipeline_context.transports.len() == 1 {
      self.pump_reads_on_active(msg);
      return;
    }
    for id in self.pipeline_context.transports.ids() {
      self.with_transport(id, |pc| pc.pump_reads_on_active(None));
    }
  }

  fn pump_reads_on_active(&mut self, msg: Option<TaggedRTCMessageInternal>) {
    #[cfg(test)]
    let force = FORCE_PASSES.with(|force| force.get());
    #[cfg(not(test))]
    let force = false;

    let mut intermediate_routs =
      std::mem::take(&mut self.pipeline_context.scratch.routs);
    // The datagram's 5-tuple, for the capture: past the ICE handler the messages carry an
    // unspecified one (DTLS is tunneled, `IceHandler::handle_read`).
    let arrival = msg.as_ref().map(|msg| msg.transport);

    use sansio::Protocol;
    let carries_data = self.active_carries_data();

    // Direct single-packet Demuxer + ICE read fast path: bypasses 4 VecDeque push/pops on
    // every steady-state inbound RTP/RTCP and DTLS datagram.
    let mut direct_msg: Option<TaggedRTCMessageInternal> = None;
    let used_direct_front = !force
      && msg.is_some()
      && self
        .pipeline_context
        .demuxer_handler_context
        .read_outs
        .is_empty()
      && self
        .pipeline_context
        .transports
        .active()
        .ice_handler_context
        .read_outs
        .is_empty();

    if used_direct_front {
      if let Some(demuxed) =
        self.get_demuxer_handler().demux_read_direct(msg.unwrap())
      {
        match self.get_ice_handler().read_direct(demuxed) {
          Ok(Some(m)) => direct_msg = Some(m),
          Ok(None) => {}
          Err(err) => warn!("IceHandler.handle_read got error: {err}"),
        }
        // Drain any additional packets (e.g. released early_dtls) if fallback pushed them.
        while let Some(extra) = self.get_ice_handler().poll_read() {
          if let Some(first) = direct_msg.take() {
            intermediate_routs.push_back(first);
          }
          intermediate_routs.push_back(extra);
        }
      }
      // STUN packets are consumed by ICE and produce no downstream message; return early
      // when no downstream handler has queued reads.
      if direct_msg.is_none()
        && intermediate_routs.is_empty()
        && !self.read_pass_due()
      {
        self.pipeline_context.scratch.routs = intermediate_routs;
        return;
      }
    } else {
      if let Some(msg) = msg {
        intermediate_routs.push_back(msg);
      }

      if force
        || !intermediate_routs.is_empty()
        || !self
          .pipeline_context
          .demuxer_handler_context
          .read_outs
          .is_empty()
      {
        let mut handler = self.get_demuxer_handler();
        while let Some(msg) = intermediate_routs.pop_front() {
          if let Err(err) = handler.handle_read(msg) {
            warn!("{}.handle_read got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_read() {
          intermediate_routs.push_back(msg);
        }
      }

      if force
        || !intermediate_routs.is_empty()
        || !self
          .pipeline_context
          .transports
          .active()
          .ice_handler_context
          .read_outs
          .is_empty()
      {
        let mut handler = self.get_ice_handler();
        while let Some(msg) = intermediate_routs.pop_front() {
          if let Err(err) = handler.handle_read(msg) {
            warn!("{}.handle_read got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_read() {
          intermediate_routs.push_back(msg);
        }
      }
    }

    // Fast-path straight through SRTP -> Interceptor -> Endpoint for a steady-state single
    // inbound RTP/RTCP datagram when no other queues or capture hooks are active.
    if !force
      && intermediate_routs.is_empty()
      && matches!(
        direct_msg.as_ref().map(|m| &m.message),
        Some(RTCMessageInternal::Rtp(_))
      )
      && self
        .pipeline_context
        .transports
        .active()
        .dtls_handler_context
        .read_outs
        .is_empty()
      && (!carries_data
        || (!self
          .pipeline_context
          .sctp_handler_context
          .read_due(self.data_selected_pair_changes())
          && self
            .pipeline_context
            .datachannel_handler_context
            .read_outs
            .is_empty()))
      && self
        .pipeline_context
        .transports
        .active()
        .srtp_handler_context
        .read_outs_is_empty()
      && self
        .pipeline_context
        .interceptor_handler_context
        .read_outs
        .is_empty()
      && self
        .pipeline_context
        .endpoint_handler_context
        .read_outs
        .is_empty()
      && self.pipeline_context.observability.capture.is_none()
    {
      let rtp_msg = direct_msg.unwrap();
      {
        let mut srtp = self.get_srtp_handler();
        if let Err(err) = srtp.handle_read(rtp_msg) {
          warn!("{}.handle_read got error: {}", srtp.name(), err);
        }
      }
      let has_srtp_out = !self
        .pipeline_context
        .transports
        .active()
        .srtp_handler_context
        .read_outs_is_empty();
      if has_srtp_out
        || (self
          .pipeline_context
          .interceptor_handler_context
          .is_dtls_handshake_complete
          && !self.interceptor.read_quiescent())
      {
        if self.pipeline_context.transports.len() > 1 {
          let mids = self.active_transport_mids();
          if mids.is_some()
            || self
              .pipeline_context
              .interceptor_handler_context
              .cold
              .is_some()
          {
            self
              .pipeline_context
              .interceptor_handler_context
              .cold_mut()
              .arrival_mids = mids;
          }
        } else if let Some(cold) = self
          .pipeline_context
          .interceptor_handler_context
          .cold
          .as_mut()
        {
          cold.arrival_mids = None;
        }
        while let Some(msg) = self.get_srtp_handler().poll_read() {
          let mut interceptor = self.get_interceptor_handler();
          if let Err(err) = interceptor.handle_read(msg) {
            warn!("{}.handle_read got error: {}", interceptor.name(), err);
          }
        }
        while let Some(msg) = self.get_interceptor_handler().poll_read() {
          let mut endpoint = self.get_endpoint_handler();
          if let Err(err) = endpoint.handle_read(msg) {
            warn!("{}.handle_read got error: {}", endpoint.name(), err);
          }
        }
        while let Some(msg) = self.get_endpoint_handler().poll_read() {
          if let RTCMessageInternal::Rtp(RTPMessage::TrackPacket(
            track_packet,
          )) = msg.message
          {
            let rtc_message = match track_packet.packet {
              Packet::Rtp(packet) => {
                Some(RTCMessage::RtpPacket(track_packet.track_id, packet))
              }
              Packet::Rtcp(packet) => {
                Some(RTCMessage::RtcpPacket(track_packet.track_id, packet))
              }
              _ => None,
            };
            if let Some(rtc_message) = rtc_message {
              self.pipeline_context.media_read_outs.push_back(
                TaggedRTCMessage {
                  now: msg.now,
                  message: rtc_message,
                },
              );
            }
          }
        }
      }
      self.pipeline_context.scratch.routs = intermediate_routs;
      return;
    }

    // Fast-path straight through DTLS -> SCTP -> DataChannel for a steady-state single
    // inbound DTLS/SCTP datagram when no other queues or capture hooks are active.
    if !force
      && carries_data
      && intermediate_routs.is_empty()
      && matches!(
        direct_msg.as_ref().map(|m| &m.message),
        Some(RTCMessageInternal::Dtls(_))
      )
      && self
        .pipeline_context
        .transports
        .active()
        .dtls_handler_context
        .read_outs
        .is_empty()
      && self
        .pipeline_context
        .transports
        .active()
        .srtp_handler_context
        .read_outs_is_empty()
      && self
        .pipeline_context
        .interceptor_handler_context
        .read_outs
        .is_empty()
      && self
        .pipeline_context
        .endpoint_handler_context
        .read_outs
        .is_empty()
      && (!self
        .pipeline_context
        .interceptor_handler_context
        .is_dtls_handshake_complete
        || self.interceptor.read_quiescent())
      && self.pipeline_context.observability.capture.is_none()
    {
      let dtls_msg = direct_msg.unwrap();
      {
        let mut dtls = self.get_dtls_handler();
        if let Err(err) = dtls.handle_read(dtls_msg) {
          warn!("{}.handle_read got error: {}", dtls.name(), err);
        }
      }
      let dtls_has_out = !self
        .pipeline_context
        .transports
        .active()
        .dtls_handler_context
        .read_outs
        .is_empty();
      let sctp_due = dtls_has_out
        || self
          .pipeline_context
          .sctp_handler_context
          .read_due(self.data_selected_pair_changes());
      if sctp_due {
        while let Some(msg) = self.get_dtls_handler().poll_read() {
          let mut sctp = self.get_sctp_handler();
          if let Err(err) = sctp.handle_read(msg) {
            warn!("{}.handle_read got error: {}", sctp.name(), err);
          }
        }
        let mut sctp_emitted = false;
        while let Some(msg) = self.get_sctp_handler().poll_read() {
          sctp_emitted = true;
          let mut dc = self.get_datachannel_handler();
          if let Err(err) = dc.handle_read(msg) {
            warn!("{}.handle_read got error: {}", dc.name(), err);
          }
        }
        self.apply_sctp_buffer_releases();
        if sctp_emitted
          || !self
            .pipeline_context
            .datachannel_handler_context
            .read_outs
            .is_empty()
        {
          let mut endpoint_emitted = false;
          while let Some(msg) = self.get_datachannel_handler().poll_read() {
            match msg.message {
              RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
                ApplicationMessage {
                  data_channel_id,
                  data_channel_event: DataChannelEvent::Message(dc_msg),
                },
              )) => {
                self.pipeline_context.data_read_outs.push_back(
                  TaggedRTCMessage {
                    now: msg.now,
                    message: RTCMessage::DataChannelMessage(
                      data_channel_id,
                      dc_msg,
                    ),
                  },
                );
              }
              other => {
                endpoint_emitted = true;
                let mut endpoint = self.get_endpoint_handler();
                if let Err(err) =
                  endpoint.handle_read(TaggedRTCMessageInternal {
                    now: msg.now,
                    transport: msg.transport,
                    message: other,
                  })
                {
                  warn!("{}.handle_read got error: {}", endpoint.name(), err);
                }
              }
            }
          }
          if endpoint_emitted {
            while let Some(msg) = self.get_endpoint_handler().poll_read() {
              if let RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
                ApplicationMessage {
                  data_channel_id,
                  data_channel_event: DataChannelEvent::Message(dc_msg),
                },
              )) = msg.message
              {
                self.pipeline_context.data_read_outs.push_back(
                  TaggedRTCMessage {
                    now: msg.now,
                    message: RTCMessage::DataChannelMessage(
                      data_channel_id,
                      dc_msg,
                    ),
                  },
                );
              }
            }
          }
        }
      } else if !self
        .pipeline_context
        .datachannel_handler_context
        .read_outs
        .is_empty()
      {
        let mut endpoint_emitted = false;
        while let Some(msg) = self.get_datachannel_handler().poll_read() {
          match msg.message {
            RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
              ApplicationMessage {
                data_channel_id,
                data_channel_event: DataChannelEvent::Message(dc_msg),
              },
            )) => {
              self.pipeline_context.data_read_outs.push_back(
                TaggedRTCMessage {
                  now: msg.now,
                  message: RTCMessage::DataChannelMessage(
                    data_channel_id,
                    dc_msg,
                  ),
                },
              );
            }
            other => {
              endpoint_emitted = true;
              let mut endpoint = self.get_endpoint_handler();
              if let Err(err) = endpoint.handle_read(TaggedRTCMessageInternal {
                now: msg.now,
                transport: msg.transport,
                message: other,
              }) {
                warn!("{}.handle_read got error: {}", endpoint.name(), err);
              }
            }
          }
        }
        if endpoint_emitted {
          while let Some(msg) = self.get_endpoint_handler().poll_read() {
            if let RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
              ApplicationMessage {
                data_channel_id,
                data_channel_event: DataChannelEvent::Message(dc_msg),
              },
            )) = msg.message
            {
              self.pipeline_context.data_read_outs.push_back(
                TaggedRTCMessage {
                  now: msg.now,
                  message: RTCMessage::DataChannelMessage(
                    data_channel_id,
                    dc_msg,
                  ),
                },
              );
            }
          }
        }
      }
      self.pipeline_context.scratch.routs = intermediate_routs;
      return;
    }

    if let Some(m) = direct_msg {
      intermediate_routs.push_back(m);
    }

    let has_dtls = intermediate_routs
      .iter()
      .any(|m| matches!(m.message, RTCMessageInternal::Dtls(_)));
    let dtls_due = force
      || has_dtls
      || !self
        .pipeline_context
        .transports
        .active()
        .dtls_handler_context
        .read_outs
        .is_empty();
    if dtls_due {
      let mut handler = self.get_dtls_handler();
      while let Some(msg) = intermediate_routs.pop_front() {
        if let Err(err) = handler.handle_read(msg) {
          warn!("{}.handle_read got error: {}", handler.name(), err);
        }
      }
      while let Some(msg) = handler.poll_read() {
        intermediate_routs.push_back(msg);
      }
      // Plaintext capture (off by default): what DTLS decrypted, SCTP packets.
      self.capture_inbound(CapturePoint::Dtls, arrival, &intermediate_routs);
    }

    if carries_data {
      let sctp_due = force
        || (dtls_due
          && intermediate_routs
            .iter()
            .any(|m| matches!(m.message, RTCMessageInternal::Dtls(_))))
        || self
          .pipeline_context
          .sctp_handler_context
          .read_due(self.data_selected_pair_changes());
      if sctp_due {
        let mut handler = self.get_sctp_handler();
        while let Some(msg) = intermediate_routs.pop_front() {
          if let Err(err) = handler.handle_read(msg) {
            warn!("{}.handle_read got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_read() {
          intermediate_routs.push_back(msg);
        }
        self.apply_sctp_buffer_releases();
      }

      let dc_due = force
        || (sctp_due
          && intermediate_routs
            .iter()
            .any(|m| matches!(m.message, RTCMessageInternal::Dtls(_))))
        || !self
          .pipeline_context
          .datachannel_handler_context
          .read_outs
          .is_empty();
      if dc_due {
        let mut handler = self.get_datachannel_handler();
        while let Some(msg) = intermediate_routs.pop_front() {
          if let Err(err) = handler.handle_read(msg) {
            warn!("{}.handle_read got error: {}", handler.name(), err);
          }
        }
        while let Some(msg) = handler.poll_read() {
          intermediate_routs.push_back(msg);
        }
      }
    }

    let has_rtp = intermediate_routs
      .iter()
      .any(|m| matches!(m.message, RTCMessageInternal::Rtp(_)));
    let srtp_due = force
      || has_rtp
      || !self
        .pipeline_context
        .transports
        .active()
        .srtp_handler_context
        .read_outs_is_empty();
    if srtp_due {
      let mut handler = self.get_srtp_handler();
      while let Some(msg) = intermediate_routs.pop_front() {
        if let Err(err) = handler.handle_read(msg) {
          warn!("{}.handle_read got error: {}", handler.name(), err);
        }
      }
      while let Some(msg) = handler.poll_read() {
        intermediate_routs.push_back(msg);
      }
      // Plaintext capture (off by default): what SRTP decrypted, RTP and RTCP.
      self.capture_inbound(CapturePoint::Srtp, arrival, &intermediate_routs);
    }

    let interceptor_due = force
      || (srtp_due
        && intermediate_routs
          .iter()
          .any(|m| matches!(m.message, RTCMessageInternal::Rtp(_))))
      || !self
        .pipeline_context
        .interceptor_handler_context
        .read_outs
        .is_empty()
      || (self
        .pipeline_context
        .interceptor_handler_context
        .is_dtls_handshake_complete
        && !self.interceptor.read_quiescent());
    if interceptor_due {
      // RFC 9143 section 9.2: an unknown SSRC is looked up in the tables of the transport
      // (the BUNDLE group, or the section) it arrived on.
      let mids = self.active_transport_mids();
      if mids.is_some()
        || self
          .pipeline_context
          .interceptor_handler_context
          .cold
          .is_some()
      {
        self
          .pipeline_context
          .interceptor_handler_context
          .cold_mut()
          .arrival_mids = mids;
      }
      let mut handler = self.get_interceptor_handler();
      while let Some(msg) = intermediate_routs.pop_front() {
        if let Err(err) = handler.handle_read(msg) {
          warn!("{}.handle_read got error: {}", handler.name(), err);
        }
      }
      while let Some(msg) = handler.poll_read() {
        intermediate_routs.push_back(msg);
      }
    }

    let endpoint_due = force
      || !self
        .pipeline_context
        .endpoint_handler_context
        .read_outs
        .is_empty()
      || intermediate_routs.iter().any(|m| {
        !matches!(
          m.message,
          RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
            ApplicationMessage {
              data_channel_event: DataChannelEvent::Message(_),
              ..
            }
          ))
        )
      });
    if endpoint_due {
      let mut handler = self.get_endpoint_handler();
      while let Some(msg) = intermediate_routs.pop_front() {
        if let Err(err) = handler.handle_read(msg) {
          warn!("{}.handle_read got error: {}", handler.name(), err);
        }
      }
      while let Some(msg) = handler.poll_read() {
        intermediate_routs.push_back(msg);
      }
    }

    // Finally, put intermediate_routs into RTCPeerConnection's routs
    while let Some(msg) = intermediate_routs.pop_front() {
      let rtc_message = match msg.message {
        RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
          application_message,
        )) => {
          if let DataChannelEvent::Message(data_channel_message) =
            application_message.data_channel_event
          {
            Some(RTCMessage::DataChannelMessage(
              application_message.data_channel_id,
              data_channel_message,
            ))
          } else {
            None
          }
        }
        RTCMessageInternal::Rtp(RTPMessage::TrackPacket(track_packet)) => {
          match track_packet.packet {
            Packet::Rtp(packet) => {
              Some(RTCMessage::RtpPacket(track_packet.track_id, packet))
            }
            Packet::Rtcp(packet) => {
              Some(RTCMessage::RtcpPacket(track_packet.track_id, packet))
            }
            _ => None,
          }
        }
        _ => None,
      };

      if let Some(rtc_message) = rtc_message {
        // The instant travels with the message: the application learns when the packet
        // was observed at the socket, not when it happened to drain it.
        let tagged = TaggedRTCMessage {
          now: msg.now,
          message: rtc_message,
        };
        // Routed by kind, so a caller can decline data-channel output — the only way
        // to apply SCTP back-pressure — without also declining media.
        match &tagged.message {
          RTCMessage::DataChannelMessage(..) => {
            self.pipeline_context.data_read_outs.push_back(tagged)
          }
          _ => self.pipeline_context.media_read_outs.push_back(tagged),
        }
      }
    }
    self.pipeline_context.scratch.routs = intermediate_routs;
  }

  /// RFC 5764 section 4.4: "Once the key lifetime has been reached, a new DTLS session SHOULD
  /// be established". A key of the active transport has reached the re-keying margin (a
  /// sixteenth of its lifetime left, or the packets a re-keying needs in time at its rate
  /// when that is more: `SrtpHandlerContext::rekeying_margin_reached`; `due` false) or a
  /// thirty-second of its lifetime is left (`due` true): unless the application turned it off, a
  /// new association is wanted, and asked for as `renew_dtls_association` does (new
  /// `tls-id`, ICE restart, negotiation-needed).
  ///
  /// At the sixteenth the DTLS server of the association waits a little
  /// (`SettingEngineBuilder::with_srtp_rekeying_dtls_client_first`): for at most
  /// [`SRTP_REKEYING_SERVER_WAIT`] and an eighth of the time the keys have left at the rate
  /// they are used, for the client's offer, so that two peers with the same lifetime do not
  /// both offer. Lifetimes are local, so the server cannot know the client re-keys at all:
  /// the wait is bounded in time, never a share of the margin a slow path needs (a
  /// handshake through TURN takes seconds, whatever the packet rate). Without an estimate of
  /// that time (no packet yet under these keys) the server does not wait. At the
  /// thirty-second either side asks at once.
  ///
  /// `raised`: when the warning was raised. One raised before the keys in use were installed
  /// (`SrtpHandlerContext::keys_since`) was about the keys a new association has replaced
  /// since, and asks for nothing: with the DTLS start a round trip sooner (no cookie
  /// exchange), the server's warning for its old keys could come while the client's renewal
  /// ran and be taken after its handshake completed, and the server then asked for one more
  /// association its keys did not need (`tests/srtp_rekeying_glare_rtc2rtc.rs`). The
  /// transport's wish is also dropped when the new keys come (`DtlsHandler`, handshake
  /// complete).
  fn renew_before_the_key_lifetime_ends(&mut self, due: bool, raised: Instant) {
    if self.setting_engine.srtp_automatic_rekeying_off || self.is_closed() {
      return;
    }
    if self
      .pipeline_context
      .transports
      .active()
      .srtp_handler_context
      .keys_since()
      .is_some_and(|installed| raised < installed)
    {
      log::debug!(
        "a key lifetime warning about keys replaced since: nothing to renew"
      );
      return;
    }
    let client_first = !self.setting_engine.srtp_rekeying_both_at_warning;
    let now = self.pipeline_context.now;
    let time_left = self
      .pipeline_context
      .transports
      .active()
      .srtp_handler_context
      .key_time_left(now);
    if let Some(left) =
      time_left.filter(|left| *left < SRTP_REKEYING_TIGHT_MARGIN)
    {
      log::warn!(
        "an SRTP key has {left:?} left at its packet rate: a re-keying may not complete \
                 in time (see SettingEngineBuilder::with_srtp_key_lifetime)"
      );
    }
    let dtls = self.dtls_transport_mut();
    let wait = time_left
      .map(|left| (left / 8).min(SRTP_REKEYING_SERVER_WAIT))
      .filter(|_| client_first && dtls.dtls_role == RTCDtlsRole::Server);
    dtls.srtp_rekeying = match (dtls.srtp_rekeying, wait) {
      (SrtpRekeying::Wanted, _) => SrtpRekeying::Wanted,
      _ if due => SrtpRekeying::Wanted,
      (SrtpRekeying::Deferred, _) => SrtpRekeying::Deferred,
      (_, Some(wait)) if !wait.is_zero() => {
        dtls.set_srtp_rekeying_deferred_until(Some(now + wait));
        SrtpRekeying::Deferred
      }
      _ => SrtpRekeying::Wanted,
    };
    self.request_wanted_srtp_rekeying();
  }

  /// A DTLS server that waited for the client's re-keying offer
  /// ([`SrtpRekeying::Deferred`]) and did not get it in time asks itself.
  pub(crate) fn end_srtp_rekeying_waits(&mut self, now: Instant) {
    if self.pipeline_context.transports.len() == 1
      && self
        .pipeline_context
        .transports
        .default()
        .dtls_handler_context
        .dtls_transport
        .srtp_rekeying
        != SrtpRekeying::Deferred
    {
      return;
    }
    let mut ended = false;
    for id in self.pipeline_context.transports.ids() {
      ended |= self.with_transport(id, |pc| {
        let dtls = pc.dtls_transport_mut();
        if dtls.srtp_rekeying == SrtpRekeying::Deferred
          && dtls
            .srtp_rekeying_deferred_until()
            .is_some_and(|until| until <= now)
        {
          dtls.srtp_rekeying = SrtpRekeying::Wanted;
          dtls.set_srtp_rekeying_deferred_until(None);
          true
        } else {
          false
        }
      });
    }
    if ended {
      self.request_wanted_srtp_rekeying();
    }
  }

  /// The earliest instant a server's wait for the client's re-keying offer ends.
  fn srtp_rekeying_wait_timeout(&self) -> Option<Instant> {
    if self.pipeline_context.transports.len() == 1 {
      let dtls = &self
        .pipeline_context
        .transports
        .default()
        .dtls_handler_context
        .dtls_transport;
      return (dtls.srtp_rekeying == SrtpRekeying::Deferred)
        .then(|| dtls.srtp_rekeying_deferred_until())
        .flatten();
    }
    self
      .pipeline_context
      .transports
      .ids()
      .into_iter()
      .filter_map(|id| {
        let dtls = self.dtls_transport_of(id);
        (dtls.srtp_rekeying == SrtpRekeying::Deferred)
          .then(|| dtls.srtp_rekeying_deferred_until())
          .flatten()
      })
      .min()
  }

  /// Asks for the new association the SRTP re-keying of a transport wants
  /// ([`SrtpRekeying::Wanted`]), unless one is already being negotiated or established, by
  /// either side, or the transport is not connected: one renewal at a time. What waits is
  /// asked for when the connection is back in the stable state with no new association
  /// under way (`commit_description`); a new association that comes meanwhile (the peer's
  /// renewal) brings new keys and nothing is asked for.
  pub(crate) fn request_wanted_srtp_rekeying(&mut self) {
    if self.setting_engine.srtp_automatic_rekeying_off || self.is_closed() {
      return;
    }
    let wanted = self
      .pipeline_context
      .transports
      .ids()
      .into_iter()
      .any(|id| {
        let dtls = self.dtls_transport_of(id);
        dtls.srtp_rekeying == SrtpRekeying::Wanted
          && dtls.state() == RTCDtlsTransportState::Connected
      });
    if !wanted || self.dtls_renewal_under_way() {
      return;
    }
    log::debug!(
      "an SRTP master key is near its lifetime: asking for a new DTLS association"
    );
    self.request_dtls_renewal(true);
  }

  /// Whether a new DTLS association of some transport is asked for, being negotiated (an
  /// offer or the answer to the peer's offer carries a new `tls-id`, or the pending remote
  /// offer asks for one) or being established (its handshake has not completed).
  pub(crate) fn dtls_renewal_under_way(&self) -> bool {
    let pending_remote =
      self
        .pending_remote_transport
        .as_ref()
        .is_some_and(|pending| {
          pending.new_dtls_role.is_some()
            || pending.staged_tls_id
            || pending.other_restarts.iter().any(|(_, _, staged)| *staged)
        });
    pending_remote
      || self
        .pipeline_context
        .transports
        .ids()
        .into_iter()
        .any(|id| {
          let dtls = self.dtls_transport_of(id);
          dtls.renewal_requested
            || dtls.staged_local_tls_id().is_some()
            || (dtls.is_started()
              && dtls.state() == RTCDtlsTransportState::Connecting)
        })
  }

  /// Whether the active transport is the one the SCTP association runs over.
  fn active_carries_data(&self) -> bool {
    let transports = &self.pipeline_context.transports;
    transports.active_id() == transports.data_transport_id()
  }

  /// Has the handlers work off what applying a description left them, so that the events it
  /// causes are queued now, behind the description's own, and not at some later poll
  /// behind whatever the application did in between (W3C webrtc-pc: closing a channel's
  /// underlying data transport and closing a transport each "queue a task", in that order
  /// after the task that set the description). What `poll_event` does once its backlog is
  /// empty.
  pub(crate) fn settle_description_events(&mut self) {
    if self.pump_events() {
      self.pump_reads(None);
      self.pump_events();
    }
  }

  /// Returns whether any handler raised an event during the sweep, of any transport.
  fn pump_events(&mut self) -> bool {
    let mut raised = false;
    // No handler has an event, nor would make one: the sweep is left out.
    if self.event_pass_due() {
      if self.pipeline_context.transports.len() == 1 {
        raised |= self.pump_events_on_active();
      } else {
        for id in self.pipeline_context.transports.ids() {
          raised |= self.with_transport(id, |pc| pc.pump_events_on_active());
        }
      }
    } else {
      #[cfg(test)]
      EVENT_PASSES_LEFT_OUT.with(|passes| passes.set(passes.get() + 1));
    }
    // A handshake that completed may have keyed a transport that carries RTP sections.
    if raised
      && (!self.rtp_transceivers.is_empty()
        || self
          .pipeline_context
          .interceptor_handler_context
          .cold
          .as_ref()
          .is_some_and(|c| !c.rtcp_joined.is_empty()))
    {
      self.sync_rtcp_sessions(self.pipeline_context.now);
    }
    // A pair selected since: a comparison per transport, not work, when none was.
    self.tell_chain_of_path_changes(self.pipeline_context.now);
    // The SCTP transport's state follows its association, which any event may have moved;
    // the selected pair is the agent's, whose change event the DTLS handler consumes.
    if raised {
      self.announce_transport_states();
    }
    if !self.is_closed() {
      self.announce_selected_candidate_pair();
    }

    raised
  }

  /// Tells the interceptor chain of each transport whose ICE agent selected another candidate
  /// pair after its first ([`::interceptor::PathChanged`], on the read leg, so the congestion
  /// controllers, which sit wire-most, see it first): a new path, on which the bandwidth
  /// estimate starts over and the packets sent into the old one are not counted as lost
  /// (RFC 8836 section 2, requirement 1; libwebrtc's
  /// `RtpTransportControllerSend::OnNetworkRouteChanged`, which leaves the first connection
  /// alone: "No need to reset BWE if this is the first time the network connects"). The
  /// controllers also follow the addresses inbound packets arrive between, but those do not
  /// change when a TURN relay keeps them or the application hands every datagram over with
  /// one placeholder pair. With several transports the carrier names the RTP session of the
  /// transport whose pair changed.
  fn tell_chain_of_path_changes(&mut self, now: Instant) {
    let several = self.pipeline_context.transports.len() > 1;
    let mut changed = Vec::new();
    for bundle in self.pipeline_context.transports.iter_mut() {
      let ice = &mut bundle.ice_handler_context;
      if ice.selected_pair_changes != ice.selected_pair_changes_told_chain {
        ice.selected_pair_changes_told_chain = ice.selected_pair_changes;
        if ice.selected_pair_changes > 1 {
          changed.push(bundle.id.0);
        }
      }
    }
    use sansio::Protocol;
    for session in changed {
      let carrier =
        ::interceptor::PathChanged.into_packet(now, several.then_some(session));
      if let Err(err) = self.interceptor.handle_read(carrier) {
        warn!(
          "the path change of transport {session} did not reach the interceptors: {err}"
        );
      }
    }
  }

  fn pump_events_on_active(&mut self) -> bool {
    let mut intermediate_eouts =
      std::mem::take(&mut self.pipeline_context.scratch.eouts);
    let mut raised = false;

    use sansio::Protocol;

    let carries_data = self.active_carries_data();
    process_handler_list!(call_macro: process_handler!(self, handler, {
            while let Some(evt) = intermediate_eouts.pop_front() {
                if let Err(err) = handler.handle_event(evt) {
                    warn!("{}.handle_event got error: {}", handler.name(), err);
                }
            }
            while let Some(msg) = handler.poll_event() {
                raised = true;
                intermediate_eouts.push_back(msg);
            }
        }), [get_demuxer_handler, get_ice_handler, get_dtls_handler]);
    if carries_data {
      process_handler_list!(call_macro: process_handler!(self, handler, {
            while let Some(evt) = intermediate_eouts.pop_front() {
                if let Err(err) = handler.handle_event(evt) {
                    warn!("{}.handle_event got error: {}", handler.name(), err);
                }
            }
            while let Some(msg) = handler.poll_event() {
                raised = true;
                intermediate_eouts.push_back(msg);
            }
        }), [get_sctp_handler, get_datachannel_handler]);
    }
    process_handler_list!(call_macro: process_handler!(self, handler, {
            while let Some(evt) = intermediate_eouts.pop_front() {
                if let Err(err) = handler.handle_event(evt) {
                    warn!("{}.handle_event got error: {}", handler.name(), err);
                }
            }
            while let Some(msg) = handler.poll_event() {
                raised = true;
                intermediate_eouts.push_back(msg);
            }
        }), [get_srtp_handler, get_interceptor_handler, get_endpoint_handler]);

    // Finally, put intermediate_eouts into RTCPeerConnection's eouts, with the transport
    // and connection state events each causes, in the spec's order: the transport's own
    // event, then the connection's (W3C webrtc-pc 4.4.1.3, 5.5, 5.6).
    while let Some(evt_internal) = intermediate_eouts.pop_front() {
      let raised = evt_internal.now;
      match evt_internal.event {
        RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state),
        ) => {
          // `close()` sets the ICE connection state without an event; what the
          // agent reports once it is closed is not told either.
          if self.is_closed() {
            continue;
          }
          // The transport's own event (`OnTransportEvent`, and the variant naming
          // no transport for the default one); the connection's is the aggregate
          // of every transport's state (W3C 4.3.4).
          self.announce_ice_transport_state(state);
          let aggregate = self.ice_connection_state();
          if aggregate != self.pipeline_context.announced_ice_connection_state {
            self.pipeline_context.announced_ice_connection_state = aggregate;
            self.pipeline_context.event_outs.push_back(
              RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(
                aggregate,
              ),
            );
          }
          self.update_connection_state(false);
        }
        RTCEventInternal::DTLSHandshakeComplete(_)
        | RTCEventInternal::DTLSClosed => {
          // The re-keying margin of the new keys is measured on the handshake that
          // gave them (`SrtpHandlerContext::rekeying_margin_reached`).
          for transport in self.pipeline_context.transports.iter_mut() {
            transport.srtp_handler_context.set_rekeying_time(
              transport
                .dtls_handler_context
                .dtls_transport
                .rekeying_handshake_time,
            );
          }
          self.announce_transport_states();
          self.update_connection_state(false);
        }
        RTCEventInternal::SrtpRekeyingDue => {
          self.renew_before_the_key_lifetime_ends(true, raised);
        }
        RTCEventInternal::SrtpRekeyingMarginReached => {
          self.renew_before_the_key_lifetime_ends(false, raised);
        }
        RTCEventInternal::SRTPKeyExhausted => {
          // RFC 3711 section 9.2: re-key or end the session. A new DTLS association
          // is not something a browser peer takes on a transport that has one, so
          // the session ends: the transport fails with the reason.
          use crate::peer_connection::rtc_error::RTCError;
          use crate::peer_connection::rtc_error::RTCErrorDetailType;
          let now = evt_internal.now;
          self.get_dtls_handler().fail_with(
            now,
            RTCError::new(
              RTCErrorDetailType::DtlsFailure,
              "the SRTP master key reached its lifetime (RFC 3711 section 9.2)",
            ),
          );
          self.announce_transport_states();
        }
        // webrtc-extensions 7: the candidate pair events are the active transport's.
        RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnIceCandidatePairAdd(pair),
        ) => self.fire_transport_event(
          RTCPeerConnectionEvent::OnIceCandidatePairAdd(pair.clone()),
          RTCTransportEventKind::CandidatePairAdd(pair),
        ),
        RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnIceCandidatePairNominate(pair),
        ) => self.fire_transport_event(
          RTCPeerConnectionEvent::OnIceCandidatePairNominate(pair.clone()),
          RTCTransportEventKind::CandidatePairNominate(pair),
        ),
        RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnIceCandidatePairRemove(pair),
        ) => self.fire_transport_event(
          RTCPeerConnectionEvent::OnIceCandidatePairRemove(pair.clone()),
          RTCTransportEventKind::CandidatePairRemove(pair),
        ),
        RTCEventInternal::RTCPeerConnectionEvent(evt) => {
          let expiring = matches!(
            evt,
            RTCPeerConnectionEvent::OnSrtpKeyLifetimeExpiring { .. }
          );
          self.pipeline_context.event_outs.push_back(evt);
          if expiring {
            self.renew_before_the_key_lifetime_ends(false, raised);
          }
        }
        _ => {}
      }
    }
    self.pipeline_context.scratch.eouts = intermediate_eouts;

    raised
  }
}

impl RTCPeerConnection {
  /// Whether the embedder's address policy lets `addr` be used for `purpose`
  /// (`SettingEngineBuilder::with_ice_address_policy`; the default allows everything).
  pub(crate) fn address_allowed(
    &self,
    addr: std::net::SocketAddr,
    purpose: ::ice::AddressPurpose,
  ) -> bool {
    // W3C webrtc-pc 4.4.1.4 / 4.4.2: a STUN or TURN server is a remote gathering source,
    // and "The UA MUST prohibit connections to addresses on the [Fetch] block bad port
    // list": one on such a port is administratively prohibited, never contacted.
    if purpose == ::ice::AddressPurpose::StunTurnServer
      && crate::peer_connection::prohibited::BAD_PORTS.contains(&addr.port())
    {
      return false;
    }
    self
      .setting_engine
      .candidates
      .address_policy
      .allows(addr, purpose)
  }

  /// Reads a datagram on the transport `id`, which the caller has already chosen (a stream
  /// the engine knows the transport of, a relayed candidate's link).
  pub(crate) fn read_on_transport(
    &mut self,
    id: TransportId,
    msg: TaggedBytesMut,
  ) {
    // Every datagram of the peer (direct, relayed by one of the engine's TURN allocations,
    // or read on an ICE-TCP connection) comes through here: one from a source the
    // embedder's address policy refuses reaches neither the ICE agent nor DTLS nor the
    // media (`SettingEngineBuilder::with_ice_address_policy`).
    if !self.address_allowed(
      msg.transport.peer_addr,
      ::ice::AddressPurpose::InboundDatagramSource,
    ) {
      log::debug!(
        "dropped a datagram from {}: the address policy refuses the source",
        msg.transport.peer_addr
      );
      return;
    }
    let msg = TaggedRTCMessageInternal {
      now: msg.now,
      transport: msg.transport,
      message: RTCMessageInternal::Raw(msg.message),
    };
    if self.pipeline_context.transports.len() == 1 {
      self.pump_reads(Some(msg));
    } else {
      self.with_transport(id, |pc| pc.pump_reads(Some(msg)));
    }
  }
}

impl sansio::Protocol<TaggedBytesMut, TaggedRTCMessage, TaggedRTCEvent>
  for RTCPeerConnection
{
  type Rout = TaggedRTCMessage;
  type Wout = TaggedBytesMut;
  type Eout = RTCPeerConnectionEvent;
  type Error = Error;
  type Time = Instant;

  /// Feeds one received datagram.
  ///
  /// `msg.transport.local_addr` is the address of the local candidate the datagram arrived
  /// on, and the ICE agent matches it exactly against its local candidates (RFC 8445 section
  /// 7.3.1.4); a datagram on any other address is discarded ("Discarded message, not a valid
  /// local candidate"). Two cases where that is not the socket's own address:
  ///
  /// - **A socket bound to the unspecified address** (`0.0.0.0:port`, `[::]:port`) passes
  ///   the concrete address the datagram was received on (its destination address, e.g.
  ///   `IP_PKTINFO` / `IPV6_RECVPKTINFO`; that is the host candidate's address), not
  ///   `socket.local_addr()`. Binding one socket per local address, as
  ///   `rtci-stream-driver`'s `PeerDriver` does, avoids the question.
  /// - **A datagram relayed by a TURN allocation the application runs**
  ///   ([`RelayGathering::Application`](crate::peer_connection::turn_streams::RelayGathering::Application)):
  ///   the payload of the Data indication or ChannelData, with `local_addr` = the relayed
  ///   address (the relay candidate's address) and `peer_addr` = the peer.
  ///
  /// ```text
  /// let (n, peer, destination_ip) = recv_with_pktinfo(&socket, &mut buf)?;  // wildcard-bound
  /// pc.handle_read(TaggedBytesMut { now, message: BytesMut::from(&buf[..n]),
  ///     transport: TransportContext {
  ///         local_addr: SocketAddr::new(destination_ip, socket_port),  // not 0.0.0.0:port
  ///         peer_addr: peer, transport_protocol: TransportProtocol::UDP, ecn: None } })?;
  /// ```
  fn handle_read(&mut self, msg: TaggedBytesMut) -> Result<(), Self::Error> {
    crate::observability::enter_connection_span!(self);
    self.pipeline_context.observe(msg.now);
    // Closed: only the answers to the TURN releases still under way are read (RFC 8656
    // section 8: the Refresh of LIFETIME 0 is a transaction like any other).
    if self.is_closed() {
      let _ = self.take_turn_release(msg);
      return Ok(());
    }
    // A record of one of the engine's DTLS associations to a TURN server (RFC 7350).
    let Some(msg) = self.take_turn_dtls(msg) else {
      return Ok(());
    };
    // The answer to one of the engine's own Binding requests to a STUN server.
    let Some(msg) = self.take_srflx_response(msg) else {
      return Ok(());
    };
    // An answer, Data indication or ChannelData of one of the engine's own TURN
    // allocations over UDP (RFC 8656).
    let Some(msg) = self.take_turn_udp(msg) else {
      return Ok(());
    };
    // The transport the datagram belongs to, by where it arrived (RFC 9143 section 9: a
    // transport per BUNDLE group or unbundled section) reads it. A Binding request on a
    // local address several transports share that names none of them is dropped
    // (`TransportSet::route`): the remote retransmits it.
    if let Some(transport) = self
      .pipeline_context
      .transports
      .route(&msg.transport, &msg.message)
    {
      let now = msg.now;
      self.read_on_transport(transport, msg);
      if self.connection_state() == RTCPeerConnectionState::Connected
        && self.pipeline_context.data_read_outs.is_empty()
        && self.pipeline_context.media_read_outs.is_empty()
        && self
          .pipeline_context
          .datachannel_handler_context
          .pending_writes
          .is_empty()
        && self.pipeline_context.last_app_activity.is_none_or(|at| {
          now.saturating_duration_since(at)
            >= std::time::Duration::from_millis(500)
        })
      {
        self.pipeline_context.shrink_on_idle = true;
      }
    }
    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    crate::observability::enter_connection_span!(self);
    self.pump_reads(None);

    let out = if let (Some(data), Some(media)) = (
      self.pipeline_context.data_read_outs.front(),
      self.pipeline_context.media_read_outs.front(),
    ) {
      if data.now <= media.now {
        self.pipeline_context.data_read_outs.pop_front()
      } else {
        self.pipeline_context.media_read_outs.pop_front()
      }
    } else if self.pipeline_context.data_read_outs.front().is_some() {
      self.pipeline_context.data_read_outs.pop_front()
    } else {
      self.pipeline_context.media_read_outs.pop_front()
    };
    if let Some(ref msg) = out {
      self.pipeline_context.last_app_activity = Some(msg.now);
    }
    out
  }

  fn handle_write(&mut self, msg: TaggedRTCMessage) -> Result<(), Self::Error> {
    crate::observability::enter_connection_span!(self);
    let now = msg.now;
    self.pipeline_context.observe(now);
    self.pipeline_context.last_app_activity = Some(now);
    match msg.message {
      RTCMessage::DataChannelMessage(data_channel_id, data_channel_message) => {
        // Route data-channel writes straight to DataChannelHandler, bypassing Endpoint,
        // Interceptor, and SRTP.
        self
          .pipeline_context
          .datachannel_handler_context
          .pending_writes
          .push_back(TaggedRTCMessageInternal {
            now,
            transport: Default::default(),
            message: RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
              ApplicationMessage {
                data_channel_id,
                data_channel_event: DataChannelEvent::Message(
                  data_channel_message,
                ),
              },
            )),
          });
        Ok(())
      }
      RTCMessage::RtpPacket(_track_id, rtp_packet) => {
        let mut endpoint_handler = self.get_endpoint_handler();
        endpoint_handler.handle_write(TaggedRTCMessageInternal {
          now,
          transport: Default::default(),
          message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
            rtp_packet,
          ))),
        })
      }
      RTCMessage::RtcpPacket(_track_id, rtcp_packet) => {
        let mut endpoint_handler = self.get_endpoint_handler();
        endpoint_handler.handle_write(TaggedRTCMessageInternal {
          now,
          transport: Default::default(),
          message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(
            rtcp_packet,
          ))),
        })
      }
    }
  }

  /// The next datagram to send; drain until `None`.
  ///
  /// Send it from `transport.local_addr` to `transport.peer_addr`: from the socket of that
  /// host address, or, when `local_addr` is the relayed address of a relay candidate the
  /// application added
  /// ([`RelayGathering::Application`](crate::peer_connection::turn_streams::RelayGathering::Application)),
  /// through that TURN allocation (a Send indication, or ChannelData on a bound channel;
  /// RFC 8656 sections 11 and 12), not directly. Datagrams of the engine's own allocations
  /// are already wrapped: they leave from a host address to the TURN server.
  fn poll_write(&mut self) -> Option<Self::Wout> {
    crate::observability::enter_connection_span!(self);
    // What an earlier pass of the write pipeline left goes first; the pipeline runs again
    // only once it is out. A pass appends behind what is queued, so the order is the one
    // a pass at every call gave, without a pass over every handler for each datagram a
    // caller drains (issue #121).
    let mut flushed = false;
    loop {
      // A datagram for one of the engine's own TCP candidates goes on its connection
      // (`poll_stream_transmit`), not to the application.
      while let Some(msg) = self.pipeline_context.write_outs.pop_front() {
        if self.streams.inner.is_none() {
          return Some(msg);
        }
        if let Some(msg) = self.route_stream_write(msg) {
          return Some(msg);
        }
      }
      if flushed {
        if self.pipeline_context.shrink_on_idle {
          self.pipeline_context.shrink_on_idle = false;
          self.pipeline_context.shrink_empty_queues();
          self.evict_idle_descriptions();
        }
        return None;
      }
      self.flush_writes();
      flushed = true;
    }
  }

  fn handle_event(&mut self, evt: TaggedRTCEvent) -> Result<(), Self::Error> {
    // `RTCEvent` is `pub enum RTCEvent {}` — uninhabited, reserved for future use — so no
    // caller can construct one and this arm is unreachable. Diverging on the empty match
    // keeps that fact in the type system, and avoids inventing an instant to wrap the
    // event with when there is none to be had. C3-03 replaces this with `evt.now` once
    // the public channel carries a timestamp.
    match evt.event {}
  }

  fn poll_event(&mut self) -> Option<Self::Eout> {
    crate::observability::enter_connection_span!(self);
    // Steady-state single-transport fast path: when no events are queued, no handler has
    // pending events, and no transport/SCTP/selected-pair state changed since last announced,
    // return `None` in a handful of register compares without sweeping the pipeline.
    if self.pipeline_context.event_outs.is_empty()
      && self.pipeline_context.transports.len() == 1
      && !self.data_channels.may_have_connecting
      && self
        .pipeline_context
        .interceptor_handler_context
        .cold
        .as_ref()
        .is_none_or(|c| c.retired_reporting_ssrcs.is_empty())
      && !self.event_pass_due()
    {
      let bundle = self.pipeline_context.transports.default();
      let ice = &bundle.ice_handler_context;
      let states_unchanged = self.is_closed()
        || (bundle.dtls_handler_context.dtls_transport.state()
          == bundle.announced.dtls
          && self.sctp().map(|s| s.state()) == self.announced.sctp
          && ice.ice_transport.agent.selected_pair_version()
            == bundle.announced.selected_pair_version);
      if states_unchanged
        && ice.selected_pair_changes == self.seen_selected_pair_changes
        && ice.selected_pair_changes == ice.selected_pair_changes_told_chain
      {
        return None;
      }
    }
    // A description or a timeout may have moved a transport's state (DTLS to "connecting"
    // when its handshake starts, say): announce it behind what is queued.
    self.announce_transport_states();
    // An in-band data channel `create_data_channel` dialed on a live association opens
    // now that it has returned "connecting" (RFC 8832 section 6, W3C "announce the
    // RTCDataChannel as open"): its open goes up the pipeline as a read.
    let now = self.pipeline_context.now;
    if self.data_channels.may_have_connecting
      && self.setting_engine.data_channel_send_before_ack
    {
      let mut any_connecting = false;
      let mut open_sent = false;
      for dc in self.data_channels.values() {
        if dc.ready_state
          == crate::data_channel::state::RTCDataChannelState::Connecting
        {
          any_connecting = true;
          if !dc.negotiated && dc.data_channel.is_some() {
            open_sent = true;
            break;
          }
        }
      }
      if !any_connecting {
        self.data_channels.may_have_connecting = false;
      } else if open_sent {
        match self
          .get_datachannel_handler()
          .open_channels_whose_open_was_sent(now)
        {
          Ok(true) => self.pump_reads(None),
          Ok(false) => {}
          Err(err) => log::warn!("announcing data channels open: {err}"),
        }
      }
    }
    self.announce_lite_candidate_update();
    // RFC 8108 6.2: a waiting sender leaves a reporting SSRC that said BYE.
    if self
      .pipeline_context
      .interceptor_handler_context
      .cold
      .as_ref()
      .is_some_and(|c| !c.retired_reporting_ssrcs.is_empty())
    {
      self.redraw_retired_reporting_ssrcs();
    }
    // Drain the backlog before sweeping the pipeline again: anything a sweep adds lands
    // behind it anyway, and the sweep runs once the backlog is empty.
    while let Some(evt) = self.pipeline_context.event_outs.pop_front() {
      if self.negotiation_needed_withdrawn(&evt) {
        continue;
      }
      return Some(self.hand_out_event(evt));
    }

    // Handling an event can queue read messages, like the open of a negotiated data channel
    // on `SCTPHandshakeComplete`. Deliver them, and the events they raise, now rather than
    // on the next incoming packet.
    if self.pump_events() {
      self.pump_reads(None);
      self.pump_events();
    }

    while let Some(evt) = self.pipeline_context.event_outs.pop_front() {
      if self.negotiation_needed_withdrawn(&evt) {
        continue;
      }
      return Some(self.hand_out_event(evt));
    }
    None
  }

  fn handle_timeout(&mut self, now: Instant) -> Result<(), Self::Error> {
    crate::observability::enter_connection_span!(self);
    self.pipeline_context.observe(now);
    // Closed: only the TURN releases still under way have timers.
    if self.is_closed() {
      self.turn_releases_handle_timeout(now);
      return Ok(());
    }
    // RFC 8837 section 5: the association's congestion control starts over when its
    // codepoint changed (a channel of another priority came or went). Run as soon as any
    // data channel exists so `last_data_dscp` is seeded before the first transfer.
    if !self.data_channels.is_empty() || self.last_data_dscp.is_some() {
      self.restart_sctp_congestion_control_on_dscp_change(now);
    }
    // RFC 8835 section 4.2: a marked media flow the network blocks goes back to DSCP 0.
    if !self.rtp_transceivers.is_empty() {
      self.detect_blocked_dscp(now);
    }
    // RFC 8836 section 2, requirement 6a: the data channels share the media's estimate.
    if !self.data_channels.is_empty() && !self.rtp_transceivers.is_empty() {
      self.couple_data_channels(now);
    }
    // Per-transport ICE & DTLS timers (ICE updates its clock directly without wrapper
    // construction; DTLS is gated when no session group is attached and no timeout is due).
    if self.pipeline_context.transports.len() == 1 {
      self
        .pipeline_context
        .transports
        .active_mut()
        .ice_handler_context
        .ice_transport
        .agent
        .handle_timeout(now)?;
      let dtls_ctx = &self
        .pipeline_context
        .transports
        .active()
        .dtls_handler_context;
      let dtls_due = dtls_ctx.dtls_transport.session_group().is_some()
        || dtls_ctx.poll_timeout_direct().is_some_and(|at| at <= now);
      if dtls_due {
        self.get_dtls_handler().handle_timeout(now)?;
      }
    } else {
      for id in self.pipeline_context.transports.ids() {
        self.with_transport(id, |pc| -> Result<(), Error> {
          pc.get_ice_handler().handle_timeout(now)?;
          let dtls_ctx =
            &pc.pipeline_context.transports.active().dtls_handler_context;
          let dtls_due = dtls_ctx.dtls_transport.session_group().is_some()
            || dtls_ctx.poll_timeout_direct().is_some_and(|at| at <= now);
          if dtls_due {
            pc.get_dtls_handler().handle_timeout(now)?;
          }
          Ok(())
        })?;
      }
    }
    if !self
      .pipeline_context
      .sctp_handler_context
      .sctp_transport
      .sctp_associations
      .is_empty()
    {
      let bounded = self.data_channel_coupling.bounded;
      let sctp_due = bounded || {
        match self
          .pipeline_context
          .sctp_handler_context
          .poll_timeout_fast()
        {
          Some(eto) => eto.is_some_and(|at| at <= now),
          None => self
            .get_sctp_handler()
            .poll_timeout()
            .is_some_and(|at| at <= now),
        }
      };
      if sctp_due {
        self.get_sctp_handler().handle_timeout(now)?;
      }
      self.apply_sctp_buffer_releases();
    }
    if !self.data_channels.is_empty() {
      let mut handler = self.get_datachannel_handler();
      if handler.poll_timeout().is_some_and(|at| at <= now) {
        handler.handle_timeout(now)?;
      }
    }
    {
      let mut handler = self.get_interceptor_handler();
      handler.handle_timeout(now)?;
    }
    // The DTMF senders' playout (W3C webrtc-pc section 7).
    if !self.rtp_transceivers.is_empty() {
      self.run_dtmf(now)?;
    }
    // The engine's TURN-over-stream clients and connection races, and its Binding
    // requests to STUN servers.
    if self.streams.inner.is_some() {
      self.nat64_handle_timeout(now);
      self.turn_handle_timeout(now);
      self.srflx_handle_timeout(now);
    }
    self.end_srtp_rekeying_waits(now);
    if self.connection_state() == RTCPeerConnectionState::Connected
      && self.pipeline_context.last_app_activity.is_none_or(|at| {
        now.saturating_duration_since(at)
          >= std::time::Duration::from_millis(500)
      })
    {
      self.pipeline_context.shrink_on_idle = true;
    }
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    crate::observability::enter_connection_span!(self);
    // Closed: the TURN releases still under way are all that is left; `None` once they
    // are done (nothing more will be sent or read).
    if self.is_closed() {
      return self.turn_releases_poll_timeout();
    }
    let mut eto: Option<Instant> = self
      .pipeline_context
      .transports
      .active_mut()
      .ice_handler_context
      .ice_transport
      .agent
      .poll_timeout();
    if let Some(next) = self
      .pipeline_context
      .transports
      .active()
      .dtls_handler_context
      .poll_timeout_direct()
    {
      eto = Some(eto.map_or(next, |curr| curr.min(next)));
    }
    if !self
      .pipeline_context
      .sctp_handler_context
      .sctp_transport
      .sctp_associations
      .is_empty()
    {
      let sctp_next = match self
        .pipeline_context
        .sctp_handler_context
        .poll_timeout_fast()
      {
        Some(eto) => eto,
        None => self.get_sctp_handler().poll_timeout(),
      };
      if let Some(next) = sctp_next {
        eto = Some(eto.map_or(next, |curr| curr.min(next)));
      }
    }
    if self.data_channels.may_have_connecting
      && let Some(next) = self.get_datachannel_handler().poll_timeout()
    {
      eto = Some(eto.map_or(next, |curr| curr.min(next)));
    }
    if self
      .pipeline_context
      .interceptor_handler_context
      .is_dtls_handshake_complete
      && let Some(next) = self.interceptor.poll_timeout()
    {
      eto = Some(eto.map_or(next, |curr| curr.min(next)));
    }
    // The other transports' ICE, DTLS and SRTP timers.
    if self.pipeline_context.transports.len() > 1 {
      let default = self.pipeline_context.transports.default_id();
      for id in self.pipeline_context.transports.ids() {
        if id == default {
          continue;
        }
        let next = self.with_transport(id, |pc| {
                    let mut eto: Option<Instant> = None;
                    process_handler_list!(call_macro: process_handler!(pc, handler, {
                        if let Some(next) = handler.poll_timeout() {
                            eto = Some(eto.map_or(next, |curr| std::cmp::min(curr, next)));
                        }
                    }), [get_ice_handler, get_dtls_handler, get_srtp_handler]);
                    eto
                });
        if let Some(next) = next {
          eto = Some(eto.map_or(next, |curr| curr.min(next)));
        }
      }
    }
    if !self.rtp_transceivers.is_empty()
      && let Some(dtmf) = self.dtmf_timeout()
    {
      eto = Some(eto.map_or(dtmf, |curr| curr.min(dtmf)));
    }
    // Data channel DATA held to its share of the estimate (RFC 8836 2, 6a).
    if self.data_channel_coupling.bounded
      && let Some(data) = self.data_channel_coupling_timeout()
    {
      eto = Some(eto.map_or(data, |curr| curr.min(data)));
    }
    if self.streams.inner.is_some() {
      if let Some(turn) = self.turn_poll_timeout() {
        eto = Some(eto.map_or(turn, |curr| curr.min(turn)));
      }
      if let Some(srflx) = self.srflx_poll_timeout() {
        eto = Some(eto.map_or(srflx, |curr| curr.min(srflx)));
      }
      if let Some(nat64) = self.nat64_poll_timeout() {
        eto = Some(eto.map_or(nat64, |curr| curr.min(nat64)));
      }
      if let Some(grace) = self.conclusion_timeout() {
        eto = Some(eto.map_or(grace, |curr| curr.min(grace)));
      }
    }
    if let Some(wait) = self.srtp_rekeying_wait_timeout() {
      eto = Some(eto.map_or(wait, |curr| curr.min(wait)));
    }
    eto
  }

  fn close(&mut self) -> Result<(), Self::Error> {
    crate::observability::enter_connection_span!(self);
    // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #1)
    if self.peer_connection_state == RTCPeerConnectionState::Closed {
      return Ok(());
    }

    // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #3)
    self.signaling_state = RTCSignalingState::Closed;

    // Tell the peer before tearing anything down, so it can close at once instead of waiting
    // for its ICE consent checks to time out (rtc#255). During this flush the SCTP handler
    // sends the data it still holds and then an ABORT for each association (W3C close():
    // "tear down the underlying SCTP association by sending an SCTP ABORT chunk"), and the
    // DTLS handler queues a close_notify behind them, so nothing pending is dropped or sent
    // after it. They are routed now because closing the ICE handler below forgets the
    // selected candidate pair every outbound packet is addressed with; the packets wait in
    // `write_outs` for the caller's next `poll_write`.
    let now = self.pipeline_context.now;
    // RFC 3550 6.6: the SSRCs of a participant that leaves say BYE.
    self.get_interceptor_handler().request_goodbye(now);
    self.get_sctp_handler().request_abort();
    // Every transport's DTLS association says close_notify.
    for id in self.pipeline_context.transports.ids() {
      self.with_transport(id, |pc| pc.get_dtls_handler().request_close(now));
    }
    self.flush_writes();
    // The engine's TCP connections carry what was just queued, then close.
    self.close_streams();
    // Its DTLS associations to TURN servers say close_notify.
    self.close_turn_dtls();

    // Close handlers in reverse order (Endpoint→Interceptor→SRTP→DataChannel→SCTP→
    // DTLS→ICE→Demuxer) so that higher-level protocols (DataChannels, SCTP) shut down
    // before the transports they depend on (DTLS, ICE).
    // Collect all errors instead of short-circuiting so every handler gets a chance
    // to clean up even if an earlier one fails. (Brainwires fork; see FORK.md.)
    let mut close_errs: Vec<Error> = vec![];
    process_handler_list!(call_macro: process_handler!(self, handler, {
            if let Err(e) = handler.close() {
                close_errs.push(e);
            }
        }), [get_endpoint_handler, get_interceptor_handler]);
    // Each transport's SRTP, DTLS and ICE, the SCTP association's between them.
    for id in self.pipeline_context.transports.ids() {
      let carries_data =
        id == self.pipeline_context.transports.data_transport_id();
      let errs = self.with_transport(id, |pc| {
        let mut errs: Vec<Error> = vec![];
        process_handler_list!(call_macro: process_handler!(pc, handler, {
                    if let Err(e) = handler.close() {
                        errs.push(e);
                    }
                }), [get_srtp_handler]);
        if carries_data {
          process_handler_list!(call_macro: process_handler!(pc, handler, {
                        if let Err(e) = handler.close() {
                            errs.push(e);
                        }
                    }), [get_datachannel_handler, get_sctp_handler]);
        }
        process_handler_list!(call_macro: process_handler!(pc, handler, {
                    if let Err(e) = handler.close() {
                        errs.push(e);
                    }
                }), [get_dtls_handler, get_ice_handler]);
        errs
      });
      close_errs.extend(errs);
    }
    process_handler_list!(call_macro: process_handler!(self, handler, {
            if let Err(e) = handler.close() {
                close_errs.push(e);
            }
        }), [get_demuxer_handler]);
    // The connection's DTLS session (RFC 5764 section 3), if it has one: the tickets its
    // client side holds and the keys its server side seals tickets under are wiped now,
    // not when the connection is dropped.
    if let Some(group) = self.dtls_transport().resumption() {
      group.close();
    }

    // W3C WebRTC §close shutdown work is implemented in individual handler close() methods:
    //   InterceptorHandler::close() → interceptor.close()
    //   DataChannelHandler::close() → closes all RTCDataChannelInternal instances
    //   SctpHandler::close()        → closes all SCTP associations + endpoint
    //   DtlsHandler::close()        → dtls_transport.stop()
    //   IceHandler::close()         → ice_transport.agent.close()

    // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (steps #6 to #11): every
    // transceiver is stopped, and the transports' and the connection's states become
    // "closed", all without an event.
    for transceiver in &mut self.rtp_transceivers {
      if !transceiver.is_stopped()
        && let Err(err) =
          transceiver.stop(&self.media_engine, &mut *self.interceptor)
      {
        close_errs.push(err);
      }
    }
    // Step 7: every data channel's [[ReadyState]] becomes "closed", without the closing
    // procedure and without an event.
    for channel in self.data_channels.values_mut() {
      channel.ready_state = crate::data_channel::RTCDataChannelState::Closed;
    }
    for id in self.pipeline_context.transports.ids() {
      self.with_transport(id, |pc| {
                pc.ice_transport_mut().ice_connection_state =
                    crate::peer_connection::state::ice_connection_state::RTCIceConnectionState::Closed;
            });
    }
    self.peer_connection_state = RTCPeerConnectionState::Closed;
    self.close_announced_states();

    flatten_errs(close_errs)
  }
}

#[cfg(test)]
mod handler_test {
  use std::net::Ipv4Addr;
  use std::time::Duration;

  use bytes::BytesMut;
  use sansio::Protocol;
  use shared::TransportContext;
  use shared::TransportProtocol;

  use super::*;
  use crate::data_channel::message::RTCDataChannelMessage;
  use crate::peer_connection::RTCPeerConnectionBuilder;
  use crate::peer_connection::event::RTCDataChannelEvent;

  /// Media must be drainable while data-channel output is held back.
  ///
  /// That is the whole point of the split: back-pressure is applied by declining to drain
  /// the data-channel queue, and while both kinds shared one queue that also stopped media.
  /// A slow signalling channel froze video on the same connection for as long as it stalled.
  #[test]
  fn media_drains_while_data_channel_output_is_held_back() {
    let base = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(base)
      .expect("build peer connection");

    // Media outnumbering data, the shape of a real SFU connection.
    for i in 0..10 {
      let message = if i % 5 == 0 {
        RTCMessage::DataChannelMessage(0, RTCDataChannelMessage::default())
      } else {
        RTCMessage::RtpPacket(
          Default::default(),
          ::rtp::packet::Packet::default(),
        )
      };
      let tagged = TaggedRTCMessage { now: base, message };
      match tagged.message {
        RTCMessage::DataChannelMessage(..) => {
          pc.pipeline_context.data_read_outs.push_back(tagged)
        }
        _ => pc.pipeline_context.media_read_outs.push_back(tagged),
      }
    }

    // Drain media only — as a caller applying data-channel back-pressure would.
    let mut media = 0;
    while let Some(msg) = pc.poll_media_read() {
      assert!(
        !matches!(msg.message, RTCMessage::DataChannelMessage(..)),
        "poll_media_read must never yield data-channel output"
      );
      media += 1;
    }

    assert_eq!(
      media, 8,
      "all media must be deliverable while data is held back"
    );
    assert_eq!(
      pc.pipeline_context.data_read_outs.len(),
      2,
      "held-back data-channel output must stay queued — its length is the signal the \
             SCTP drain is bounded against, so losing it would drop the back-pressure"
    );

    // And releasing it hands over exactly what was held.
    let mut data = 0;
    while let Some(msg) = pc.poll_data_read() {
      assert!(matches!(msg.message, RTCMessage::DataChannelMessage(..)));
      data += 1;
    }
    assert_eq!(data, 2);
  }

  /// `poll_read` still yields both kinds, so the callers that predate the split — 58 files
  /// across tests and examples — behave exactly as before.
  #[test]
  fn poll_read_still_yields_both_kinds() {
    let base = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(base)
      .expect("build peer connection");

    pc.pipeline_context
      .data_read_outs
      .push_back(TaggedRTCMessage {
        now: base,
        message: RTCMessage::DataChannelMessage(
          0,
          RTCDataChannelMessage::default(),
        ),
      });
    pc.pipeline_context
      .media_read_outs
      .push_back(TaggedRTCMessage {
        now: base,
        message: RTCMessage::RtpPacket(
          Default::default(),
          ::rtp::packet::Packet::default(),
        ),
      });

    let mut kinds = vec![];
    while let Some(msg) = pc.poll_read() {
      kinds.push(matches!(msg.message, RTCMessage::DataChannelMessage(..)));
    }
    assert_eq!(kinds.len(), 2, "poll_read must still drain everything");
    assert!(kinds.contains(&true) && kinds.contains(&false));
  }

  /// The instant the application supplies on `handle_write` is the one the core stamps the
  /// resulting internal message with — not a reading the core took for itself. Before C3-03
  /// the public `Win` was a bare `RTCMessage`, so this entry point had no time source and
  /// stamped `Instant::now()`.
  #[test]
  fn handle_write_stamps_from_the_caller_not_the_clock() {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let mut pc = RTCPeerConnectionBuilder::new()
      .build(t(0))
      .expect("a default peer connection builds");

    pc.handle_write(TaggedRTCMessage {
      now: t(5),
      message: RTCMessage::DataChannelMessage(
        1,
        RTCDataChannelMessage {
          is_string: true,
          data: BytesMut::from(&b"hello"[..]),
        },
      ),
    })
    .expect("handle_write queues the message");

    let queued = pc
      .pipeline_context
      .datachannel_handler_context
      .pending_writes
      .front()
      .expect("the message reaches the data channel handler");

    assert_eq!(
      queued.now,
      t(5),
      "the internal message carries the caller's instant, not an ambient reading"
    );
    assert_ne!(queued.now, t(0), "and not the construction instant either");
  }

  /// The open of a negotiated data channel is queued as a read message while
  /// `SCTPHandshakeComplete` is being handled, i.e. inside `poll_event`. That same `poll_event`
  /// call must return the `OnOpen`: the async `webrtc` driver drains events until `poll_event`
  /// returns `None` and then waits for the next packet or timer.
  #[test]
  fn negotiated_channel_opens_within_the_same_poll_event() {
    use crate::data_channel::RTCDataChannelInit;
    use crate::peer_connection::event::TaggedRTCEventInternal;
    use crate::peer_connection::transport::RTCDtlsRole;

    let base = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(base)
      .expect("a default peer connection builds");
    let id = pc
      .create_data_channel(
        "negotiated",
        Some(RTCDataChannelInit {
          negotiated: Some(1),
          ..Default::default()
        }),
      )
      .expect("a negotiated data channel is created")
      .id();

    // Drain what creating the channel raised (`OnNegotiationNeeded`): an unrelated event
    // returned alongside would keep the loop below polling and hide a stuck open.
    while pc.poll_event().is_some() {}

    // Resolved by the DTLS handshake, which precedes the association.
    pc.dtls_transport_mut().dtls_role = RTCDtlsRole::Client;

    // What the SCTP handler emits once the association is up.
    pc.pipeline_context
      .sctp_handler_context
      .event_outs
      .push_back(TaggedRTCEventInternal {
        now: base,
        event: RTCEventInternal::SCTPHandshakeComplete(0),
      });

    let mut opened = false;
    while let Some(event) = pc.poll_event() {
      if matches!(
          event,
          RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(opened_id)) if opened_id == id
      ) {
        opened = true;
      }
    }
    assert!(
      opened,
      "the open must not wait for the next incoming packet"
    );
  }

  /// Check that messages in the `read_out` queues don't get stuck until the next incoming packet triggers `handle_read`.
  #[test]
  fn pump_read_outs() {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let mut pc = RTCPeerConnectionBuilder::new()
      .build(t(0))
      .expect("a default peer connection builds");

    // drop a message into the data channel handler read outs, like DataChannel::emit_data_channel_opened() does
    pc.pipeline_context
      .datachannel_handler_context
      .read_outs
      .push_back(TaggedRTCMessageInternal {
        now: t(5),
        transport: TransportContext {
          local_addr: (Ipv4Addr::LOCALHOST, 0).into(),
          peer_addr: (Ipv4Addr::LOCALHOST, 0).into(),
          transport_protocol: TransportProtocol::UDP,
          ecn: None,
        },
        message: RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
          ApplicationMessage {
            data_channel_id: 42,
            data_channel_event: DataChannelEvent::Open,
          },
        )),
      });

    // call `poll_read` to pump the read outs
    let msg = pc.poll_read();
    assert!(
      msg.is_none(),
      "The message should be consumed by the enpoint handler"
    );

    // we should get a channel opened event
    let event = pc.poll_event().expect("should have an event");
    assert!(matches!(
      event,
      RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(42))
    ));
  }
}

#[cfg(test)]
mod write_pass_tests {
  use std::time::Duration;

  use bytes::BytesMut;
  use sansio::Protocol;

  use super::EVENT_PASSES_LEFT_OUT;
  use super::FORCE_PASSES;
  use super::READ_PASSES_LEFT_OUT;
  use super::WRITE_PASSES;
  use super::WRITE_PASSES_RUN;
  use crate::peer_connection::RTCPeerConnection;
  use crate::peer_connection::event::RTCDataChannelEvent;
  use crate::peer_connection::event::RTCPeerConnectionEvent;
  use crate::peer_connection::message::RTCMessage;
  use crate::peer_connection::util_test::Pair;
  use crate::peer_connection::util_test::new_pair;
  use crate::peer_connection::util_test::signal_pair;

  /// Draining `poll_write` runs the write pipeline once for what is queued and once more to
  /// find nothing, not once per datagram (issue #121): twenty data channel messages written
  /// at once leave as several datagrams after two passes.
  #[test]
  fn draining_writes_runs_the_write_pipeline_once_per_drain()
  -> shared::error::Result<()> {
    let (mut offerer, mut answerer) = new_pair()?;
    let id = offerer.create_data_channel("passes", None)?.id();
    signal_pair(&mut offerer, &mut answerer)?;
    let mut pair = Pair::new(offerer, answerer);
    let open = pair.run_until(Duration::from_secs(30), |pair| {
            pair.offerer_seen.events.iter().any(|event| {
                matches!(
                    event,
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(open))
                        if *open == id
                )
            })
        })?;
    assert!(open, "the channel opens");
    // Whatever the open left to send goes first.
    while pair.offerer.poll_write().is_some() {}

    let now = pair.now;
    let mut channel = pair.offerer.data_channel(id).expect("the channel");
    for _ in 0..20 {
      channel.send(now, BytesMut::from(&[7u8; 1000][..]))?;
    }
    WRITE_PASSES.with(|passes| passes.set(0));
    let mut datagrams = 0;
    while pair.offerer.poll_write().is_some() {
      datagrams += 1;
    }
    assert!(datagrams >= 2, "{datagrams} datagrams");
    assert_eq!(WRITE_PASSES.with(|passes| passes.get()), 2);
    Ok(())
  }

  /// Runs `pass` with every pass forced to run (`FORCE_PASSES`).
  fn forced<R>(pass: impl FnOnce() -> R) -> R {
    FORCE_PASSES.with(|force| force.set(true));
    let result = pass();
    FORCE_PASSES.with(|force| force.set(false));
    result
  }

  /// Wherever `pc` says a pass is not due, runs it anyway and checks that it hands nothing
  /// out; returns how many passes were checked so.
  fn left_out_passes_find_nothing(pc: &mut RTCPeerConnection) -> usize {
    let mut checked = 0;
    if !pc.write_pass_due() {
      let queued = pc.pipeline_context.write_outs.len();
      forced(|| pc.flush_writes());
      assert_eq!(
        pc.pipeline_context.write_outs.len(),
        queued,
        "a write pass left out would have written"
      );
      checked += 1;
    }
    if !pc.read_pass_due() {
      let queued = (
        pc.pipeline_context.media_read_outs.len(),
        pc.pipeline_context.data_read_outs.len(),
      );
      forced(|| pc.pump_reads(None));
      assert_eq!(
        (
          pc.pipeline_context.media_read_outs.len(),
          pc.pipeline_context.data_read_outs.len(),
        ),
        queued,
        "a read pass left out would have read"
      );
      checked += 1;
    }
    if !pc.event_pass_due() {
      let raised = forced(|| {
        let mut raised = false;
        for id in pc.pipeline_context.transports.ids() {
          raised |= pc.with_transport(id, |pc| pc.pump_events_on_active());
        }
        raised
      });
      assert!(
        !raised,
        "an event sweep left out would have raised an event"
      );
      checked += 1;
    }
    checked
  }

  /// The passes the pipeline leaves out are exactly ones that would have done nothing, and
  /// nothing is starved: at every turn of a pair that connects, opens a channel, exchanges
  /// messages and runs its timers (output a timeout queued included: the check runs right
  /// after each `handle_timeout`, before anything is drained), a pass that is not due, run
  /// anyway, hands nothing out; a message written is always due to be written; every
  /// message arrives.
  #[test]
  fn passes_left_out_would_have_done_nothing() -> shared::error::Result<()> {
    let (mut offerer, mut answerer) = new_pair()?;
    let id = offerer.create_data_channel("quiet", None)?.id();
    signal_pair(&mut offerer, &mut answerer)?;
    let mut pair = Pair::new(offerer, answerer);
    let mut checked = 0;
    let mut sent = 0;
    WRITE_PASSES.with(|passes| passes.set(0));
    WRITE_PASSES_RUN.with(|passes| passes.set(0));
    READ_PASSES_LEFT_OUT.with(|passes| passes.set(0));
    EVENT_PASSES_LEFT_OUT.with(|passes| passes.set(0));
    pair.run_until(Duration::from_secs(20), |pair| {
            checked += left_out_passes_find_nothing(&mut pair.offerer);
            checked += left_out_passes_find_nothing(&mut pair.answerer);
            let open = pair.offerer_seen.events.iter().any(|event| {
                matches!(
                    event,
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(open))
                        if *open == id
                )
            });
            if open && sent < 40 {
                let now = pair.now;
                pair.offerer
                    .data_channel(id)
                    .expect("the channel")
                    .send(now, BytesMut::from(&[sent as u8; 300][..]))
                    .expect("send");
                sent += 1;
                // An input reaches its handler: the write pass is due.
                assert!(pair.offerer.write_pass_due(), "a message written is due");
            }
            false
        })?;
    let skipped = WRITE_PASSES.with(|passes| passes.get())
      - WRITE_PASSES_RUN.with(|passes| passes.get());
    assert!(checked > 0, "no pass was ever left out");
    // In steady state (connected, the channel open, its messages and the timers of
    // ICE consent and SCTP running) each kind of pass is left out.
    assert!(skipped > 0, "no write pass was ever left out");
    assert!(
      READ_PASSES_LEFT_OUT.with(|passes| passes.get()) > 0,
      "no read pass was ever left out"
    );
    assert!(
      EVENT_PASSES_LEFT_OUT.with(|passes| passes.get()) > 0,
      "no event sweep was ever left out"
    );
    assert_eq!(sent, 40, "the channel opened");
    let received = pair
      .answerer_seen
      .reads
      .iter()
      .filter(|message| matches!(message, RTCMessage::DataChannelMessage(..)))
      .count();
    assert_eq!(received, sent, "every message arrived");
    Ok(())
  }
}

#[cfg(test)]
mod close_tests {
  use sansio::Protocol;

  use super::*;
  use crate::peer_connection::RTCPeerConnectionBuilder;

  #[test]
  fn close_transitions_to_closed_state() {
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(std::time::Instant::now())
      .unwrap();
    assert_ne!(pc.peer_connection_state, RTCPeerConnectionState::Closed);
    assert_ne!(pc.signaling_state, RTCSignalingState::Closed);

    pc.close().unwrap();

    assert_eq!(pc.peer_connection_state, RTCPeerConnectionState::Closed);
    assert_eq!(pc.signaling_state, RTCSignalingState::Closed);
  }

  #[test]
  fn close_is_idempotent() {
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(std::time::Instant::now())
      .unwrap();
    pc.close().unwrap();
    // Second close should be a no-op (early return for already-closed)
    pc.close().unwrap();
    assert_eq!(pc.peer_connection_state, RTCPeerConnectionState::Closed);
  }

  #[test]
  fn close_preserves_data_channels_in_map() {
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(std::time::Instant::now())
      .unwrap();
    // Create a data channel before closing
    let dc = pc.create_data_channel("test", None).unwrap();
    let dc_id = dc.id();
    assert!(pc.data_channels.contains(&dc_id));

    pc.close().unwrap();

    // Data channels must remain in the map so that public RTCDataChannel
    // methods (label(), ready_state(), etc.) which use unwrap() don't panic.
    assert!(
      pc.data_channels.contains(&dc_id),
      "data_channels map must not be cleared on close"
    );
  }

  #[test]
  fn close_with_data_channel_does_not_panic() {
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(std::time::Instant::now())
      .unwrap();
    let dc = pc.create_data_channel("my-dc", None).unwrap();
    let dc_id = dc.id();
    pc.close().unwrap();

    // After close, public accessors on the data channel must still work
    // (they unwrap() the map entry).
    let dc = pc.data_channel(dc_id).unwrap();
    assert_eq!(dc.label(), "my-dc");
    let _ = dc.ready_state();
  }
}
