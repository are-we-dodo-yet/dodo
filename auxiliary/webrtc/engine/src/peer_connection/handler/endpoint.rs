use std::collections::VecDeque;
use std::time::Instant;

use interceptor::Packet;
use log::debug;
use log::trace;
use log::warn;
use rustc_hash::FxHashMap;
use shared::TransportContext;
use shared::error::Error;
use shared::error::Result;

use crate::data_channel::RTCDataChannelId;
use crate::data_channel::message::RTCDataChannelMessage;
use crate::media_stream::track::MediaStreamTrackId;
use crate::peer_connection::configuration::media_engine::MIME_TYPE_RTX;
use crate::peer_connection::event::RTCEventInternal;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::event::TaggedRTCEventInternal;
use crate::peer_connection::event::data_channel_event::RTCDataChannelEvent;
use crate::peer_connection::message::internal::ApplicationMessage;
use crate::peer_connection::message::internal::DTLSMessage;
use crate::peer_connection::message::internal::DataChannelEvent;
use crate::peer_connection::message::internal::RTCMessageInternal;
use crate::peer_connection::message::internal::RTPMessage;
use crate::peer_connection::message::internal::TaggedRTCMessageInternal;
use crate::peer_connection::message::internal::TrackPacket;
use crate::rtp_transceiver::PayloadType;
use crate::rtp_transceiver::SSRC;
use crate::rtp_transceiver::internal::RTCRtpTransceiverInternal;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodec;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodingParameters;
use crate::rtp_transceiver::rtp_sender::rtp_codec::parse_rtx_apt;
use crate::statistics::accumulator::RTCStatsAccumulator;

/// Returns `true` if the given MIME type identifies a repair codec (RTX or FEC)
/// rather than a primary media codec. The check is case-insensitive and covers
/// all RTX variants (e.g. `video/rtx`, `audio/rtx`) as well as FEC types
/// (`video/ulpfec`, `video/flexfec`, `video/flexfec-03`). (Brainwires fork.)
pub(crate) fn is_repair_mime_type(mime_type: &str) -> bool {
  let Some((_, subtype)) = mime_type.rsplit_once('/') else {
    return false;
  };
  subtype.eq_ignore_ascii_case("rtx")
    || subtype.eq_ignore_ascii_case("ulpfec")
    || subtype.eq_ignore_ascii_case("flexfec")
    || subtype.eq_ignore_ascii_case("flexfec-03")
}

/// Returns `true` for a format that travels on a media stream's SSRC beside its codec without
/// being that codec: DTMF events (`telephone-event`, RFC 4733 section 2.1: they share the
/// audio stream's SSRC and timestamp space) and comfort noise (`CN`, RFC 3389). A packet of
/// such a format does not establish what the stream is sent with.
pub(crate) fn is_auxiliary_mime_type(mime_type: &str) -> bool {
  let Some((_, subtype)) = mime_type.rsplit_once('/') else {
    return false;
  };
  subtype.eq_ignore_ascii_case("telephone-event")
    || subtype.eq_ignore_ascii_case("cn")
}

/// The codec a repair flow (an RTX or FEC SSRC) is bound to the interceptors with: its
/// primary's, less the feedback that is addressed to a media stream. RFC 4588 6.3: "the
/// receiver MUST NOT send NACKs for the retransmission stream"; a picture loss indication or
/// a full intra request for a repair SSRC means nothing either. Transport-wide feedback
/// (`transport-cc`, `ack ccfb`) stays: repair packets are on the path like any other.
pub(crate) fn repair_flow_codec(codec: &RTCRtpCodec) -> RTCRtpCodec {
  let mut codec = codec.clone();
  codec
    .rtcp_feedback
    .retain(|feedback| feedback.typ != "nack" && feedback.typ != "ccm");
  codec
}

/// The most SSRCs [`SsrcOwners`] remembers; past it the cache starts over.
pub(crate) const MAX_CACHED_SSRC_OWNERS: usize = 1024;

/// Which transceiver owns an inbound SSRC, so a packet doesn't walk every transceiver to find out.
/// An entry is only a hint: it is re-checked on use, so a stale one costs a scan, never a wrong hit.
/// Bounded by [`MAX_CACHED_SSRC_OWNERS`]: SSRCs that stopped being owned are not otherwise removed.
#[derive(Default)]
#[allow(clippy::box_collection)]
pub(crate) struct SsrcOwners(Option<Box<FxHashMap<SSRC, usize>>>);

impl SsrcOwners {
  pub(crate) fn cached(
    &self,
    ssrc: SSRC,
    transceivers: &[RTCRtpTransceiverInternal],
    owns: fn(&RTCRtpTransceiverInternal, SSRC) -> bool,
  ) -> Option<usize> {
    let id = *self.0.as_ref()?.get(&ssrc)?;
    owns(transceivers.get(id)?, ssrc).then_some(id)
  }

  pub(crate) fn find(
    &mut self,
    ssrc: SSRC,
    transceivers: &[RTCRtpTransceiverInternal],
    owns: fn(&RTCRtpTransceiverInternal, SSRC) -> bool,
  ) -> Option<usize> {
    if let Some(id) = self.cached(ssrc, transceivers, owns) {
      return Some(id);
    }
    let id = transceivers.iter().position(|t| owns(t, ssrc))?;
    let map = self.0.get_or_insert_with(Box::default);
    if map.len() >= MAX_CACHED_SSRC_OWNERS {
      map.clear();
    }
    map.insert(ssrc, id);
    Some(id)
  }

  /// Forgets `ssrc`, e.g. when the stream it named was replaced.
  pub(crate) fn remove(&mut self, ssrc: SSRC) {
    if let Some(map) = self.0.as_mut() {
      map.remove(&ssrc);
    }
  }

  #[cfg(test)]
  pub(crate) fn len(&self) -> usize {
    self.0.as_deref().map_or(0, FxHashMap::len)
  }

  pub(crate) fn clear(&mut self) {
    self.0 = None;
  }
}

fn receiver_track_has_ssrc(
  transceiver: &RTCRtpTransceiverInternal,
  ssrc: SSRC,
) -> bool {
  transceiver
    .receiver()
    .as_ref()
    .is_some_and(|receiver| receiver.track().ssrcs().any(|s| s == ssrc))
}

#[derive(Default)]
pub(crate) struct EndpointMediaState {
  pub(crate) ssrc_owners: SsrcOwners,
  /// The sequence numbers each inbound stream delivered lately: a packet that arrives a
  /// second time (an RTX or NACK retransmission of one that arrived after all, a datagram
  /// the network duplicated) reaches the application once.
  pub(crate) delivered: FxHashMap<SSRC, DeliveredWindow>,
  /// RTP packets discarded because no receiver could take them (RFC 8830 section 3.1).
  pub(crate) discarded_rtp_packets: u64,
  /// RTP packets of a bound stream ignored for a payload type its m= section did not
  /// negotiate (RFC 3550 section 5.1).
  pub(crate) unnegotiated_payload_type_rtp_packets: u64,
  /// The SSRCs `OnUnassociatedRtpDiscarded` was fired for, at most
  /// [`MAX_DISCARD_REPORTED_SSRCS`].
  pub(crate) discard_reported_ssrcs: Vec<SSRC>,
}

#[derive(Default)]
pub(crate) struct EndpointHandlerContext {
  pub(crate) read_outs: VecDeque<TaggedRTCMessageInternal>,
  pub(crate) write_outs: VecDeque<TaggedRTCMessageInternal>,
  pub(crate) event_outs: VecDeque<TaggedRTCEventInternal>,
  /// Media-only SSRC ownership, duplicate-delivery windows, and discard counters; allocated
  /// lazily on first inbound RTP packet so DataChannel-only peers pay 0 bytes.
  pub(crate) media: Option<Box<EndpointMediaState>>,
}

impl EndpointHandlerContext {
  #[inline]
  pub(crate) fn media_mut(&mut self) -> &mut EndpointMediaState {
    self.media.get_or_insert_with(Default::default)
  }

  #[inline]
  pub(crate) fn discarded_rtp_packets(&self) -> u64 {
    self.media.as_ref().map_or(0, |m| m.discarded_rtp_packets)
  }

  #[inline]
  pub(crate) fn unnegotiated_payload_type_rtp_packets(&self) -> u64 {
    self
      .media
      .as_ref()
      .map_or(0, |m| m.unnegotiated_payload_type_rtp_packets)
  }

  #[inline]
  pub(crate) fn clear_ssrc_owners(&mut self) {
    if let Some(m) = self.media.as_mut() {
      m.ssrc_owners.clear();
    }
  }

  #[inline]
  pub(crate) fn remove_delivered(&mut self, ssrc: SSRC) {
    if let Some(m) = self.media.as_mut() {
      m.delivered.remove(&ssrc);
    }
  }
}

/// How many SSRCs get an `OnUnassociatedRtpDiscarded` event: a peer cannot make the
/// connection keep an unbounded set by sending from ever new SSRCs.
pub(crate) const MAX_DISCARD_REPORTED_SSRCS: usize = 64;
/// At most this many inbound streams are tracked for duplicates.
const MAX_DELIVERY_WINDOWS: usize = 1024;

/// The last [`DeliveredWindow::SPAN`] sequence numbers of a stream, and which of them were
/// delivered.
#[derive(Debug, Clone, Default)]
pub(crate) struct DeliveredWindow {
  highest: Option<u16>,
  bits: [u64; 16],
}

impl DeliveredWindow {
  const SPAN: u16 = 1024;

  fn slot(sequence_number: u16) -> (usize, u64) {
    let index = usize::from(sequence_number % Self::SPAN);
    (index / 64, 1 << (index % 64))
  }

  /// Whether `sequence_number` is delivered for the first time (and records it). One older
  /// than the window is let through: nothing is known about it.
  pub(crate) fn first_delivery(&mut self, sequence_number: u16) -> bool {
    let (word, bit) = Self::slot(sequence_number);
    let Some(highest) = self.highest else {
      self.highest = Some(sequence_number);
      self.bits[word] |= bit;
      return true;
    };
    let ahead = sequence_number.wrapping_sub(highest);
    if ahead != 0 && ahead < 0x8000 {
      for step in 1..=ahead.min(Self::SPAN) {
        let (w, b) = Self::slot(highest.wrapping_add(step));
        self.bits[w] &= !b;
      }
      self.highest = Some(sequence_number);
      self.bits[word] |= bit;
      return true;
    }
    if highest.wrapping_sub(sequence_number) >= Self::SPAN {
      return true;
    }
    let first = self.bits[word] & bit == 0;
    self.bits[word] |= bit;
    first
  }
}

/// EndpointHandler implements DataChannel/Media Endpoint handling
/// The transmits queue is now stored in RTCPeerConnection and passed by reference
pub(crate) struct EndpointHandler<'a> {
  ctx: &'a mut EndpointHandlerContext,
  rtp_transceivers: &'a mut Vec<RTCRtpTransceiverInternal>,
  stats: &'a mut RTCStatsAccumulator,
}

impl<'a> EndpointHandler<'a> {
  pub(crate) fn new(
    ctx: &'a mut EndpointHandlerContext,
    rtp_transceivers: &'a mut Vec<RTCRtpTransceiverInternal>,
    stats: &'a mut RTCStatsAccumulator,
  ) -> Self {
    EndpointHandler {
      ctx,
      rtp_transceivers,
      stats,
    }
  }

  pub(crate) fn name(&self) -> &'static str {
    "EndpointHandler"
  }
}

// Implement Protocol trait for message processing
impl<'a>
  sansio::Protocol<
    TaggedRTCMessageInternal,
    TaggedRTCMessageInternal,
    TaggedRTCEventInternal,
  > for EndpointHandler<'a>
{
  type Rout = TaggedRTCMessageInternal;
  type Wout = TaggedRTCMessageInternal;
  type Eout = TaggedRTCEventInternal;
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
    match msg.message {
      RTCMessageInternal::Dtls(DTLSMessage::DataChannel(message)) => {
        self.handle_dtls_message(msg.now, msg.transport, message)
      }
      RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(message))) => {
        self.handle_rtp_message(msg.now, msg.transport, message)
      }
      RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(message))) => {
        self.handle_rtcp_message(msg.now, msg.transport, message)
      }
      _ => {
        warn!("drop unsupported message from {}", msg.transport.peer_addr);
        Ok(())
      }
    }
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    self.ctx.read_outs.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
    self.ctx.write_outs.push_back(msg);
    Ok(())
  }

  fn poll_write(&mut self) -> Option<Self::Wout> {
    self.ctx.write_outs.pop_front()
  }

  fn handle_event(&mut self, evt: TaggedRTCEventInternal) -> Result<()> {
    crate::peer_connection::event::queue_event(&mut self.ctx.event_outs, evt);
    Ok(())
  }

  fn poll_event(&mut self) -> Option<Self::Eout> {
    self.ctx.event_outs.pop_front()
  }

  fn handle_timeout(&mut self, _now: Instant) -> Result<()> {
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    None
  }

  fn close(&mut self) -> Result<()> {
    Ok(())
  }
}

impl<'a> EndpointHandler<'a> {
  fn handle_dtls_message(
    &mut self,
    now: Instant,
    transport_context: TransportContext,
    message: ApplicationMessage,
  ) -> Result<()> {
    match message.data_channel_event {
      DataChannelEvent::Announced => {
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
          now,
          event: RTCEventInternal::RTCPeerConnectionEvent(
            RTCPeerConnectionEvent::OnDataChannel(
              RTCDataChannelEvent::OnDataChannel(message.data_channel_id),
            ),
          ),
        });
        Ok(())
      }
      DataChannelEvent::Open => self.handle_datachannel_open(
        now,
        transport_context,
        message.data_channel_id,
      ),
      DataChannelEvent::Message(data_channel_message) => self
        .handle_datachannel_message(
          now,
          transport_context,
          message.data_channel_id,
          data_channel_message,
        ),
      DataChannelEvent::Close => self.handle_datachannel_close(
        now,
        transport_context,
        message.data_channel_id,
      ),
    }
  }

  fn handle_rtp_message(
    &mut self,
    now: Instant,
    transport_context: TransportContext,
    mut rtp_packet: rtp::Packet,
  ) -> Result<()> {
    debug!("handle_rtp_message {}", transport_context.peer_addr);

    // RFC 4588: if this packet belongs to a retransmission (RTX) stream,
    // de-encapsulate it back into its primary stream before dispatching.
    // The RTX payload is `[OSN (2 bytes)][original RTP payload]`; the
    // recovered packet carries the primary SSRC, the original payload type
    // (resolved via the RTX codec's `apt=`) and the original sequence number
    // (OSN), while keeping the timestamp/marker/extensions "as is". RTX
    // receive statistics are tracked upstream in the interceptor handler
    // (using the RTX SSRC), so they are not touched here.
    let is_primary = self
      .ctx
      .media_mut()
      .ssrc_owners
      .cached(
        rtp_packet.header.ssrc,
        self.rtp_transceivers,
        receiver_track_has_ssrc,
      )
      .is_some();
    if !is_primary
      && let Some((primary_ssrc, primary_payload_type)) = self
        .rtx_primary_for(rtp_packet.header.ssrc, rtp_packet.header.payload_type)
    {
      let recovered =
        deencapsulate_rtx(&mut rtp_packet, primary_ssrc, primary_payload_type);
      if !recovered {
        // RTX packet with no OSN header (e.g. a padding-only bandwidth-probe
        // packet, RFC 4588 §4): nothing to recover.
        trace!(
          "drop rtx packet ssrc = {} without OSN payload",
          rtp_packet.header.ssrc
        );
        return Ok(());
      }
    }

    let ssrc = rtp_packet.header.ssrc;

    // RFC 3550 section 5.1: "A receiver MUST ignore packets with payload types that it
    // does not understand." The first packet of a stream binds it only with a negotiated
    // payload type (`InterceptorHandler::bind_declared_ssrc`); a later one is held to the
    // same set here.
    if !self.payload_type_negotiated(ssrc, rtp_packet.header.payload_type) {
      debug!(
        "drop rtp packet ssrc = {} with payload type {} not negotiated for it",
        ssrc, rtp_packet.header.payload_type
      );
      self.ctx.media_mut().unnegotiated_payload_type_rtp_packets += 1;
      return Ok(());
    }

    // RFC 7587 section 4.1 (and RFC 3550 section 6.4.1's duplicates): the receiver is
    // "prepared to receive duplicate RTP packets" and passes at most one copy on. A
    // retransmission whose original arrived too, or an original after its retransmission,
    // is a duplicate past SRTP's replay window (they were different SRTP packets); it
    // went through the chain, so the congestion feedback still saw it arrive.
    let delivered = &mut self.ctx.media_mut().delivered;
    if delivered.len() < MAX_DELIVERY_WINDOWS || delivered.contains_key(&ssrc) {
      let window = delivered.entry(ssrc).or_default();
      if !window.first_delivery(rtp_packet.header.sequence_number) {
        debug!(
          "drop rtp packet ssrc = {} seq = {}: delivered already",
          ssrc, rtp_packet.header.sequence_number
        );
        return Ok(());
      }
    }

    // The packet was counted on its stream when it arrived, before the interceptor chain
    // (`InterceptorHandler::handle_read`).
    if let Some(track_id) = self.find_track_id(ssrc, Some(&rtp_packet.header)) {
      self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
        now,
        transport: transport_context,
        message: RTCMessageInternal::Rtp(RTPMessage::TrackPacket(
          TrackPacket {
            track_id,
            packet: Packet::Rtp(rtp_packet),
          },
        )),
      });
    } else if self.is_early_repair(rtp_packet.header.payload_type) {
      // A repair packet (RTX, FEC) that arrives before the stream it repairs: while
      // this endpoint's offer is pending (the answer's `a=ssrc-group` has not arrived),
      // or for a section whose streams are not signalled (RFC 9143 section 9.2; a
      // browser's bandwidth probes on its RTX SSRC come before its first frame). There
      // is nothing to repair yet. It is not unassociated media (RFC 8830 section 3.1):
      // its payload type names the section and a repair format of it, and nothing of
      // the stream is lost with it.
      trace!(
        "drop repair packet ssrc = {ssrc} that precedes its stream and the answer"
      );
    } else {
      // RFC 8830 section 3.1: media that cannot be associated is not buffered; the
      // application is told that it was discarded.
      debug!("drop rtp packet ssrc = {}", ssrc);
      let media = self.ctx.media_mut();
      media.discarded_rtp_packets += 1;
      let report = !media.discard_reported_ssrcs.contains(&ssrc)
        && media.discard_reported_ssrcs.len() < MAX_DISCARD_REPORTED_SSRCS;
      if report {
        media.discard_reported_ssrcs.push(ssrc);
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
          now,
          event: RTCEventInternal::RTCPeerConnectionEvent(
            RTCPeerConnectionEvent::OnUnassociatedRtpDiscarded(ssrc),
          ),
        });
      }
    }
    Ok(())
  }

  fn handle_rtcp_message(
    &mut self,
    now: Instant,
    transport_context: TransportContext,
    rtcp_packets: Vec<Box<dyn rtcp::Packet>>,
  ) -> Result<()> {
    debug!("handle_rtcp_message {}", transport_context.peer_addr);

    // RFC 3550 6.1: a compound packet is several packets in one datagram, and each is
    // about its own sources. Every one is delivered with the track it concerns: the
    // receiver whose stream a sender report, SDES or BYE names, the sender a report block
    // or a feedback message is about. A packet that concerns several tracks goes to each;
    // one that concerns none (an empty receiver report, an SDES for an unknown source) is
    // the interceptors' business alone and stops here.
    let mut by_track: Vec<(MediaStreamTrackId, Vec<Box<dyn rtcp::Packet>>)> =
      vec![];
    for rtcp_packet in &rtcp_packets {
      let mut track_ids: Vec<MediaStreamTrackId> = vec![];
      for ssrc in rtcp_packet.destination_ssrc() {
        if let Some(track_id) = self.find_track_id(ssrc, None)
          && !track_ids.contains(&track_id)
        {
          track_ids.push(track_id);
        }
      }
      for track_id in track_ids {
        match by_track.iter_mut().find(|(id, _)| *id == track_id) {
          Some((_, packets)) => packets.push(rtcp_packet.clone()),
          None => by_track.push((track_id, vec![rtcp_packet.clone()])),
        }
      }
    }

    if by_track.is_empty() {
      debug!("drop rtcp packet: it names no stream of a track");
    }
    for (track_id, packets) in by_track {
      self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
        now,
        transport: transport_context,
        message: RTCMessageInternal::Rtp(RTPMessage::TrackPacket(
          TrackPacket {
            track_id,
            packet: Packet::Rtcp(packets),
          },
        )),
      });
    }

    Ok(())
  }

  fn handle_datachannel_open(
    &mut self,
    now: Instant,
    transport_context: TransportContext,
    data_channel_id: RTCDataChannelId,
  ) -> Result<()> {
    debug!("data channel is open for {:?}", transport_context);
    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
      now,
      event: RTCEventInternal::RTCPeerConnectionEvent(
        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(
          data_channel_id,
        )),
      ),
    });

    Ok(())
  }

  fn handle_datachannel_close(
    &mut self,
    now: Instant,
    transport_context: TransportContext,
    data_channel_id: RTCDataChannelId,
  ) -> Result<()> {
    debug!("data channel is close for {:?}", transport_context);
    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
      now,
      event: RTCEventInternal::RTCPeerConnectionEvent(
        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(
          data_channel_id,
        )),
      ),
    });

    Ok(())
  }

  fn handle_datachannel_message(
    &mut self,
    now: Instant,
    transport_context: TransportContext,
    data_channel_id: RTCDataChannelId,
    data_channel_message: RTCDataChannelMessage,
  ) -> Result<()> {
    debug!("data channel recv message for {:?}", transport_context);
    self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
      now,
      transport: transport_context,
      message: RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
        ApplicationMessage {
          data_channel_id,
          data_channel_event: DataChannelEvent::Message(data_channel_message),
        },
      )),
    });

    Ok(())
  }

  /// RFC 4588: resolves a retransmission (RTX) SSRC to the primary stream it repairs.
  ///
  /// Returns `(primary_ssrc, primary_payload_type)` when `rtx_ssrc` matches the
  /// RTX SSRC of one of this endpoint's receive codings (declared via
  /// `a=ssrc-group:FID <primary> <rtx>` in the remote SDP, RFC 5576). The
  /// original payload type is resolved from the negotiated RTX codec's `apt=`
  /// parameter, looked up by the packet's RTX `payload_type`. Returns `None`
  /// (leaving the packet to be handled as a regular RTP packet) when the SSRC
  /// is not a known RTX SSRC or the `apt` mapping cannot be resolved.
  fn rtx_primary_for(
    &self,
    rtx_ssrc: SSRC,
    rtx_payload_type: PayloadType,
  ) -> Option<(SSRC, PayloadType)> {
    self.rtp_transceivers.iter().find_map(|transceiver| {
      let receiver = transceiver.receiver().as_ref()?;
      resolve_rtx_primary(
        receiver.get_coding_parameters(),
        receiver.receivable_codecs(),
        rtx_ssrc,
        rtx_payload_type,
      )
    })
  }

  // crosscheck with RTCPeerConnection::start_rtp, since remote tracks(RTCRtpCodingParameters) are added in it
  //
  // A pure lookup. Establishing a stream — resolving its codec from the arriving payload type,
  // binding it to the interceptors, creating its accumulator and firing `OnTrack` — happens in
  // `StreamEstablisher`, driven by the interceptor handler *before* the chain sees the packet.
  // By the time a packet reaches here the SSRC is registered on the receiver's track, so all
  // that is left is to name the track it belongs to.
  /// Whether `payload_type` is one the receiver that owns `ssrc` negotiated: the payload
  /// types of its receive codecs, the negotiated set of its m= section, and while a local
  /// offer is pending the payload types it lists for the section (RFC 3264 section 5.1: a
  /// remote that adopts a new codec from a renegotiating offer may send it before this
  /// endpoint has the answer; `RTCRtpReceiverInternal::receivable_codecs`). An SSRC no
  /// receiver owns, or a receiver with no codecs yet, is left to [`Self::find_track_id`].
  fn payload_type_negotiated(
    &mut self,
    ssrc: SSRC,
    payload_type: PayloadType,
  ) -> bool {
    let Some(id) = self.ctx.media_mut().ssrc_owners.find(
      ssrc,
      self.rtp_transceivers,
      receiver_track_has_ssrc,
    ) else {
      return true;
    };
    let Some(receiver) = self.rtp_transceivers[id].receiver() else {
      return true;
    };
    let mut codecs = receiver.receivable_codecs().peekable();
    codecs.peek().is_none()
      || codecs.any(|codec| codec.payload_type == payload_type)
  }

  /// Whether `payload_type` is a repair format (RTX, FEC) of a section a pending local
  /// offer lists, or of a section whose receiver has no original stream yet (its SSRCs not
  /// signalled, RFC 9143 section 9.2: the stream it would repair has not arrived).
  fn is_early_repair(&self, payload_type: PayloadType) -> bool {
    self.rtp_transceivers.iter().any(|transceiver| {
      transceiver.receiver().as_ref().is_some_and(|receiver| {
        (receiver.has_offered()
          || receiver
            .get_coding_parameters()
            .iter()
            .all(|coding| coding.ssrc.is_none()))
          && receiver.receivable_codecs().any(|codec| {
            codec.payload_type == payload_type
              && is_repair_mime_type(&codec.rtp_codec.mime_type)
          })
      })
    })
  }

  fn find_track_id(
    &mut self,
    ssrc: SSRC,
    rtp_header: Option<&rtp::Header>,
  ) -> Option<MediaStreamTrackId> {
    if let Some(id) = self.ctx.media_mut().ssrc_owners.find(
      ssrc,
      self.rtp_transceivers,
      receiver_track_has_ssrc,
    ) && let Some(receiver) = self.rtp_transceivers[id].receiver()
    {
      // W3C webrtc 5.4 "stop sending and receiving": a stopping or stopped
      // transceiver's receiver receives no more media.
      // draft-ietf-avtcore-rtp-sframe-03 section 6: an offerer whose SFrame offer was
      // answered without it discards what it receives in the section.
      if rtp_header.is_some()
        && (self.rtp_transceivers[id].stopped()
          || self.rtp_transceivers[id].sframe_refused())
      {
        return None;
      }
      return Some(receiver.track().track_id().clone());
    }

    // No receiver owns this ssrc. For inbound RTCP (no rtp_header) it may be feedback
    // (PLI/FIR/RR) about one of our *senders* — e.g. a subscriber's keyframe request for
    // a forwarded stream. Surface it tagged with the sender's track id so the
    // application (an SFU) can relay the feedback upstream to the publisher. RTP media
    // is never inbound on a sender, so this branch is RTCP-only.
    if rtp_header.is_none()
      && let Some(track_id) =
        self.rtp_transceivers.iter().find_map(|transceiver| {
          transceiver.sender().as_ref().and_then(|sender| {
            let track = sender.track();
            track
              .ssrcs()
              .any(|track_ssrc| track_ssrc == ssrc)
              .then(|| track.track_id().clone())
          })
        })
    {
      return Some(track_id);
    }

    trace!(
      "no track id for {:?} for {} packet",
      ssrc,
      if rtp_header.is_some() { "RTP" } else { "RTCP" }
    );
    None
  }
}

/// RFC 4588: resolve a single receiver's coding/codec state to the primary
/// stream that an RTX packet (`rtx_ssrc`, `rtx_payload_type`) repairs.
///
/// Returns `(primary_ssrc, primary_payload_type)` when `rtx_ssrc` is the RTX
/// SSRC of one of `coding_parameters` (declared via `a=ssrc-group:FID <primary>
/// <rtx>`, RFC 5576) and the original payload type can be resolved from the
/// matching RTX codec's `apt=` parameter (looked up by `rtx_payload_type`).
/// Returns `None` when the SSRC is not a known RTX SSRC or the `apt` mapping
/// cannot be resolved.
pub(crate) fn resolve_rtx_primary<'a>(
  coding_parameters: &[RTCRtpCodingParameters],
  codec_preferences: impl IntoIterator<Item = &'a RTCRtpCodecParameters>,
  rtx_ssrc: SSRC,
  rtx_payload_type: PayloadType,
) -> Option<(SSRC, PayloadType)> {
  // Associate the RTX SSRC with its primary stream via the FID group recorded
  // in the coding parameters.
  let primary_ssrc = coding_parameters.iter().find_map(|coding| {
    match (&coding.rtx, coding.ssrc) {
      (Some(rtx), Some(primary_ssrc)) if rtx.ssrc == rtx_ssrc => {
        Some(primary_ssrc)
      }
      _ => None,
    }
  })?;

  // Resolve the original payload type from the negotiated RTX codec's `apt=`
  // parameter.
  let primary_payload_type =
    codec_preferences.into_iter().find_map(|codec| {
      if codec.payload_type == rtx_payload_type
        && codec
          .rtp_codec
          .mime_type
          .eq_ignore_ascii_case(MIME_TYPE_RTX)
      {
        parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line)
      } else {
        None
      }
    })?;

  Some((primary_ssrc, primary_payload_type))
}

/// RFC 4588 §4: recover the original RTP packet carried inside an RTX packet.
///
/// The retransmission payload is `[OSN: u16 big-endian][original RTP payload]`,
/// where OSN "MUST be set to the sequence number of the associated original RTP
/// packet" (RFC 4588 §4). On success the packet is rewritten in place to look
/// like the original: the SSRC becomes `primary_ssrc`, the payload type becomes
/// `primary_payload_type` (the `apt`), the sequence number becomes the OSN, and
/// the 2-byte OSN header is stripped from the payload. The timestamp, marker and
/// CSRC list are already carried "as is" by the RTX packet per RFC 4588 §4 and
/// are left untouched; any original RTP padding was removed by the sender before
/// retransmission, so the padding flag is cleared.
///
/// Returns `false` without modifying the packet when the payload is shorter than
/// the 2-byte OSN header (e.g. a padding-only bandwidth-probe packet).
pub(crate) fn deencapsulate_rtx(
  packet: &mut rtp::Packet,
  primary_ssrc: SSRC,
  primary_payload_type: PayloadType,
) -> bool {
  if packet.payload.len() < 2 {
    return false;
  }

  let original_sequence_number =
    u16::from_be_bytes([packet.payload[0], packet.payload[1]]);
  packet.header.ssrc = primary_ssrc;
  packet.header.payload_type = primary_payload_type;
  packet.header.sequence_number = original_sequence_number;
  packet.header.padding = false;
  packet.payload = packet.payload.slice(2..);

  true
}

#[cfg(test)]
mod rtx_test {
  use bytes::Bytes;
  use shared::TransportProtocol;

  use super::EndpointHandler;
  use super::EndpointHandlerContext;
  use super::Instant;
  use super::Packet;
  use super::RTCEventInternal;
  use super::RTCMessageInternal;
  use super::RTCPeerConnectionEvent;
  use super::RTCRtpCodecParameters;
  use super::RTCRtpCodingParameters;
  use super::RTCRtpTransceiverInternal;
  use super::RTPMessage;
  use super::TrackPacket;
  use super::TransportContext;
  use super::deencapsulate_rtx;
  use super::resolve_rtx_primary;
  use crate::media_stream::track::MediaStreamTrack;
  use crate::rtp_transceiver::RTCRtpTransceiverDirection;
  use crate::rtp_transceiver::RTCRtpTransceiverInit;
  use crate::rtp_transceiver::rtp_sender::RTCRtpCodec;
  use crate::rtp_transceiver::rtp_sender::RTCRtpEncodingParameters;
  use crate::rtp_transceiver::rtp_sender::RTCRtpRtxParameters;
  use crate::rtp_transceiver::rtp_sender::RtpCodecKind;
  use crate::statistics::accumulator::RTCStatsAccumulator;

  fn coding(
    primary_ssrc: u32,
    rtx_ssrc: Option<u32>,
  ) -> RTCRtpCodingParameters {
    RTCRtpCodingParameters {
      rid: String::new(),
      ssrc: Some(primary_ssrc),
      rtx: rtx_ssrc.map(|ssrc| RTCRtpRtxParameters { ssrc }),
      fec: None,
      ..Default::default()
    }
  }

  fn codec(
    payload_type: u8,
    mime_type: &str,
    fmtp: &str,
  ) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
      rtp_codec: RTCRtpCodec {
        mime_type: mime_type.to_owned(),
        clock_rate: 90000,
        channels: 0,
        sdp_fmtp_line: fmtp.to_owned(),
        rtcp_feedback: vec![],
      },
      payload_type,
    }
  }

  #[test]
  fn resolves_rtx_ssrc_to_primary_and_apt() {
    let codings = [coding(1000, Some(2000))];
    let prefs = [codec(96, "video/VP8", ""), codec(97, "video/rtx", "apt=96")];
    assert_eq!(
      resolve_rtx_primary(&codings, &prefs, 2000, 97),
      Some((1000, 96))
    );
  }

  #[test]
  fn selects_the_correct_primary_among_several_codings() {
    let codings = [coding(1000, Some(2000)), coding(1001, Some(2001))];
    let prefs = [
      codec(97, "video/rtx", "apt=96"),
      codec(99, "video/rtx", "apt=98"),
    ];
    assert_eq!(
      resolve_rtx_primary(&codings, &prefs, 2001, 99),
      Some((1001, 98))
    );
  }

  #[test]
  fn unknown_rtx_ssrc_is_not_resolved() {
    let codings = [coding(1000, Some(2000))];
    let prefs = [codec(97, "video/rtx", "apt=96")];
    // 2000 is the only RTX SSRC: an unknown SSRC (9999) and the primary's own
    // SSRC (1000) must not be mistaken for RTX.
    assert_eq!(resolve_rtx_primary(&codings, &prefs, 9999, 97), None);
    assert_eq!(resolve_rtx_primary(&codings, &prefs, 1000, 97), None);
  }

  #[test]
  fn coding_without_rtx_pairing_is_not_resolved() {
    // rid-based / undeclared codings carry no rtx SSRC (rtx: None).
    let codings = [coding(1000, None)];
    let prefs = [codec(97, "video/rtx", "apt=96")];
    assert_eq!(resolve_rtx_primary(&codings, &prefs, 2000, 97), None);
  }

  #[test]
  fn missing_or_mismatched_rtx_codec_pref_is_not_resolved() {
    let codings = [coding(1000, Some(2000))];
    // No codec preference at the RTX payload type.
    assert_eq!(resolve_rtx_primary(&codings, &[], 2000, 97), None);
    // Payload type present but it is not an RTX codec.
    let non_rtx = [codec(97, "video/VP8", "")];
    assert_eq!(resolve_rtx_primary(&codings, &non_rtx, 2000, 97), None);
    // RTX codec present but without a parseable apt.
    let no_apt = [codec(97, "video/rtx", "")];
    assert_eq!(resolve_rtx_primary(&codings, &no_apt, 2000, 97), None);
  }

  // RFC 4588 §4: the RTX payload is [OSN (2 bytes, big-endian)][original payload].
  #[test]
  fn deencapsulates_rtx_packet_into_primary() {
    let mut packet = rtp::Packet {
      header: rtp::Header {
        marker: true,
        payload_type: 97,    // negotiated RTX payload type
        sequence_number: 42, // RTX stream sequence number (independent)
        timestamp: 9000,     // already the original timestamp (RFC 4588 §4)
        ssrc: 0xDEAD_BEEF,   // RTX SSRC
        padding: true,
        ..Default::default()
      },
      // OSN = 0x1234, followed by the original media payload.
      payload: Bytes::from(vec![0x12, 0x34, 0xAA, 0xBB, 0xCC]),
    };

    assert!(deencapsulate_rtx(&mut packet, 0x1111_2222, 96));

    // Rewritten to look like the original primary packet.
    assert_eq!(packet.header.ssrc, 0x1111_2222);
    assert_eq!(packet.header.payload_type, 96);
    assert_eq!(packet.header.sequence_number, 0x1234); // OSN
    // Kept "as is".
    assert_eq!(packet.header.timestamp, 9000);
    assert!(packet.header.marker);
    // Original padding was removed by the sender before retransmission.
    assert!(!packet.header.padding);
    // OSN header stripped, original payload preserved.
    assert_eq!(&packet.payload[..], &[0xAA, 0xBB, 0xCC]);
  }

  #[test]
  fn padding_only_probe_packet_is_left_unchanged() {
    // A bandwidth-probe RTX packet may carry fewer than 2 payload bytes and
    // therefore has no OSN to recover.
    let mut packet = rtp::Packet {
      header: rtp::Header {
        payload_type: 97,
        ssrc: 0xDEAD_BEEF,
        ..Default::default()
      },
      payload: Bytes::from(vec![0x00]),
    };
    let before = packet.clone();

    assert!(!deencapsulate_rtx(&mut packet, 0x1111_2222, 96));
    assert_eq!(packet, before);
  }

  #[test]
  fn empty_payload_is_left_unchanged() {
    let mut packet = rtp::Packet {
      header: rtp::Header {
        payload_type: 97,
        ssrc: 7,
        ..Default::default()
      },
      payload: Bytes::new(),
    };

    assert!(!deencapsulate_rtx(&mut packet, 1, 96));
  }

  // Builds a video receive transceiver whose primary stream is paired with an
  // RTX stream via the FID group, matching what start_rtp sets up for an
  // `a=ssrc-group:FID` offer. The primary SSRC already has a (non-empty) codec
  // so find_track_id resolves it directly.
  fn rtx_receiver_transceiver(
    primary_ssrc: u32,
    rtx_ssrc: u32,
    primary_pt: u8,
    rtx_pt: u8,
  ) -> RTCRtpTransceiverInternal {
    let mut transceiver = RTCRtpTransceiverInternal::new(
      RtpCodecKind::Video,
      None,
      RTCRtpTransceiverInit {
        direction: RTCRtpTransceiverDirection::Recvonly,
        streams: vec![],
        send_encodings: vec![],
      },
    );

    let receiver = transceiver.receiver_mut().as_mut().unwrap();
    receiver.set_coding_parameters(vec![coding(primary_ssrc, Some(rtx_ssrc))]);
    receiver.set_codec_preferences(vec![
      codec(primary_pt, "video/VP8", ""),
      codec(rtx_pt, "video/rtx", &format!("apt={primary_pt}")),
    ]);
    receiver.set_track(MediaStreamTrack::new(
      "stream".to_string(),
      format!("track-{primary_ssrc}"),
      "label".to_string(),
      RtpCodecKind::Video,
      vec![RTCRtpEncodingParameters {
        rtp_coding_parameters: coding(primary_ssrc, Some(rtx_ssrc)),
        active: true,
        codec: RTCRtpCodec {
          mime_type: "video/VP8".to_owned(),
          clock_rate: 90000,
          channels: 0,
          sdp_fmtp_line: String::new(),
          rtcp_feedback: vec![],
        },
        max_bitrate: 0,
        max_framerate: None,
        scale_resolution_down_by: None,
        priority: Default::default(),
        network_priority: None,
        scalability_mode: None,
        scale_resolution_down_to: None,
        ptime: None,
        adaptive_ptime: false,
      }],
    ));
    transceiver
  }

  fn test_transport() -> TransportContext {
    TransportContext {
      local_addr: "127.0.0.1:5000".parse().unwrap(),
      peer_addr: "127.0.0.1:5001".parse().unwrap(),
      transport_protocol: TransportProtocol::UDP,
      ecn: None,
    }
  }

  #[test]
  fn handle_rtp_message_deencapsulates_and_dispatches_rtx() {
    let (primary_ssrc, rtx_ssrc, primary_pt, rtx_pt) =
      (1000u32, 2000u32, 96u8, 97u8);
    let mut transceivers = vec![rtx_receiver_transceiver(
      primary_ssrc,
      rtx_ssrc,
      primary_pt,
      rtx_pt,
    )];
    let mut stats = RTCStatsAccumulator::new();
    let mut ctx = EndpointHandlerContext::default();

    // RTX packet on the RTX SSRC: payload = [OSN=42][media 0xDE 0xAD].
    let rtx_packet = rtp::Packet {
      header: rtp::Header {
        marker: true,
        payload_type: rtx_pt,
        sequence_number: 9, // RTX stream sequence number (independent)
        timestamp: 12_345,
        ssrc: rtx_ssrc,
        ..Default::default()
      },
      payload: Bytes::from(vec![0x00, 0x2A, 0xDE, 0xAD]),
    };

    {
      let mut handler =
        EndpointHandler::new(&mut ctx, &mut transceivers, &mut stats);
      handler
        .handle_rtp_message(Instant::now(), test_transport(), rtx_packet)
        .expect("handle_rtp_message");
    }

    // The recovered packet is dispatched on the primary stream, de-encapsulated.
    let dispatched = ctx
      .read_outs
      .pop_front()
      .expect("a track packet should be dispatched");
    match dispatched.message {
      RTCMessageInternal::Rtp(RTPMessage::TrackPacket(TrackPacket {
        packet: Packet::Rtp(packet),
        ..
      })) => {
        assert_eq!(packet.header.ssrc, primary_ssrc);
        assert_eq!(packet.header.payload_type, primary_pt);
        assert_eq!(packet.header.sequence_number, 42); // OSN
        assert_eq!(packet.header.timestamp, 12_345); // preserved
        assert!(packet.header.marker); // preserved
        assert_eq!(&packet.payload[..], &[0xDE, 0xAD]); // OSN stripped
      }
      _ => panic!(
        "expected a de-encapsulated RTP TrackPacket on the primary stream"
      ),
    }
  }

  fn dispatch(
    ctx: &mut EndpointHandlerContext,
    transceivers: &mut Vec<RTCRtpTransceiverInternal>,
    ssrc: u32,
    payload_type: u8,
    payload: &'static [u8],
  ) -> Option<(String, rtp::Packet)> {
    // Each packet a sequence number of its own: the endpoint delivers a sequence number
    // once (RFC 7587 section 4.1).
    thread_local!(static NEXT: std::cell::Cell<u16> = const { std::cell::Cell::new(1000) });
    let sequence_number = NEXT.with(|next| {
      let n = next.get();
      next.set(n.wrapping_add(1));
      n
    });
    let mut stats = RTCStatsAccumulator::new();
    let packet = rtp::Packet {
      header: rtp::Header {
        payload_type,
        ssrc,
        sequence_number,
        ..Default::default()
      },
      payload: Bytes::from_static(payload),
    };
    EndpointHandler::new(ctx, transceivers, &mut stats)
      .handle_rtp_message(Instant::now(), test_transport(), packet)
      .expect("handle_rtp_message");

    match ctx.read_outs.pop_front()?.message {
      RTCMessageInternal::Rtp(RTPMessage::TrackPacket(TrackPacket {
        track_id,
        packet: Packet::Rtp(packet),
      })) => Some((track_id.to_string(), packet)),
      _ => panic!("expected an RTP TrackPacket"),
    }
  }

  /// RFC 3550 section 5.1: a packet on a bound stream with a payload type its m= section
  /// did not negotiate is ignored; one with a negotiated payload type is delivered.
  #[test]
  fn a_packet_with_a_payload_type_not_negotiated_for_its_stream_is_ignored() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();

    assert!(
      dispatch(&mut ctx, &mut transceivers, 1000, 96, b"media").is_some()
    );
    assert!(
      dispatch(&mut ctx, &mut transceivers, 1000, 111, b"other").is_none()
    );
    assert!(
      dispatch(&mut ctx, &mut transceivers, 1000, 96, b"media").is_some()
    );
  }

  /// RFC 3550 section 5.1: every packet ignored for its payload type is counted
  /// (`RTCPeerConnection::unnegotiated_payload_type_rtp_packets`), so a peer that switches to a
  /// format the answer did not keep shows why its media stopped; a packet of a negotiated
  /// payload type, and media no receiver takes (counted as unassociated), are not counted.
  #[test]
  fn packets_ignored_for_their_payload_type_are_counted() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();

    assert!(
      dispatch(&mut ctx, &mut transceivers, 1000, 96, b"media").is_some()
    );
    assert_eq!(ctx.unnegotiated_payload_type_rtp_packets(), 0);
    for _ in 0..3 {
      assert!(
        dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_none()
      );
    }
    assert_eq!(ctx.unnegotiated_payload_type_rtp_packets(), 3);
    assert_eq!(ctx.discarded_rtp_packets(), 0, "the stream is associated");

    assert!(
      dispatch(&mut ctx, &mut transceivers, 1000, 96, b"media").is_some()
    );
    assert!(
      dispatch(&mut ctx, &mut transceivers, 3000, 96, b"stray").is_none()
    );
    assert_eq!(ctx.unnegotiated_payload_type_rtp_packets(), 3);
    assert_eq!(ctx.discarded_rtp_packets(), 1);
  }

  /// RFC 3264 sections 6.1 and 7, RFC 9429 section 5.3.1: a format this endpoint's answer
  /// added beyond the offer's is one it said it is willing to receive, and the offerer may
  /// send with it: its packets are delivered, not ignored. Once an answer no longer lists
  /// it, it is ignored (and counted) again.
  #[test]
  fn a_format_this_endpoints_answer_added_is_received() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 96, b"vp8").is_some());
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_none());
    assert_eq!(ctx.unnegotiated_payload_type_rtp_packets(), 1);

    let receiver = transceivers[0].receiver_mut().as_mut().unwrap();
    receiver.set_answered_formats(vec![codec(98, "video/VP9", "profile-id=0")]);
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_some());
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 96, b"vp8").is_some());
    assert!(
      dispatch(&mut ctx, &mut transceivers, 1000, 111, b"other").is_none()
    );
    assert_eq!(ctx.unnegotiated_payload_type_rtp_packets(), 2);

    let receiver = transceivers[0].receiver_mut().as_mut().unwrap();
    receiver.set_answered_formats(vec![]);
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_none());
    assert_eq!(ctx.unnegotiated_payload_type_rtp_packets(), 3);
  }

  /// RFC 3264 section 5.1: while this endpoint's renegotiating offer is pending, a payload
  /// type it offers for the section is received although the receive codecs (the last
  /// answer's) do not have it yet; once the answer sets them, it is held to those again.
  #[test]
  fn a_payload_type_of_the_pending_local_offer_is_received_until_the_answer() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_none());

    let receiver = transceivers[0].receiver_mut().as_mut().unwrap();
    receiver.set_offered(
      vec![
        codec(96, "video/VP8", ""),
        codec(97, "video/rtx", "apt=96"),
        codec(98, "video/VP9", ""),
      ],
      true,
    );
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_some());

    let receiver = transceivers[0].receiver_mut().as_mut().unwrap();
    receiver.set_codec_preferences(vec![codec(96, "video/VP8", "")]);
    // A provisional answer narrows nothing: the offer's formats stay receivable.
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_some());
    let receiver = transceivers[0].receiver_mut().as_mut().unwrap();
    receiver.drop_offered();
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 98, b"vp9").is_none());
    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 96, b"vp8").is_some());
  }

  #[test]
  fn rtx_after_primary_is_still_deencapsulated() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();

    dispatch(&mut ctx, &mut transceivers, 1000, 96, &[0xDE, 0xAD])
      .expect("primary");

    let (_, packet) = dispatch(
      &mut ctx,
      &mut transceivers,
      2000,
      97,
      &[0x00, 0x2A, 0xDE, 0xAD],
    )
    .expect("rtx");
    assert_eq!(packet.header.ssrc, 1000);
    assert_eq!(packet.header.payload_type, 96);
    assert_eq!(packet.header.sequence_number, 42);
  }

  #[test]
  fn a_packet_reaches_its_track_after_transceivers_move() {
    let mut transceivers = vec![
      rtx_receiver_transceiver(1000, 2000, 96, 97),
      rtx_receiver_transceiver(1001, 2001, 96, 97),
    ];
    let mut ctx = EndpointHandlerContext::default();
    let mut track_of = |transceivers: &mut Vec<_>, ssrc| {
      dispatch(&mut ctx, transceivers, ssrc, 96, &[0xDE, 0xAD])
        .map(|(track_id, _)| track_id)
    };

    assert_eq!(
      track_of(&mut transceivers, 1001).as_deref(),
      Some("track-1001")
    );

    // The remembered position is now out of range.
    let first = transceivers.remove(0);
    assert_eq!(
      track_of(&mut transceivers, 1001).as_deref(),
      Some("track-1001")
    );

    // The remembered position now holds a different receiver.
    transceivers.insert(0, first);
    assert_eq!(
      track_of(&mut transceivers, 1001).as_deref(),
      Some("track-1001")
    );
    assert_eq!(
      track_of(&mut transceivers, 1000).as_deref(),
      Some("track-1000")
    );

    transceivers.remove(0);
    assert_eq!(track_of(&mut transceivers, 1000), None);
  }

  /// RFC 8830 section 3.1: "If the implementation wishes to limit this buffering, it MUST
  /// signal to the user that media has been discarded". A packet no receiver can take is
  /// dropped, counted, and reported once per SSRC.
  #[test]
  fn media_no_receiver_takes_is_discarded_and_reported_once_per_ssrc() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();
    let discarded_events = |ctx: &EndpointHandlerContext| -> Vec<u32> {
      ctx
        .event_outs
        .iter()
        .filter_map(|e| match &e.event {
          RTCEventInternal::RTCPeerConnectionEvent(
            RTCPeerConnectionEvent::OnUnassociatedRtpDiscarded(ssrc),
          ) => Some(*ssrc),
          _ => None,
        })
        .collect()
    };

    assert!(dispatch(&mut ctx, &mut transceivers, 1000, 96, &[0xDE]).is_some());
    assert_eq!(ctx.discarded_rtp_packets(), 0);
    assert!(discarded_events(&ctx).is_empty());

    for _ in 0..3 {
      assert!(
        dispatch(&mut ctx, &mut transceivers, 3000, 96, &[0xDE]).is_none()
      );
    }
    assert!(dispatch(&mut ctx, &mut transceivers, 3001, 96, &[0xDE]).is_none());
    assert_eq!(ctx.discarded_rtp_packets(), 4);
    assert_eq!(discarded_events(&ctx), vec![3000, 3001]);
  }

  /// The unassociated-media report is for packets that match nothing this endpoint
  /// described. While its offer is pending, a repair packet in a format the offer lists
  /// that arrives before its stream (and before the answer's `a=ssrc-group`) is dropped
  /// without being counted or reported; a media packet no section can take still is.
  #[test]
  fn an_early_repair_packet_is_not_reported_as_unassociated_media() {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    let mut ctx = EndpointHandlerContext::default();
    assert!(
      dispatch(&mut ctx, &mut transceivers, 3000, 97, &[0, 7, 0xDE]).is_none()
    );
    assert_eq!(ctx.discarded_rtp_packets(), 1, "no offer is pending");

    let receiver = transceivers[0].receiver_mut().as_mut().unwrap();
    receiver.set_offered(
      vec![codec(96, "video/VP8", ""), codec(97, "video/rtx", "apt=96")],
      true,
    );
    assert!(
      dispatch(&mut ctx, &mut transceivers, 3001, 97, &[0, 7, 0xDE]).is_none()
    );
    assert_eq!(ctx.discarded_rtp_packets(), 1);
    assert!(dispatch(&mut ctx, &mut transceivers, 3002, 96, &[0xDE]).is_none());
    assert_eq!(
      ctx.discarded_rtp_packets(),
      2,
      "media that matches no stream is"
    );
  }

  /// RFC 9143 section 9.2: a section's streams need no `a=ssrc` lines. A browser that
  /// signals none (Firefox) sends packets on its RTX SSRC (bandwidth probes) before the
  /// first packet of the stream they repair; until that stream has arrived the RTX SSRC
  /// cannot be associated with it (RFC 4588 section 5.3) and there is nothing to repair.
  /// The packet is a repair format of the section, not media that cannot be associated
  /// (RFC 8830 section 3.1): dropped, neither counted nor reported. Media of the section
  /// that nothing took still is.
  #[test]
  fn a_repair_packet_before_an_unsignalled_stream_is_not_reported_as_unassociated()
   {
    let mut transceivers = vec![rtx_receiver_transceiver(1000, 2000, 96, 97)];
    // Nothing signalled, nothing arrived yet: the receiver has no stream.
    transceivers[0]
      .receiver_mut()
      .as_mut()
      .unwrap()
      .set_coding_parameters(vec![]);
    let mut ctx = EndpointHandlerContext::default();
    for _ in 0..3 {
      assert!(
        dispatch(&mut ctx, &mut transceivers, 2000, 97, &[0, 7, 0xDE])
          .is_none()
      );
    }
    assert_eq!(ctx.discarded_rtp_packets(), 0);
    assert!(!ctx.event_outs.iter().any(|e| matches!(
      e.event,
      RTCEventInternal::RTCPeerConnectionEvent(
        RTCPeerConnectionEvent::OnUnassociatedRtpDiscarded(_)
      )
    )));
    assert!(dispatch(&mut ctx, &mut transceivers, 3000, 96, &[0xDE]).is_none());
    assert_eq!(ctx.discarded_rtp_packets(), 1, "media no stream took is");
  }

  #[test]
  fn handle_rtp_message_drops_rtx_probe_packet() {
    let (primary_ssrc, rtx_ssrc, primary_pt, rtx_pt) =
      (1000u32, 2000u32, 96u8, 97u8);
    let mut transceivers = vec![rtx_receiver_transceiver(
      primary_ssrc,
      rtx_ssrc,
      primary_pt,
      rtx_pt,
    )];
    let mut stats = RTCStatsAccumulator::new();
    let mut ctx = EndpointHandlerContext::default();

    // A padding-only probe on the RTX SSRC: payload shorter than the OSN.
    let probe = rtp::Packet {
      header: rtp::Header {
        payload_type: rtx_pt,
        ssrc: rtx_ssrc,
        ..Default::default()
      },
      payload: Bytes::from(vec![0x00]),
    };

    {
      let mut handler =
        EndpointHandler::new(&mut ctx, &mut transceivers, &mut stats);
      handler
        .handle_rtp_message(Instant::now(), test_transport(), probe)
        .expect("handle_rtp_message");
    }

    assert!(
      ctx.read_outs.is_empty(),
      "an RTX probe packet with no OSN should be dropped, not dispatched"
    );
  }
}

#[cfg(test)]
mod repair_mime_type_tests {
  use super::is_repair_mime_type;

  /// Regression: RTX must be excluded regardless of media type (video/rtx, audio/rtx)
  /// and case variations so it is never selected as a primary codec.
  #[test]
  fn is_repair_mime_type_detects_rtx_variants() {
    assert!(is_repair_mime_type("video/rtx"));
    assert!(is_repair_mime_type("audio/rtx"));
    assert!(is_repair_mime_type("Video/RTX"));
    assert!(is_repair_mime_type("VIDEO/RTX"));
  }

  /// Regression: all FEC mime types must be treated as repair codecs.
  #[test]
  fn is_repair_mime_type_detects_fec_variants() {
    assert!(is_repair_mime_type("video/ulpfec"));
    assert!(is_repair_mime_type("video/flexfec"));
    assert!(is_repair_mime_type("video/flexfec-03"));
    assert!(is_repair_mime_type("Video/ULPFEC"));
    assert!(is_repair_mime_type("VIDEO/FLEXFEC"));
    assert!(is_repair_mime_type("VIDEO/FLEXFEC-03"));
  }

  /// Primary media codecs must NOT be classified as repair.
  #[test]
  fn is_repair_mime_type_rejects_primary_codecs() {
    assert!(!is_repair_mime_type("video/VP8"));
    assert!(!is_repair_mime_type("video/VP9"));
    assert!(!is_repair_mime_type("video/H264"));
    assert!(!is_repair_mime_type("audio/opus"));
    assert!(!is_repair_mime_type("audio/PCMU"));
    assert!(!is_repair_mime_type(""));
  }
}
