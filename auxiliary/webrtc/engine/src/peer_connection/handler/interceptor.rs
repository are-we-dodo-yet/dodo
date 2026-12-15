use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use interceptor::Attribute;
use interceptor::AttributedPacket;
use interceptor::Interceptor;
use interceptor::Packet;
use interceptor::RtcpSessionControl;
use interceptor::RtcpSessionEvent;
use interceptor::TaggedPacket;
use log::debug;
use log::trace;
use rtcp::goodbye::Goodbye;
use rtcp::receiver_report::ReceiverReport;
use rtcp::sender_report::SenderReport;
use rtcp::source_description::SdesType;
use rtcp::source_description::SourceDescription;
use rtcp::source_description::SourceDescriptionChunk;
use rtcp::source_description::SourceDescriptionItem;
use shared::marshal::MarshalSize;
use shared::time::SystemInstant;

use crate::error::Error;
use crate::error::Result;
use crate::media_stream::track::MediaStreamTrackId;
use crate::media_stream::track_state::MediaStreamTrackState;
use crate::peer_connection::configuration::media_engine::MediaEngine;
use crate::peer_connection::event::RTCEventInternal;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::event::TaggedRTCEventInternal;
use crate::peer_connection::event::track_event::RTCTrackEvent;
use crate::peer_connection::event::track_event::RTCTrackEventInit;
use crate::peer_connection::handler::endpoint::SsrcOwners;
use crate::peer_connection::handler::endpoint::deencapsulate_rtx;
use crate::peer_connection::handler::endpoint::is_auxiliary_mime_type;
use crate::peer_connection::handler::endpoint::is_repair_mime_type;
use crate::peer_connection::handler::endpoint::repair_flow_codec;
use crate::peer_connection::handler::endpoint::resolve_rtx_primary;
use crate::peer_connection::message::internal::RTCMessageInternal;
use crate::peer_connection::message::internal::RTPMessage;
use crate::peer_connection::message::internal::TaggedRTCMessageInternal;
use crate::rtp_transceiver::PayloadType;
use crate::rtp_transceiver::RTCRtpReceiverId;
use crate::rtp_transceiver::SSRC;
use crate::rtp_transceiver::internal::RTCRtpTransceiverInternal;
use crate::rtp_transceiver::rtp_receiver::internal::RTCRtpReceiverInternal;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use crate::rtp_transceiver::rtp_sender::negotiates_ccfb;
use crate::rtp_transceiver::rtp_sender::rtp_codec::find_receive_fec_format;
use crate::rtp_transceiver::rtp_sender::rtp_codec::find_rtx_payload_type;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpCodingParameters;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpRtxParameters;
use crate::statistics::accumulator::RTCStatsAccumulator;

/// How soon after a simulcast layer (a `mid`/`rid`) was bound to an SSRC it may move to another.
/// Packets under another SSRC for that layer in between are not attributed to it.
pub(crate) const MIN_RID_SSRC_REBIND_INTERVAL: Duration =
  Duration::from_secs(1);

/// The most remote SSRCs whose CNAME is remembered.
pub(crate) const MAX_REMOTE_CNAMES: usize = 1024;

/// How long a retransmission request this endpoint sent stays outstanding for the association
/// of a retransmission stream by request (RFC 4588 section 5.3), counted from the last time it
/// was sent: the NACK generator asks again a round trip after each request, so a request it
/// still makes is refreshed well within this; one it gave up lapses.
pub(crate) const RTX_REQUEST_LIFETIME: Duration = Duration::from_secs(3);

/// The most outstanding retransmission requests remembered for the association by request. A
/// request that would pass it is not sent (RFC 4588 section 5.3: no request may be outstanding
/// unknown to the association while it is unresolved).
pub(crate) const MAX_RTX_REQUESTS: usize = 8192;

/// Lazily boxed cold media-demux / SDES / departure tracking tables inside
/// [`InterceptorHandlerContext`], keeping DataChannel-only peer connections free of eight
/// unused hash tables (~376 B saved inline per peer).
#[derive(Default)]
pub(crate) struct InterceptorColdState {
  /// When each (`mid`, `rid`) layer was last bound to an SSRC (first bind or move), for the
  /// binds of the last [`MIN_RID_SSRC_REBIND_INTERVAL`] only.
  pub(crate) rid_rebinds: HashMap<(String, String), Instant>,
  /// The MID each remote SSRC named in an RTCP SDES MID item (RFC 9143 sections 9.2 and
  /// 15.1): the m= section of a stream whose packets carry no MID header extension and whose
  /// SSRC no description declares.
  pub(crate) sdes_mids: HashMap<SSRC, String>,
  /// The SSRCs `bind_undeclared_ssrc` placed by itself (no description declares them): only
  /// these move when a later MID names another section (RFC 9143 section 9.2).
  pub(crate) placed_ssrcs: HashSet<SSRC>,
  /// The RtpStreamId and RepairedRtpStreamId each remote SSRC named in RTCP SDES items (RFC
  /// 8852 sections 3.1, 3.2): the rid of a stream whose packets carry no RID / RRID header
  /// extension.
  pub(crate) sdes_rids: HashMap<SSRC, (String, String)>,
  /// Local SSRCs another source was heard using (RFC 3550 8.2), until their stream is
  /// replaced.
  pub(crate) ssrc_collisions: HashSet<SSRC>,
  /// The sequence number of the packet whose MID last moved each SSRC to another m=
  /// section (RFC 7941 section 4.2.6). Bounded by `MAX_REMOTE_CNAMES`.
  pub(crate) mid_moves: HashMap<SSRC, u16>,
  /// The remote SSRCs that left (BYE, timeout) since they were last heard, for
  /// `source_departure_ends_track`: a track ends when every one of its SSRCs is here.
  /// Bounded by `MAX_REMOTE_CNAMES`.
  pub(crate) departed_sources: HashSet<SSRC>,
  /// The declared remote sources that left (RTCP BYE, RFC 3550 6.6; or the RTCP session's
  /// member timeout, RFC 3550 6.3.5) and have not been heard since, for RFC 5576 section
  /// 5's inference ([`InterceptorHandler::replace_departed_source`]). Bounded by
  /// `MAX_REMOTE_CNAMES`.
  pub(crate) departed_declared: HashSet<SSRC>,
  /// The CNAME each remote SSRC named in its SDES (RFC 3550 6.5.1), which is what binds the
  /// streams of one remote endpoint together for synchronisation.
  pub(crate) remote_cnames: HashMap<SSRC, String>,
  /// The CNAME each SSRC of the remote description is declared with (`a=ssrc:<ssrc>
  /// cname:`, RFC 5576 section 6.1), set with each remote description
  /// ([`InterceptorHandlerContext::set_declared_cnames`]).
  pub(crate) declared_cnames: HashMap<SSRC, String>,
  /// The declared SSRCs whose RTCP SDES named another CNAME than the description, with the
  /// CNAME the description declared: the description of the source is not applicable to
  /// the source received (RFC 5576 section 6.1; `declared_cname.rs`).
  pub(crate) contradicted_declarations: HashMap<SSRC, String>,
  /// With several transports, the m= sections of the one the packets being read arrived on:
  /// the payload type and MID tables an unknown SSRC is looked up in are that transport's
  /// (RFC 9143 section 9.2: the tables are prepared per BUNDLE group). `None` with one.
  pub(crate) arrival_mids: Option<Vec<String>>,
  /// Each transport's congestion controller's last target, by transport key: what
  /// `allocate_target_bitrate_on` divides among that transport's encodings, again when the
  /// encodings change.
  pub(crate) transport_targets: std::collections::BTreeMap<usize, f64>,
  /// The SSRCs of the flows the RTP circuit breaker has ceased and not restarted
  /// (`CircuitBreakerNotice`): an encoding whose media SSRC is here takes no share of the
  /// target.
  pub(crate) ceased_flows: std::collections::BTreeSet<u32>,
  /// The data channels as a flow of each transport's division of the target (RFC 8836
  /// section 2, requirement 6a; `priority::DataChannelCoupling`): (weight, what they may
  /// take, bits per second), by transport key. Empty while they are not coupled.
  pub(crate) data_channel_flows: std::collections::BTreeMap<usize, (f64, f64)>,
  /// The RTP sessions (transport ids) whose RTCP session has been told to join and not to
  /// leave since (`RTCPeerConnection::sync_rtcp_sessions`).
  pub(crate) rtcp_joined: std::collections::BTreeSet<usize>,
  /// The RTP sessions told to leave since the writes were last flushed: their BYE still
  /// goes out.
  pub(crate) rtcp_leaving: std::collections::BTreeSet<usize>,
  /// The map between the chain's SSRCs and the wire's on the transports of FEC sessions
  /// (RFC 5109 section 14.1; `peer_connection::fec_session`). `None` until the connection
  /// has a FEC session.
  pub(crate) fec_session_map: Option<interceptor::FecSessionSsrcMap>,
  /// The transports (RTP sessions) that carry a FEC session and nothing else, with what
  /// reading one needs.
  pub(crate) fec_session_transports:
    HashMap<usize, crate::peer_connection::fec_session::FecSessionTransport>,
  /// The remote FEC streams bound for a FEC session's transport, as they were bound: each
  /// is a stream of that RTP session, which its RTCP session reports on.
  pub(crate) fec_session_remote_streams: Vec<(usize, interceptor::StreamInfo)>,
  /// The transports whose DTLS association has given SRTP keys: RTCP can be protected on
  /// them (RFC 5764 section 4.1). Kept while the transport lives, so that a new association
  /// on it (re-keying) does not end the RTP session.
  pub(crate) srtp_keyed: HashSet<usize>,
  /// The retransmission requests (NACKs, RFC 4585 section 6.2.1) this endpoint sent and
  /// that are still outstanding, by the original stream they asked and its sequence number,
  /// with when each was last sent: for the original streams whose retransmission stream
  /// nothing else associates (RFC 4588 section 5.3,
  /// [`InterceptorHandler::awaiting_rtx_association`]). Bounded by [`MAX_RTX_REQUESTS`].
  pub(crate) rtx_requests: HashMap<SSRC, HashMap<u16, Instant>>,
  /// Reporting SSRCs the RTCP session retired, with a BYE, without a stream taking them
  /// over (another local stream bound first), while a sender that has not started holds
  /// one: `RTCPeerConnection::redraw_retired_reporting_ssrcs` gives that sender a new SSRC
  /// (RFC 8108 section 6.2: "If an endpoint needs to restart an RTP stream after sending an
  /// RTCP BYE for its SSRC, it needs to generate a new SSRC value for that stream").
  pub(crate) retired_reporting_ssrcs: Vec<SSRC>,
}

pub(crate) struct InterceptorHandlerContext {
  pub(crate) is_dtls_handshake_complete: bool,
  pub(crate) ssrc_owners: SsrcOwners,
  pub(crate) cold: Option<Box<InterceptorColdState>>,

  pub(crate) read_outs: VecDeque<TaggedRTCMessageInternal>,
  pub(crate) write_outs: VecDeque<TaggedRTCMessageInternal>,
  pub(crate) event_outs: VecDeque<TaggedRTCEventInternal>,
  /// The RTCP CNAME of this connection (RFC 7022 4.2, RFC 8834 4.9): one for every SSRC it
  /// sends from, senders, repair flows and receiver reports alike, generated with the
  /// connection and kept for its life.
  pub(crate) cname: String,
  /// A sender moved to another SSRC after a collision, and the negotiation-needed flag is
  /// still to be updated for the description that signals it.
  pub(crate) ssrcs_replaced: bool,
  /// The wall clock paired with the engine's clock, taken once, for the timestamps of the
  /// receivers' synchronization and contributing sources.
  pub(crate) wall_clock: Option<SystemInstant>,
  /// The congestion controllers' last targets summed over the transports, in bits per
  /// second: the connection's figure.
  pub(crate) target_bitrate: Option<f64>,
  /// When the SDES header extensions stop going out on each SSRC (RFC 7941 sections 4.2.3
  /// and 4.2.4): [`super::sdes_send_policy`]. Read here (the peer's reports), applied by
  /// `RTCRtpSender::write_rtp` before the interceptor chain.
  pub(crate) sdes_send_policy: super::sdes_send_policy::SdesSendPolicy,
  /// The transceiver whose receiver bound a stream for the packet being read
  /// (`InterceptorHandler::ensure_remote_stream_bound`).
  newly_bound: Option<usize>,
  /// `MediaSettings::with_source_departure_ends_track`: a remote track whose SSRCs
  /// have all left (BYE, RTP timeout) ends instead of being muted (RFC 8830 section 3).
  source_departure_ends_track: bool,
  /// `MediaSettings::with_rtp_timeout_mutes_track`: a remote source that timed out
  /// mutes its track as a BYE does.
  rtp_timeout_mutes_track: bool,
  /// The SSRC an RTCP session reports from while the connection sends no media, as the
  /// session announced it (`RtcpSessionEvent::ReportingSsrc`); the first media SSRC the
  /// connection mints is this one (RFC 8108 section 6.1,
  /// `RTCPeerConnection::unused_media_ssrc`).
  pub(crate) reporting_ssrc: Option<SSRC>,
  /// Lazily populated O(1) cache of `MediaEngine` PT clock rates and hot header extension IDs
  /// (allocated only on first inbound RTP packet, so 0 bytes on DataChannel-only peers).
  media_hot_cache: Option<Box<MediaHotCache>>,
}

/// Cached O(1) per-packet lookup table derived from `MediaEngine`.
struct MediaHotCache {
  key: (u64, u32, usize),
  /// Non-zero clock rate for non-auxiliary payload types `0..128`; `0` otherwise.
  pt_clock_rates: [u32; 128],
  /// Video corruption-detection extension ID (`0` if not negotiated for video).
  corruption_detection_video_id: u8,
  /// RFC 6051 64-bit in-band NTP extension ID (`0` if not negotiated).
  ntp_64_id: u8,
  /// RFC 6051 56-bit in-band NTP extension ID (`0` if not negotiated).
  ntp_56_id: u8,
  /// Audio-level extension ID (`0` if not negotiated for audio).
  audio_level_id: u8,
  /// CSRC audio-level extension ID (`0` if not negotiated for audio).
  csrc_audio_level_id: u8,
  /// Absolute capture time extension ID (`0` if not negotiated).
  abs_capture_time_id: u8,
  /// AV1 Dependency Descriptor video extension ID (`0` if not negotiated for video).
  dependency_descriptor_video_id: u8,
  /// Receive-side SDES MID extension ID (`0` if not negotiated).
  sdes_mid_id: u8,
}

impl MediaHotCache {
  fn build(media_engine: &MediaEngine, key: (u64, u32, usize)) -> Self {
    let mut pt_clock_rates = [0u32; 128];
    for pt in 0u8..128u8 {
      if let Some((codec, _)) = media_engine.codec_by_payload(pt)
        && !super::endpoint::is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
      {
        pt_clock_rates[pt as usize] = codec.rtp_codec.clock_rate;
      }
    }
    let (cd_id, _, cd_video) = media_engine
      .header_extension_id(rtp::extension::CORRUPTION_DETECTION_URI);
    let corruption_detection_video_id = if cd_video && cd_id != 0 {
      cd_id as u8
    } else {
      0
    };
    let (n64_id, n64_a, n64_v) =
      media_engine.header_extension_id(rtp::extension::NTP_64_URI);
    let ntp_64_id = if (n64_a || n64_v) && n64_id != 0 {
      n64_id as u8
    } else {
      0
    };
    let (n56_id, n56_a, n56_v) =
      media_engine.header_extension_id(rtp::extension::NTP_56_URI);
    let ntp_56_id = if (n56_a || n56_v) && n56_id != 0 {
      n56_id as u8
    } else {
      0
    };
    let (al_id, al_a, _) =
      media_engine.header_extension_id(::sdp::extmap::AUDIO_LEVEL_URI);
    let audio_level_id = if al_a && al_id != 0 { al_id as u8 } else { 0 };
    let (cal_id, cal_a, _) = media_engine.header_extension_id(
      crate::rtp_transceiver::rtp_receiver::internal::CSRC_AUDIO_LEVEL_URI,
    );
    let csrc_audio_level_id = if cal_a && cal_id != 0 {
      cal_id as u8
    } else {
      0
    };
    let (act_id, act_a, act_v) =
      media_engine.header_extension_id(rtp::extension::ABS_CAPTURE_TIME_URI);
    let abs_capture_time_id = if (act_a || act_v) && act_id != 0 {
      act_id as u8
    } else {
      0
    };
    let (dd_id, _, dd_v) = media_engine.header_extension_id(
      rtp::codec::dependency_descriptor::DEPENDENCY_DESCRIPTOR_URI,
    );
    let dependency_descriptor_video_id =
      if dd_v && dd_id != 0 { dd_id as u8 } else { 0 };
    let sdes_mid_id = media_engine
      .receive_header_extension_id(::sdp::extmap::SDES_MID_URI)
      .min(u8::MAX as u16) as u8;
    Self {
      key,
      pt_clock_rates,
      corruption_detection_video_id,
      ntp_64_id,
      ntp_56_id,
      audio_level_id,
      csrc_audio_level_id,
      abs_capture_time_id,
      dependency_descriptor_video_id,
      sdes_mid_id,
    }
  }
}

impl InterceptorHandlerContext {
  #[inline]
  pub(crate) fn cold_mut(&mut self) -> &mut InterceptorColdState {
    self.cold.get_or_insert_with(Default::default)
  }

  pub(crate) fn forget_ssrc_demux(&mut self, ssrc: SSRC) {
    if let Some(c) = self.cold.as_mut() {
      c.placed_ssrcs.remove(&ssrc);
      c.sdes_mids.remove(&ssrc);
      c.sdes_rids.remove(&ssrc);
    }
  }

  /// `MediaSettings::with_source_departure_ends_track`.
  pub(crate) fn with_source_departure_ending_tracks(
    mut self,
    ends: bool,
  ) -> Self {
    self.source_departure_ends_track = ends;
    self
  }

  /// `MediaSettings::with_rtp_timeout_mutes_track`.
  pub(crate) fn with_rtp_timeout_muting(mut self, mutes: bool) -> Self {
    self.rtp_timeout_mutes_track = mutes;
    self
  }

  /// `MediaSettings::with_sdes_header_extensions_on_every_packet`.
  pub(crate) fn with_sdes_header_extensions_on_every_packet(
    mut self,
    every: bool,
  ) -> Self {
    self.sdes_send_policy = super::sdes_send_policy::SdesSendPolicy::new(every);
    self
  }

  /// `SettingEngineBuilder::with_wall_clock`: the receivers' source timestamps on the
  /// application's wall clock. `None` leaves the clock to be read at the first packet.
  pub(crate) fn with_wall_clock(
    mut self,
    wall_clock: Option<SystemInstant>,
  ) -> Self {
    self.wall_clock = wall_clock;
    self
  }
}

fn receiver_declares_ssrc(
  transceiver: &RTCRtpTransceiverInternal,
  ssrc: SSRC,
) -> bool {
  transceiver.receiver().as_ref().is_some_and(|receiver| {
    receiver
      .get_coding_parameters()
      .iter()
      .any(|coding| coding.ssrc == Some(ssrc))
  })
}

impl Default for InterceptorHandlerContext {
  fn default() -> Self {
    Self {
      is_dtls_handshake_complete: false,
      ssrc_owners: Default::default(),
      cold: None,
      read_outs: Default::default(),
      write_outs: Default::default(),
      event_outs: Default::default(),
      cname: interceptor::generate_rtcp_cname(),
      ssrcs_replaced: false,
      wall_clock: None,
      target_bitrate: None,
      sdes_send_policy: Default::default(),
      newly_bound: None,
      source_departure_ends_track: false,
      rtp_timeout_mutes_track: false,
      reporting_ssrc: None,
      media_hot_cache: None,
    }
  }
}

/// InterceptorHandler implements RTCP feedback handling
pub(crate) struct InterceptorHandler<'a> {
  ctx: &'a mut InterceptorHandlerContext,
  rtp_transceivers: &'a mut Vec<RTCRtpTransceiverInternal>,
  media_engine: &'a MediaEngine,
  interceptor: &'a mut dyn Interceptor,
  stats: &'a mut RTCStatsAccumulator,
  /// The RTP session (transport) what is read now arrived on, while the connection has
  /// more than one: it tags the packets for the per-session interceptors.
  rtp_session: Option<usize>,
}

impl<'a> InterceptorHandler<'a> {
  pub(crate) fn new(
    ctx: &'a mut InterceptorHandlerContext,
    rtp_transceivers: &'a mut Vec<RTCRtpTransceiverInternal>,
    media_engine: &'a MediaEngine,
    interceptor: &'a mut dyn Interceptor,
    stats: &'a mut RTCStatsAccumulator,
    rtp_session: Option<usize>,
  ) -> Self {
    InterceptorHandler {
      ctx,
      rtp_transceivers,
      media_engine,
      interceptor,
      stats,
      rtp_session,
    }
  }

  pub(crate) fn name(&self) -> &'static str {
    "InterceptorHandler"
  }

  /// Process incoming raw RTCP compound wire bytes and update stats with zero heap allocations.
  fn process_read_raw_rtcp_for_stats(&mut self, wire: &[u8], now: Instant) {
    self.stats.on_raw_rtcp_received(wire, now);
    for (ssrc, failure) in self.stats.take_ecn_failures() {
      self.ctx.event_outs.push_back(TaggedRTCEventInternal {
        now,
        event: RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnEcnFailure { ssrc, failure },
        ),
      });
    }
  }

  /// Zero-allocation fast path for [`Self::process_sdes_mids`] on validated compound RTCP wire
  /// bytes.
  fn process_raw_sdes_mids(&mut self, wire: &[u8]) {
    use interceptor::rtcp_wire;
    let is_rid = |rid: &str| {
      !rid.is_empty()
        && rid.len() <= 255
        && rid.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    rtcp_wire::for_each_subpacket(wire, |sub| {
      if sub.pt != rtcp_wire::PT_SDES {
        return;
      }
      rtcp_wire::for_each_sdes_item(sub, |source, item_type, raw_text| {
        if !matches!(
          item_type,
          rtcp_wire::SDES_MID | rtcp_wire::SDES_RID | rtcp_wire::SDES_RRID
        ) {
          return;
        }
        let Ok(text) = std::str::from_utf8(raw_text) else {
          return;
        };
        match item_type {
          rtcp_wire::SDES_MID => {
            if self
              .ctx
              .cold
              .as_ref()
              .and_then(|c| c.sdes_mids.get(&source))
              .map(String::as_str)
              == Some(text)
            {
              return;
            }
            let known = self
              .rtp_transceivers
              .iter()
              .any(|t| t.mid().as_deref() == Some(text));
            if known {
              let sdes_mids = &mut self.ctx.cold_mut().sdes_mids;
              if sdes_mids.len() < MAX_REMOTE_CNAMES
                || sdes_mids.contains_key(&source)
              {
                sdes_mids.insert(source, text.to_owned());
              }
            }
          }
          rtcp_wire::SDES_RID | rtcp_wire::SDES_RRID if is_rid(text) => {
            let sdes_rids = &mut self.ctx.cold_mut().sdes_rids;
            if sdes_rids.len() >= MAX_REMOTE_CNAMES
              && !sdes_rids.contains_key(&source)
            {
              return;
            }
            let ids = sdes_rids.entry(source).or_default();
            if item_type == rtcp_wire::SDES_RID {
              if ids.0 != text {
                text.clone_into(&mut ids.0);
              }
            } else if ids.1 != text {
              text.clone_into(&mut ids.1);
            }
          }
          _ => {}
        }
      });
    });
  }

  #[inline]
  fn media_hot_cache(&mut self) -> &MediaHotCache {
    let key = self.media_engine.hot_cache_key();
    let needs_rebuild = self
      .ctx
      .media_hot_cache
      .as_deref()
      .is_none_or(|c| c.key != key);
    if needs_rebuild {
      self.ctx.media_hot_cache =
        Some(Box::new(MediaHotCache::build(self.media_engine, key)));
    }
    self
      .ctx
      .media_hot_cache
      .as_deref()
      .expect("media hot cache populated")
  }

  /// Process incoming RTCP packets and update stats (see `RTCStatsAccumulator::on_rtcp_received`).
  fn process_read_rtcp_for_stats(
    &mut self,
    rtcp_packets: &[Box<dyn rtcp::Packet>],
    now: Instant,
  ) {
    self.stats.on_rtcp_received(rtcp_packets, now);
    // RFC 6679 sections 7.2.1 and 7.4.2: what the ECN validations detected goes to the
    // application, as well as to the log, "to enable follow up".
    for (ssrc, failure) in self.stats.take_ecn_failures() {
      self.ctx.event_outs.push_back(TaggedRTCEventInternal {
        now,
        event: RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnEcnFailure { ssrc, failure },
        ),
      });
    }
  }

  /// Process outgoing RTCP packets and update stats (see `RTCStatsAccumulator::on_rtcp_sent`).
  fn process_write_rtcp_for_stats(
    &mut self,
    rtcp_packets: &[Box<dyn rtcp::Packet>],
    now: Instant,
  ) {
    self.stats.on_rtcp_sent(rtcp_packets, now);
  }

  // Establishing an inbound stream, before the interceptor chain sees its first packet.
  //
  // # Why this is not in the endpoint handler
  //
  // A remote stream cannot be bound to the interceptors at negotiation time: a declared-SSRC track
  // is created with an empty codec (see `RTCPeerConnection::start_rtp`), and which codec the peer
  // actually sends is only known from the payload type of an arriving packet.
  //
  // That resolution used to live in the endpoint handler, which sits *application-ward* of the
  // interceptor chain on the read walk. So the packet that resolved the codec had already traversed
  // every interceptor by the time the bind happened, and each one missed it:
  //
  // - the FlexFEC decoder never saw packet one, then rebuilt it from the first repair packet —
  //   handing the application a duplicate of a packet that had arrived perfectly well;
  // - the NACK generator's receive log started at packet two, so its notion of "first seen" was off
  //   by one;
  // - the TWCC and RFC 8888 arrival recorders under-reported by one arrival;
  // - `on_rtx_packet_received_if_rtx` / `on_fec_packet_received_if_fec` in the interceptor handler
  //   silently dropped the first packet's bytes, because the accumulator they look up is created
  //   here.
  //
  // Running establishment from the interceptor handler, immediately before the chain is handed the
  // packet, removes the whole class: every interceptor sees every packet of a stream it is bound to,
  // starting with the first.
  //
  // # How upstream avoids the same problem
  //
  // pion's chain is pull-based — an interceptor *wraps* the SRTP read stream, so "bind, then read"
  // is the only expressible order. For a declared SSRC it binds at negotiation time with
  // `Codecs[0]`, a guess it never revisits: `checkAndUpdateTrack` corrects the application-facing
  // `TrackRemote` when the real payload type shows up, but not the `StreamInfo` the interceptors
  // were given, which keeps a possibly-wrong clock rate and feedback list for the life of the
  // stream. For an undeclared SSRC it peeks the payload type without consuming the packet, so the
  // packet is still queued when the bind happens.
  //
  // This module takes pion's ordering and not its guess: the codec is still resolved from the
  // payload type actually on the wire, and the packet still reaches the chain, because the bind
  // simply happens first.

  /// Bind this packet's stream to the interceptors, unless it is already bound.
  ///
  /// A no-op for every packet after the first of a stream, which is the overwhelming majority:
  /// the declared-SSRC path finds a codec already set and returns immediately.
  ///
  /// `first_payload_bytes` is the packet's payload's first two bytes, when it has them: an
  /// RTX packet's original sequence number (RFC 4588 section 4), for the association by
  /// request ([`Self::associate_rtx_by_request`]).
  fn ensure_remote_stream_bound(
    &mut self,
    now: Instant,
    rtp_header: &rtp::Header,
    first_payload_bytes: Option<u16>,
  ) {
    self.ctx.newly_bound = None;
    // A source heard again has not left.
    if let Some(c) = self.ctx.cold.as_mut() {
      if !c.departed_sources.is_empty() {
        c.departed_sources.remove(&rtp_header.ssrc);
      }
      if !c.departed_declared.is_empty() {
        c.departed_declared.remove(&rtp_header.ssrc);
      }
    }
    self.bind_remote_stream_of(now, rtp_header, first_payload_bytes);
    // RFC 3264 section 5.1: a stream that arrives while this endpoint's offer is pending
    // is bound with what the offer says; the receiver remembers that, for the answer to
    // settle and a rollback to undo.
    if let Some(id) = self.ctx.newly_bound.take()
      && let Some(receiver) = self
        .rtp_transceivers
        .get_mut(id)
        .and_then(|transceiver| transceiver.receiver_mut().as_mut())
    {
      receiver.note_early_streams(self.media_engine);
    }
  }

  fn bind_remote_stream_of(
    &mut self,
    now: Instant,
    rtp_header: &rtp::Header,
    first_payload_bytes: Option<u16>,
  ) {
    // An RTX packet identifies the stream it repairs, not one of its own. It is resolved back
    // to that stream here, so a stream whose first arrival happens to be a retransmission
    // establishes anyway; `handle_read` de-encapsulates it right after, before the chain.
    let known = self.ctx.ssrc_owners.cached(
      rtp_header.ssrc,
      self.rtp_transceivers,
      receiver_declares_ssrc,
    );
    // Fast path: steady-state packet on an already-established stream whose header does not
    // carry a MID extension naming another transceiver needs no RED/RTX/MID re-binding scan.
    if let Some(id) = known {
      let mid_may_reassociate =
        rtp_header.extension && self.rtp_transceivers.len() > 1 && {
          let mid_id = self.media_hot_cache().sdes_mid_id;
          mid_id != 0
            && rtp_header.get_extension_ref(mid_id).is_some_and(|ext| {
              self.rtp_transceivers[id]
                .mid()
                .as_deref()
                .map(str::as_bytes)
                != Some(ext)
            })
        };
      if !mid_may_reassociate
        && self.rtp_transceivers[id]
          .receiver()
          .as_ref()
          .is_some_and(|r| {
            r.track()
              .get_codec_by_ssrc(rtp_header.ssrc)
              .is_some_and(|codec| !codec.mime_type.is_empty())
          })
      {
        return;
      }
    }
    let (ssrc, payload_type) = if known.is_some() {
      (rtp_header.ssrc, rtp_header.payload_type)
    } else {
      self
        .rtx_primary_for(rtp_header.ssrc, rtp_header.payload_type)
        .unwrap_or((rtp_header.ssrc, rtp_header.payload_type))
    };
    // RFC 2198: a RED packet carries its primary encoding, which is the stream's codec (the
    // RED interceptor takes the packet apart before anything else reads it).
    let payload_type = self.red_primary_for(payload_type);
    let mut owner = known.or_else(|| {
      self.ctx.ssrc_owners.find(
        ssrc,
        self.rtp_transceivers,
        receiver_declares_ssrc,
      )
    });
    // RFC 9143 section 9.2: a packet whose MID header extension names another m= section
    // "update[s] the incoming SSRC mapping table" for its SSRC. The receiver's only
    // stream (placed by the engine or declared) moves to the section the MID names when
    // that section's receiver has none yet, unless the packet is older than the one that
    // moved it last (RFC 7941 section 4.2.6).
    if let Some(current) = owner {
      self.reassociate_by_mid(current, ssrc, rtp_header);
      owner = self.ctx.ssrc_owners.cached(
        ssrc,
        self.rtp_transceivers,
        receiver_declares_ssrc,
      );
    }

    // Same order the endpoint's `find_track_id` used: a declared SSRC settles it, otherwise
    // the single-media-section shortcut, otherwise mid/rid.
    if let Some(id) = owner
      && self.bind_declared_ssrc(now, id, ssrc, payload_type)
    {
      return;
    }
    if owner.is_none()
      && self.associate_early_repair(ssrc, payload_type, rtp_header)
    {
      return;
    }
    if self.bind_undeclared_ssrc(
      now,
      ssrc,
      payload_type,
      rtp_header,
      first_payload_bytes,
    ) {
      return;
    }
    if self.bind_by_rid(now, ssrc, payload_type, rtp_header) {
      return;
    }
    self.bind_declared_in_rid_section(now, rtp_header);
  }

  /// RFC 9143 section 9.2: "If the packet's SSRC is in the incoming SSRC mapping table" (made
  /// "for each SSRC configured for receiving in that m= section"), the packet belongs to that
  /// section. A section with `a=rid` that also declares its streams by SSRC (`a=ssrc`,
  /// `a=ssrc-group:FID`, as Pion and Firefox write it) is still received by RID when the
  /// packet carries one ([`Self::bind_by_rid`]). A packet of a declared SSRC that carries no
  /// RID nor RRID, and no MID naming another section, is bound as a stream of that section
  /// without a rid, with its declared repair flows: no rid is guessed for it. A packet from
  /// a declared RTX SSRC establishes the stream it repairs.
  fn bind_declared_in_rid_section(
    &mut self,
    now: Instant,
    rtp_header: &rtp::Header,
  ) -> bool {
    let (mid, rid, rrid) = self.stream_ids(rtp_header);
    if !rid.is_empty() || !rrid.is_empty() {
      return false;
    }
    let arrival = self
      .ctx
      .cold
      .as_ref()
      .and_then(|c| c.arrival_mids.as_deref());
    let wire_ssrc = rtp_header.ssrc;
    let Some((index, primary, is_repair)) = self
      .rtp_transceivers
      .iter()
      .enumerate()
      .find_map(|(index, transceiver)| {
        let section = transceiver.mid().as_ref()?;
        if transceiver.stopped()
          || (!mid.is_empty() && mid != *section)
          || arrival.is_some_and(|mids| !mids.contains(section))
        {
          return None;
        }
        let receiver = transceiver.receiver().as_ref()?;
        receiver.declared_codings().iter().find_map(|declared| {
          let primary = declared.ssrc?;
          if primary == wire_ssrc {
            Some((index, primary, false))
          } else if declared.rtx.as_ref().is_some_and(|r| r.ssrc == wire_ssrc) {
            Some((index, primary, true))
          } else {
            None
          }
        })
      })
    else {
      return false;
    };

    // The payload type of the stream: an RTX packet's is its format's `apt` (RFC 4588
    // section 8.1).
    let Some(receiver) = self.rtp_transceivers[index].receiver_mut() else {
      return false;
    };
    let payload_type = if is_repair {
      let apt = receiver.get_codec_preferences().iter().find_map(|codec| {
        (codec.payload_type == rtp_header.payload_type
          && codec.rtp_codec.mime_type.eq_ignore_ascii_case(
            crate::peer_connection::configuration::media_engine::MIME_TYPE_RTX,
          ))
        .then(|| {
          crate::rtp_transceiver::rtp_sender::rtp_codec::parse_rtx_apt(
            &codec.rtp_codec.sdp_fmtp_line,
          )
        })
        .flatten()
      });
      let Some(apt) = apt else {
        return false;
      };
      apt
    } else {
      rtp_header.payload_type
    };
    if !receiver.add_declared_coding(primary) {
      return false;
    }
    debug!(
      "ssrc {wire_ssrc} is declared for mid {:?} and carries no rid: stream {primary} \
             without a rid (RFC 9143 section 9.2)",
      self.rtp_transceivers[index].mid()
    );
    self.ctx.ssrc_owners.remove(primary);
    self.bind_declared_ssrc(now, index, primary, payload_type)
  }

  /// The m= section an unknown SSRC's packet belongs to by RFC 9143 section 9.2, without a
  /// RID: the only transceiver's, the one the packet's MID names (on the transport it
  /// arrived on), or, without a MID, the one section that receives its payload type.
  fn section_of_undeclared(
    &self,
    payload_type: PayloadType,
    rtp_header: &rtp::Header,
  ) -> Option<usize> {
    if self.rtp_transceivers.len() == 1 {
      return Some(0);
    }
    // No MID (RID, RRID) in the packet: the one an RTCP SDES item gave its SSRC.
    let (mid, rid, rrid) = self.stream_ids(rtp_header);
    // A RID (or RRID) means simulcast: that is the rid path's.
    if !rid.is_empty() || !rrid.is_empty() {
      return None;
    }
    if mid.is_empty() {
      // RFC 9143 section 9.2, the last step of associating an RTP stream with an m=
      // section: "If the packet's payload type is in the payload type table, update
      // the outgoing SSRC mapping table to include an entry that maps the packet's
      // SSRC to the 'm=' section for that payload type", the table holding the
      // payload types that "uniquely identify an 'm=' section". So: the one
      // transceiver that is not stopped and receives this payload type. None, or
      // more than one, and the packet belongs nowhere ("Otherwise, drop the
      // packet"). A format a section has only because this endpoint's answer added it
      // (RFC 9429 section 5.3.1) does not count: the answer may give such a format the
      // number another section of the offer has for it (RFC 9143 section 9.1.1), and
      // counting it would take that section's payload type out of the table. A
      // stream that switches to an added format was bound with its first packet.
      let arrival = self
        .ctx
        .cold
        .as_ref()
        .and_then(|c| c.arrival_mids.as_deref());
      let mut receiving =
        self.rtp_transceivers.iter().enumerate().filter(|(_, t)| {
          !t.stopped()
            && arrival.is_none_or(|mids| {
              t.mid().as_ref().is_some_and(|mid| mids.contains(mid))
            })
            && t.receiver().as_ref().is_some_and(|receiver| {
              !receiver.is_answer_added_only(payload_type)
                && receiver
                  .receivable_codecs()
                  .any(|codec| codec.payload_type == payload_type)
            })
        });
      match (receiving.next(), receiving.next()) {
        (Some((index, _)), None) => Some(index),
        _ => None,
      }
    } else {
      // The MID table of the transport the packet arrived on: a MID of another
      // BUNDLE group's section names no section here.
      if self
        .ctx
        .cold
        .as_ref()
        .and_then(|c| c.arrival_mids.as_ref())
        .is_some_and(|mids| !mids.contains(&mid))
      {
        return None;
      }
      self
        .rtp_transceivers
        .iter()
        .position(|t| t.mid().as_deref() == Some(mid.as_str()))
    }
  }

  /// A repair packet (RTX, or FEC on an SSRC of its own) that arrives while this endpoint's
  /// offer is pending, on an SSRC nothing declares yet: the answer's `a=ssrc-group` that
  /// would name its stream has not arrived. It repairs the one stream its m= section
  /// receives (RFC 4588 section 5.3: a receiver with a single original stream associates
  /// the retransmission stream with it), so it becomes that stream's repair flow: RTX
  /// packets are de-encapsulated to the stream from here on, and the interceptors are told
  /// of the flow. The answer's groups replace the association if they say otherwise.
  fn associate_early_repair(
    &mut self,
    ssrc: SSRC,
    payload_type: PayloadType,
    rtp_header: &rtp::Header,
  ) -> bool {
    // The whole of it is for a pending offer: nothing to look at otherwise.
    if !self.rtp_transceivers.iter().any(|t| {
      t.receiver()
        .as_ref()
        .is_some_and(|receiver| receiver.has_offered())
    }) {
      return false;
    }
    let Some(index) = self.section_of_undeclared(payload_type, rtp_header)
    else {
      return false;
    };
    let transceiver = &mut self.rtp_transceivers[index];
    if transceiver.stopped() {
      return false;
    }
    let Some(receiver) = transceiver.receiver_mut() else {
      return false;
    };
    if !receiver.has_offered() {
      return false;
    }
    let is_rtx = receiver.receivable_codecs().any(|codec| {
      codec.payload_type == payload_type
        && codec.rtp_codec.mime_type.eq_ignore_ascii_case(
          crate::peer_connection::configuration::media_engine::MIME_TYPE_RTX,
        )
    });
    let parameters = receiver.stream_parameters(self.media_engine);
    let is_fec = find_receive_fec_format(&parameters.rtp_parameters.codecs)
      .is_some_and(|format| format.payload_type == payload_type);
    if !is_rtx && !is_fec {
      return false;
    }
    // One stream, without a rid, that has no repair flow of this kind yet.
    let primary = match receiver.get_coding_parameters() {
      [coding]
        if coding.rid.is_empty()
          && coding.ssrc.is_some()
          && ((is_rtx && coding.rtx.is_none())
            || (is_fec && coding.fec.is_none())) =>
      {
        coding.ssrc
      }
      _ => None,
    };
    let Some(primary) = primary else {
      return false;
    };
    let mut codings = receiver.get_coding_parameters().to_vec();
    let mut track_codings = receiver.track().codings().to_vec();
    for parameters in codings.iter_mut().chain(
      track_codings
        .iter_mut()
        .map(|coding| &mut coding.rtp_coding_parameters)
        .filter(|parameters| parameters.ssrc == Some(primary)),
    ) {
      if is_rtx {
        parameters.rtx = Some(RTCRtpRtxParameters { ssrc });
      } else {
        parameters.fec =
          Some(crate::rtp_transceiver::rtp_sender::RTCRtpFecParameters {
            ssrc,
          });
      }
    }
    receiver.set_coding_parameters(codings);
    receiver.track_mut().set_codings(track_codings);
    receiver.resync_early_streams(self.media_engine, self.interceptor);
    if is_rtx {
      self.stats.update_inbound_rtx_ssrc(primary, ssrc);
    }
    debug!("ssrc {ssrc} repairs ssrc {primary}, before the answer says so");
    true
  }

  /// [`Self::ensure_remote_stream_bound`]: unbinds `ssrc` from the receiver of transceiver
  /// `current` when the packet's MID header extension names another m= section whose
  /// receiver is free, so that the SSRC is bound there instead (RFC 9143 section 9.2: the
  /// MID "update[s] the incoming SSRC mapping table"). The stream moves whether the engine
  /// placed it by itself or the remote description declared it for `current`, as long as it
  /// is its receiver's only stream (one of several simulcast layers stays). RFC 7941 section
  /// 4.2.6: a MID value is applied only from a packet newer (by sequence number, compared
  /// modulo 2^16) than the one that moved the stream last, so a reordered packet with the
  /// old MID does not move it back.
  fn reassociate_by_mid(
    &mut self,
    current: usize,
    ssrc: SSRC,
    rtp_header: &rtp::Header,
  ) {
    if !rtp_header.extension || self.rtp_transceivers.len() <= 1 {
      return;
    }
    let mid_extension_id = self
      .media_engine
      .receive_header_extension_id(::sdp::extmap::SDES_MID_URI);
    if mid_extension_id == 0 {
      return;
    }
    let Some(payload) = rtp_header.get_extension_ref(mid_extension_id as u8)
    else {
      return;
    };
    let Ok(mid) = std::str::from_utf8(payload) else {
      return;
    };
    if mid.is_empty() {
      return;
    }
    let Some(target) = self
      .rtp_transceivers
      .iter()
      .position(|t| t.mid().as_deref() == Some(mid))
    else {
      return;
    };
    if target == current {
      return;
    }
    if let Some(&last) =
      self.ctx.cold.as_ref().and_then(|c| c.mid_moves.get(&ssrc))
      && (rtp_header.sequence_number.wrapping_sub(last) as i16) <= 0
    {
      return;
    }
    let placed = self
      .ctx
      .cold
      .as_ref()
      .is_some_and(|c| c.placed_ssrcs.contains(&ssrc));
    // The receiver's only stream, placed by the engine or declared; or one stream of
    // several (a simulcast layer, bound by its rid or declared by an `a=ssrc-group:SIM`).
    let movable = |t: &RTCRtpTransceiverInternal| {
      t.receiver().as_ref().is_some_and(|receiver| {
        let codings = receiver.track().codings();
        match codings {
          [only] => {
            (placed || receiver_declares_ssrc(t, ssrc))
              && only.rtp_coding_parameters.ssrc == Some(ssrc)
          }
          layers => layers
            .iter()
            .any(|coding| coding.rtp_coding_parameters.ssrc == Some(ssrc)),
        }
      })
    };
    let free = |t: &RTCRtpTransceiverInternal| {
      !t.stopped()
        && t
          .receiver()
          .as_ref()
          .is_some_and(|receiver| receiver.track().codings().is_empty())
    };
    if target == current
      || !movable(&self.rtp_transceivers[current])
      || !free(&self.rtp_transceivers[target])
    {
      return;
    }
    debug!(
      "ssrc {ssrc} moves to the m= section with mid {mid} (RFC 9143 section 9.2)"
    );
    if let Some(receiver) = self.rtp_transceivers[current].receiver_mut() {
      if receiver.track().codings().len() == 1 {
        receiver.interceptor_remote_streams_op(
          self.media_engine,
          self.interceptor,
          false,
        );
        receiver.set_coding_parameters(vec![]);
        receiver.track_mut().set_codings(vec![]);
      } else {
        // One layer of several: only its stream leaves. A layer named by a rid keeps
        // its place, without an SSRC, for the stream that rid names next; a declared
        // one goes.
        for info in receiver.remote_stream_infos(self.media_engine) {
          if info.ssrc == ssrc {
            self.interceptor.unbind_remote_stream(&info);
          }
        }
        let leave = |coding: &mut RTCRtpCodingParameters| -> bool {
          if coding.ssrc != Some(ssrc) {
            return true;
          }
          coding.ssrc = None;
          coding.rtx = None;
          coding.fec = None;
          !coding.rid.is_empty()
        };
        let mut parameters = receiver.get_coding_parameters().to_vec();
        parameters.retain_mut(leave);
        receiver.set_coding_parameters(parameters);
        let mut codings = receiver.track().codings().to_vec();
        codings.retain_mut(|coding| leave(&mut coding.rtp_coding_parameters));
        receiver.track_mut().set_codings(codings);
      }
    }
    self.ctx.ssrc_owners.remove(ssrc);
    let cold = self.ctx.cold_mut();
    cold.placed_ssrcs.remove(&ssrc);
    if cold.mid_moves.len() < MAX_REMOTE_CNAMES
      || cold.mid_moves.contains_key(&ssrc)
    {
      cold.mid_moves.insert(ssrc, rtp_header.sequence_number);
    }
  }

  /// RFC 9143 section 9.2: "If the RTCP packet is an SDES packet containing a MID item,
  /// update the ... SSRC mapping table" with the SSRC of the chunk and the m= section the
  /// MID names; RFC 8852 sections 3.1 and 3.2: the RtpStreamId and RepairedRtpStreamId SDES
  /// items name the rid of a stream as the header extensions do. Each is used when a stream
  /// of that SSRC arrives without the header extension ([`Self::stream_ids`]). A MID that
  /// names no m= section is not kept, nor a rid that is not 1 to 255 alphanumerics (RFC 8852
  /// section 3).
  fn process_sdes_mids(&mut self, rtcp_packets: &[Box<dyn rtcp::Packet>]) {
    let is_rid = |rid: &str| {
      !rid.is_empty()
        && rid.len() <= 255
        && rid.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    for packet in rtcp_packets {
      let Some(sdes) = packet.as_any().downcast_ref::<SourceDescription>()
      else {
        continue;
      };
      for chunk in &sdes.chunks {
        for item in &chunk.items {
          let Ok(text) = std::str::from_utf8(&item.text) else {
            continue;
          };
          match item.sdes_type {
            SdesType::SdesMid => {
              let known = self
                .rtp_transceivers
                .iter()
                .any(|t| t.mid().as_deref() == Some(text));
              if known {
                let sdes_mids = &mut self.ctx.cold_mut().sdes_mids;
                if sdes_mids.len() < MAX_REMOTE_CNAMES
                  || sdes_mids.contains_key(&chunk.source)
                {
                  sdes_mids.insert(chunk.source, text.to_owned());
                }
              }
            }
            SdesType::SdesRtpStreamId | SdesType::SdesRepairedRtpStreamId
              if is_rid(text) =>
            {
              let sdes_rids = &mut self.ctx.cold_mut().sdes_rids;
              if sdes_rids.len() >= MAX_REMOTE_CNAMES
                && !sdes_rids.contains_key(&chunk.source)
              {
                continue;
              }
              let ids = sdes_rids.entry(chunk.source).or_default();
              if item.sdes_type == SdesType::SdesRtpStreamId {
                text.clone_into(&mut ids.0);
              } else {
                text.clone_into(&mut ids.1);
              }
            }
            _ => {}
          }
        }
      }
    }
  }

  /// The MID, RID and RRID of a received packet: its header extensions', each one it does
  /// not carry taken from what an RTCP SDES item said for its SSRC
  /// ([`Self::process_sdes_mids`]). Empty when neither says.
  fn stream_ids(&self, rtp_header: &rtp::Header) -> (String, String, String) {
    let (mut mid, mut rid, mut rrid) = self
      .get_rtp_header_extension_ids(rtp_header)
      .unwrap_or_default();
    if mid.is_empty()
      && let Some(learned) = self
        .ctx
        .cold
        .as_ref()
        .and_then(|c| c.sdes_mids.get(&rtp_header.ssrc))
    {
      mid.clone_from(learned);
    }
    if rid.is_empty()
      && rrid.is_empty()
      && let Some((learned_rid, learned_rrid)) = self
        .ctx
        .cold
        .as_ref()
        .and_then(|c| c.sdes_rids.get(&rtp_header.ssrc))
    {
      rid.clone_from(learned_rid);
      rrid.clone_from(learned_rrid);
    }
    (mid, rid, rrid)
  }

  /// RFC 3550 6.6: a BYE says a source has left. W3C webrtc 9.3: when one of the SSRCs a
  /// receiver receives is removed by a BYE, its track is muted (`OnMute`); it is not
  /// ended (only negotiation ends a remote track), and its next RTP packet unmutes it.
  fn process_goodbyes(
    &mut self,
    now: Instant,
    rtcp_packets: &[Box<dyn rtcp::Packet>],
  ) {
    for packet in rtcp_packets {
      let Some(goodbye) = packet.as_any().downcast_ref::<Goodbye>() else {
        continue;
      };
      for &source in &goodbye.sources {
        self.source_left(now, source, false);
      }
    }
  }

  /// A remote source has left the session: by a BYE (RFC 3550 6.6), or by the RTP timeout
  /// (`timed_out`; RFC 3550 6.3.5: nothing heard from it for five report intervals; the RTCP
  /// session's `SourceTimedOut`). RFC 8830 section 3: a track whose SSRCs are all gone "has
  /// ended"; W3C webrtc 9.3, which governs track state under this API (RFC 9429 defers to
  /// it), has the track muted (`OnMute`) instead when the SSRC "is removed due to reception
  /// of a BYE", and only negotiation ends a remote track. Its next RTP packet unmutes it. A
  /// timeout mutes nothing (Candidate Correction 57, w3c/webrtc-pc PR #3082, removed "or via
  /// timeout"), unless `with_rtp_timeout_mutes_track`.
  fn source_left(&mut self, now: Instant, source: SSRC, timed_out: bool) {
    // RFC 4588 section 5.3: no more requests for it, so none outstanding.
    if let Some(c) = self.ctx.cold.as_mut() {
      c.rtx_requests.remove(&source);
    }
    // RFC 5576 section 5: a declared source that left, by a BYE or the member timeout
    // (`timed_out`, whatever the track does about it).
    if self
      .rtp_transceivers
      .iter()
      .any(|transceiver| receiver_declares_ssrc(transceiver, source))
    {
      let departed_declared = &mut self.ctx.cold_mut().departed_declared;
      if departed_declared.len() >= MAX_REMOTE_CNAMES {
        let transceivers = &*self.rtp_transceivers;
        departed_declared.retain(|departed| {
          transceivers
            .iter()
            .any(|transceiver| receiver_declares_ssrc(transceiver, *departed))
        });
      }
      if departed_declared.len() < MAX_REMOTE_CNAMES {
        departed_declared.insert(source);
      }
    }
    // The source left, whether it was a stream of its own or a contributor to a mixer's
    // (a CSRC): no receiver lists it any more.
    for transceiver in self.rtp_transceivers.iter_mut() {
      if let Some(receiver) = transceiver.receiver_mut() {
        receiver.forget_source(source);
      }
    }
    let Some(index) = self.rtp_transceivers.iter().position(|transceiver| {
      transceiver.receiver().as_ref().is_some_and(|receiver| {
        receiver.track().ssrcs().any(|ssrc| ssrc == source)
      })
    }) else {
      return;
    };
    let Some(receiver) = self.rtp_transceivers[index].receiver_mut() else {
      return;
    };
    // RFC 8830 section 3: "a MediaStreamTrack ... has ended when all of its SSRCs have
    // ended (BYE, timeout)", under `with_source_departure_ends_track(true)`. By default
    // W3C webrtc 9.3 governs the track's state in this API: the track is muted.
    if self.ctx.source_departure_ends_track {
      let departed = &mut self.ctx.cold_mut().departed_sources;
      if departed.len() < MAX_REMOTE_CNAMES {
        departed.insert(source);
      }
      let all_gone = receiver
        .track()
        .ssrcs()
        .all(|ssrc| ssrc == source || departed.contains(&ssrc));
      if all_gone {
        if receiver.end_track() {
          receiver.take_unannounced_end();
          let track_id = receiver.track().track_id().clone();
          self.ctx.event_outs.push_back(TaggedRTCEventInternal {
            now,
            event: RTCEventInternal::RTCPeerConnectionEvent(
              RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnClose(track_id)),
            ),
          });
        }
        return;
      }
    }
    if timed_out && !self.ctx.rtp_timeout_mutes_track {
      return;
    }
    let track = receiver.track_mut();
    if track.muted() || track.ready_state() == MediaStreamTrackState::Ended {
      return;
    }
    track.set_muted(true);
    let track_id = track.track_id().clone();
    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
      now,
      event: RTCEventInternal::RTCPeerConnectionEvent(
        RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnMute(track_id)),
      ),
    });
  }

  /// RFC 3550 6.1: every compound RTCP packet carries an SDES CNAME after its leading SR or
  /// RR. The RTCP session writes it; this covers a chain built without one, whose report
  /// interceptors emit bare reports. The CNAME is the connection's, whichever SSRC reports
  /// (RFC 8834 4.9: one CNAME per connection).
  fn add_sdes_cname(&mut self, packet: &mut TaggedPacket) {
    let Packet::Rtcp(rtcp_packets) = &mut packet.message.packet else {
      return;
    };
    let Some(first) = rtcp_packets.first() else {
      return;
    };
    let reporter =
      if let Some(sr) = first.as_any().downcast_ref::<SenderReport>() {
        sr.ssrc
      } else if let Some(rr) = first.as_any().downcast_ref::<ReceiverReport>() {
        rr.ssrc
      } else {
        return;
      };
    if rtcp_packets
      .iter()
      .any(|packet| packet.as_any().is::<SourceDescription>())
    {
      return;
    }

    rtcp_packets.insert(
      1,
      Box::new(SourceDescription {
        chunks: vec![SourceDescriptionChunk {
          source: reporter,
          items: vec![SourceDescriptionItem {
            sdes_type: SdesType::SdesCname,
            text: self.ctx.cname.clone().into(),
          }],
        }],
      }),
    );
  }

  /// What the RTCP session reports about the session, recorded for the connection.
  fn process_session_event(&mut self, now: Instant, event: &RtcpSessionEvent) {
    match event {
      RtcpSessionEvent::RemoteCname { ssrc, cname } => {
        self.stats.on_remote_cname(now, *ssrc, cname);
        let remote_cnames = &mut self.ctx.cold_mut().remote_cnames;
        if remote_cnames.len() < MAX_REMOTE_CNAMES
          || remote_cnames.contains_key(ssrc)
        {
          remote_cnames.insert(*ssrc, cname.clone());
        }
        // RFC 5576 section 6.1: an SDES CNAME other than the description's for a
        // declared SSRC (`declared_cname.rs`).
        if self.ctx.declaration_contradicted(*ssrc) {
          let mid_negotiated = self
            .media_engine
            .receive_header_extension_id(::sdp::extmap::SDES_MID_URI)
            != 0;
          for ssrc in self.ctx.withdraw_contradicted_declarations(
            self.rtp_transceivers,
            mid_negotiated,
          ) {
            self.ctx.event_outs.push_back(TaggedRTCEventInternal {
              now,
              event: RTCEventInternal::RTCPeerConnectionEvent(
                RTCPeerConnectionEvent::OnRemoteCnameMismatch(ssrc),
              ),
            });
          }
        }
      }
      RtcpSessionEvent::SsrcCollision { ssrc, replacement } => {
        // RFC 3550 8.2, RFC 5576 section 5, RFC 8834 section 4.8. The session's own
        // reporting SSRC has already moved. A sender's moves to `replacement`: its
        // streams are bound again (the RTCP session says BYE for the old SSRC when its
        // stream is unbound), its statistics start over under the new one, and the
        // next description signals it with `previous-ssrc` (negotiation-needed). The
        // application is told, once per SSRC.
        // The encodings, not the signalled track: a sender whose track was removed
        // signals none, but its streams stay bound and report (`detach_track`).
        let is_sender = self.rtp_transceivers.iter().any(|transceiver| {
          transceiver
            .sender()
            .as_ref()
            .is_some_and(|sender| sender.holds_ssrc(*ssrc))
        });
        log::warn!(
          "ssrc collision: a remote source uses the local ssrc {ssrc}"
        );
        if Some(*ssrc) == self.ctx.reporting_ssrc {
          self.ctx.reporting_ssrc = Some(*replacement);
        }
        if is_sender && self.ctx.cold_mut().ssrc_collisions.insert(*ssrc) {
          for transceiver in self.rtp_transceivers.iter_mut() {
            let Some(sender) = transceiver.sender_mut() else {
              continue;
            };
            let Some(primary) = sender.replace_ssrc(*ssrc, *replacement) else {
              continue;
            };
            sender.rebind_local_streams(self.media_engine, self.interceptor);
            if primary == *ssrc {
              self.stats.replace_outbound_rtp_stream(*ssrc, *replacement);
            }
            self.ctx.ssrcs_replaced = true;
          }
          // The pacer weighs streams by media SSRC (RFC 8835 section 4.1): the new
          // SSRC takes the encoding's priority.
          let weights = crate::peer_connection::priority::pacer_priorities(
            self.rtp_transceivers,
          );
          if let Err(err) = self.interceptor.handle_write(
            interceptor::PacerPriorities::new(weights).into_packet(now),
          ) {
            log::warn!(
              "pacer priorities after the collision of ssrc {ssrc}: {err}"
            );
          }
          self.ctx.event_outs.push_back(TaggedRTCEventInternal {
            now,
            event: RTCEventInternal::RTCPeerConnectionEvent(
              RTCPeerConnectionEvent::OnSsrcCollision(*ssrc),
            ),
          });
        }
      }
      // RFC 3550 6.3.5: the remote source timed out; it is gone as after a BYE, but its
      // track is not muted for it (W3C webrtc-pc Candidate Correction 57).
      RtcpSessionEvent::SourceTimedOut { ssrc } => {
        self.source_left(now, *ssrc, true)
      }
      // RFC 8108 6.1: the SSRC the first stream is to be sent on.
      RtcpSessionEvent::ReportingSsrc { ssrc } => {
        // The reporting SSRC went without a started stream on it: it said BYE (RFC
        // 8108 6.2). A sender still waiting to start with it is given another one.
        if let Some(old) = self.ctx.reporting_ssrc
          && *ssrc != Some(old)
        {
          let (mut taken_over, mut waiting) = (false, false);
          for sender in self
            .rtp_transceivers
            .iter()
            .filter(|transceiver| !transceiver.stopped())
            .filter_map(|transceiver| transceiver.sender().as_ref())
          {
            if sender.holds_ssrc(old) {
              if sender.has_sent() {
                taken_over = true;
              } else {
                waiting = true;
              }
            }
          }
          if waiting
            && !taken_over
            && !self
              .ctx
              .cold
              .as_ref()
              .is_some_and(|c| c.retired_reporting_ssrcs.contains(&old))
          {
            self.ctx.cold_mut().retired_reporting_ssrcs.push(old);
          }
        }
        self.ctx.reporting_ssrc = *ssrc;
      }
      _ => {}
    }
  }

  /// The RTCP session of RTP session `session` (a transport) joins, under the connection's
  /// CNAME and with what SRTCP adds to each of its packets (RFC 3711 section 3.4) and SRTP to
  /// each RTP packet (section 3.1, counted in the measured media): the transport has SRTP keys and carries a negotiated RTP m= section (RFC 3550 section 6;
  /// RFC 8834 section 4.1). Before this the session sends nothing.
  pub(crate) fn join_rtcp_session(
    &mut self,
    now: Instant,
    session: usize,
    srtcp_overhead: usize,
    srtp_overhead: usize,
  ) -> Result<()> {
    for control in [
      RtcpSessionControl::Cname(self.ctx.cname.clone()),
      RtcpSessionControl::SrtcpOverhead(srtcp_overhead),
      RtcpSessionControl::SrtpOverhead(srtp_overhead),
      RtcpSessionControl::Start,
    ] {
      let mut packet = control.into_packet(now);
      packet
        .message
        .add(interceptor::RtpSession(session).attribute());
      self.interceptor.handle_write(packet)?;
    }
    Ok(())
  }

  pub(crate) fn ctx_mut(&mut self) -> &mut InterceptorHandlerContext {
    self.ctx
  }

  /// The RTP session `session` has no negotiated RTP m= section any more: its RTCP session
  /// says BYE for every SSRC it used (RFC 3550 section 6.6) and is silent from then on.
  pub(crate) fn leave_rtcp_session(
    &mut self,
    now: Instant,
    session: usize,
  ) -> Result<()> {
    let mut packet = RtcpSessionControl::Leave.into_packet(now);
    packet
      .message
      .add(interceptor::RtpSession(session).attribute());
    Ok(self.interceptor.handle_write(packet)?)
  }

  /// RFC 3550 6.6: the connection is closing, so every local SSRC says BYE. Called before
  /// the transports are torn down, while the BYE can still be routed.
  pub(crate) fn request_goodbye(&mut self, now: Instant) {
    if self.ctx.is_dtls_handshake_complete
      && (!self.rtp_transceivers.is_empty()
        || self
          .ctx
          .cold
          .as_ref()
          .is_some_and(|c| !c.rtcp_joined.is_empty()))
    {
      let _ = self
        .interceptor
        .handle_write(RtcpSessionControl::Leave.into_packet(now));
    }
  }

  /// Rewrite an RTX packet into the original packet it carries (RFC 4588 4), when it is one.
  /// Returns the SSRC and sequence number it had on the wire when it was rewritten.
  fn deencapsulate_if_rtx(
    &mut self,
    rtp_packet: &mut rtp::Packet,
  ) -> Option<(SSRC, u16)> {
    let is_primary = self
      .ctx
      .ssrc_owners
      .cached(
        rtp_packet.header.ssrc,
        self.rtp_transceivers,
        receiver_declares_ssrc,
      )
      .is_some();
    if is_primary {
      return None;
    }
    let (primary_ssrc, primary_payload_type) = self.rtx_primary_for(
      rtp_packet.header.ssrc,
      rtp_packet.header.payload_type,
    )?;
    let arrived_as =
      (rtp_packet.header.ssrc, rtp_packet.header.sequence_number);
    deencapsulate_rtx(rtp_packet, primary_ssrc, primary_payload_type)
      .then_some(arrived_as)
  }

  /// RTX SSRC of one of this endpoint's receive codings (declared via
  /// `a=ssrc-group:FID <primary> <rtx>` in the remote SDP, RFC 5576). The original payload type
  /// is resolved from the negotiated RTX codec's `apt=` parameter, looked up by the packet's RTX
  /// `payload_type`. Returns `None` when the SSRC is not a known RTX SSRC or the `apt` mapping
  /// cannot be resolved.
  /// The primary encoding of the RED format `payload_type` (RFC 2198 section 5: the first
  /// payload type of its fmtp) when a receiver lists both; `payload_type` otherwise.
  fn red_primary_for(&self, payload_type: PayloadType) -> PayloadType {
    self
      .rtp_transceivers
      .iter()
      .filter_map(|transceiver| transceiver.receiver().as_ref())
      .find_map(|receiver| {
        let red = receiver.receivable_codecs().find(|codec| {
          codec.payload_type == payload_type
            && codec
              .rtp_codec
              .mime_type
              .rsplit_once('/')
              .is_some_and(|(_, sub)| sub.eq_ignore_ascii_case("red"))
        })?;
        let primary =
          *rtp::codec::red::parse_red_fmtp(red.rtp_codec.sdp_fmtp_line.trim())
            .ok()?
            .first()?;
        receiver
          .receivable_codecs()
          .any(|codec| codec.payload_type == primary)
          .then_some(primary)
      })
      .unwrap_or(payload_type)
  }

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

  /// Returns whether a receiver owns `ssrc`, establishing it if this is its first packet.
  ///
  /// The return value is "this SSRC is accounted for", not "work was done": an already-bound
  /// stream must still stop the caller from trying the rid and undeclared paths, exactly as the
  /// endpoint's `find_track_id_by_ssrc` returning `Some` used to.
  fn bind_declared_ssrc(
    &mut self,
    now: Instant,
    id: usize,
    ssrc: SSRC,
    payload_type: PayloadType,
  ) -> bool {
    let Some(receiver) = self.rtp_transceivers[id].receiver().as_ref() else {
      return false;
    };
    if !receiver
      .track()
      .ssrcs()
      .any(|track_ssrc| track_ssrc == ssrc)
    {
      return false;
    }

    let is_track_codec_empty = receiver
      .track()
      .get_codec_by_ssrc(ssrc)
      .is_some_and(|codec| codec.mime_type.is_empty());

    // `payload_type` is the *primary* codec's: an RTX packet was resolved back to the stream it
    // repairs before we got here. FEC de-encapsulation is still TODO (see #12). A DTMF or
    // comfort-noise packet that comes first leaves the stream unestablished: the next media
    // packet says what the track's codec is.
    let track_codec = if is_track_codec_empty
      && let Some(codec) = receiver.receivable_codecs().find(|codec| {
        codec.payload_type == payload_type
          && !is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
      }) {
      Some((codec.rtp_codec.clone(), codec.payload_type))
    } else {
      None
    };

    let Some((codec, payload_type)) = track_codec else {
      // Already established — the common case, once per packet after the first.
      return true;
    };

    // Get kind and mid before borrowing receiver mutably
    let transceiver = &mut self.rtp_transceivers[id];
    let kind = transceiver.kind();
    let mid = transceiver.mid().clone().unwrap_or_default();
    let Some(receiver) = transceiver.receiver_mut() else {
      return false;
    };

    // Get RTX and FEC SSRCs from coding parameters
    let (rtx_ssrc, fec_ssrc) = receiver
      .get_coding_parameters()
      .iter()
      .find(|c| c.ssrc == Some(ssrc))
      .map(|c| {
        (
          c.rtx.as_ref().map(|r| r.ssrc),
          c.fec.as_ref().map(|f| f.ssrc),
        )
      })
      .unwrap_or((None, None));

    let parameters = receiver.stream_parameters(self.media_engine);
    // Both halves or neither, per repair flow — see `interceptor_remote_streams_op`. RTX and
    // FEC are handled identically: both repair this stream from a separate SSRC.
    let rtx = rtx_ssrc.zip(find_rtx_payload_type(
      payload_type,
      &parameters.rtp_parameters.codecs,
    ));
    let fec =
      fec_ssrc.zip(find_receive_fec_format(&parameters.rtp_parameters.codecs));

    RTCRtpReceiverInternal::interceptor_remote_stream_op(
      self.interceptor,
      true,
      ssrc,
      rtx.map(|(ssrc_rtx, _)| ssrc_rtx),
      fec.as_ref().map(|(ssrc_fec, _)| *ssrc_fec),
      payload_type,
      rtx.map(|(_, payload_type_rtx)| payload_type_rtx),
      fec.as_ref().map(|(_, fec_format)| fec_format),
      &codec,
      &parameters.rtp_parameters.header_extensions,
      &parameters.rtp_parameters.codecs,
    );

    // Each repair flow is also bound in its own right, exactly as
    // `interceptor_remote_streams_op` does it: a real RTP stream with its own SSRC and
    // sequence-number space, which an interceptor tracking arrivals has to know about. Binding
    // only the primary here would also leave the pair unbalanced — `stop` unbinds all three, so
    // the repair flows would be unbound having never been bound.
    if let Some((ssrc_rtx, payload_type_rtx)) = rtx {
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        true,
        ssrc_rtx,
        None,
        None,
        payload_type_rtx,
        None,
        None,
        &repair_flow_codec(&codec),
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }

    if let Some((ssrc_fec, fec_format)) = fec {
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        true,
        ssrc_fec,
        None,
        None,
        fec_format.payload_type,
        None,
        None,
        &repair_flow_codec(&codec),
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }

    // Set valid Codec for track when received the first RTP packet for such ssrc stream
    // assert not inserting new entry
    let track_id = receiver.track().track_id().clone();
    let stream_id = receiver.track().stream_id().to_owned();
    let ccfb = negotiates_ccfb(
      codec
        .rtcp_feedback
        .iter()
        .map(|f| (f.typ.as_str(), f.parameter.as_str())),
    );
    let new_entry = receiver.track_mut().set_codec_by_ssrc(codec, ssrc);
    assert!(!new_entry);

    // Create inbound stream accumulator before firing OnOpen event
    self.stats.get_or_create_inbound_rtp_streams(
      ssrc, kind, &track_id, &mid, rtx_ssrc, fec_ssrc, id,
    );
    self.stats.set_inbound_ccfb(ssrc, ccfb);

    self.ctx.newly_bound = Some(id);
    self.emit_on_open(now, id, track_id, stream_id, ssrc, None);
    true
  }

  /// The single-media-section shortcut: an SSRC absent from the SDP, resolved by there being
  /// only one place it could belong to.
  /// An SSRC the remote description doesn't declare, for a receiver that expects one: the
  /// only transceiver's, or — with several media sections — the one the packet's MID header
  /// extension names without a RID (RFC 9143 section 9.2: a=ssrc lines are optional, the MID
  /// identifies the m-section), or, for a packet with no MID, the one transceiver that
  /// receives the packet's payload type.
  fn bind_undeclared_ssrc(
    &mut self,
    now: Instant,
    ssrc: SSRC,
    payload_type: PayloadType,
    rtp_header: &rtp::Header,
    first_payload_bytes: Option<u16>,
  ) -> bool {
    let Some(index) = self.section_of_undeclared(payload_type, rtp_header)
    else {
      return false;
    };

    // A retransmission stream of a single-stream receiver, named by its payload type.
    if let Some(bound) = self.associate_rtx_by_apt(index, ssrc, payload_type) {
      return bound;
    }
    // One of a receiver of several streams, named by the request it answers.
    if let Some(bound) = self.associate_rtx_by_request(
      now,
      index,
      ssrc,
      payload_type,
      first_payload_bytes,
    ) {
      return bound;
    }

    // RFC 8853 section 5.3.2: where this endpoint's pending offer asks for simulcast, a
    // stream without a rid is the one stream of an answerer that declined it.
    let (_, rid, rrid) = self.stream_ids(rtp_header);
    if rid.is_empty()
      && rrid.is_empty()
      && let Some(receiver) = self
        .rtp_transceivers
        .get_mut(index)
        .and_then(|transceiver| transceiver.receiver_mut().as_mut())
      && receiver.offered_layers_unbound()
      && receiver.receivable_codecs().any(|codec| {
        codec.payload_type == payload_type
          && !is_repair_mime_type(&codec.rtp_codec.mime_type)
          && !is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
      })
    {
      receiver.drop_offered_layers();
    }

    // A receiver that already has a stream: a simulcast one (its codings have rids) is the
    // rid path's. One of a single stream takes the new SSRC over when the packet is media
    // of its section: the remote source moved to another SSRC (RFC 7160 section 4.1: an
    // SSRC per clock rate; RFC 3550 section 8.2: a collision), and RFC 8834 section 4.3
    // wants every negotiated format accepted at any time. The track carries on under the
    // new SSRC; the old stream is unbound.
    let mut takeover = false;
    if let Some(transceiver) = self.rtp_transceivers.get(index)
      && let Some(receiver) = transceiver.receiver()
      && !receiver.track().codings().is_empty()
    {
      let codings = receiver.track().codings();
      let single = codings.len() == 1
        && codings[0].rtp_coding_parameters.rid.is_empty()
        && codings[0].rtp_coding_parameters.ssrc != Some(ssrc);
      let media = receiver.get_codec_preferences().iter().any(|codec| {
        codec.payload_type == payload_type
          && !is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
          && !is_repair_mime_type(&codec.rtp_codec.mime_type)
      });
      if !(single && media) {
        // A section that declares several sources: the new SSRC takes the place of the
        // one that left, when exactly one did (RFC 5576 section 5).
        if media && codings.len() > 1 {
          return self.replace_departed_source(index, ssrc, payload_type);
        }
        // it is rid-based (or already bound), let's use the rid path
        return false;
      }
      let old = codings[0].rtp_coding_parameters.ssrc;
      debug!(
        "ssrc {ssrc} takes over the stream of ssrc {old:?} in transceiver {index}"
      );
      if let Some(receiver) = self.rtp_transceivers[index].receiver_mut() {
        receiver.interceptor_remote_streams_op(
          self.media_engine,
          self.interceptor,
          false,
        );
        receiver.set_coding_parameters(vec![]);
        receiver.track_mut().set_codings(vec![]);
      }
      if let Some(old) = old {
        self.ctx.ssrc_owners.remove(old);
        if let Some(c) = self.ctx.cold.as_mut() {
          c.placed_ssrcs.remove(&old);
        }
      }
      takeover = true;
    }

    let Some(transceiver) = self.rtp_transceivers.get_mut(index) else {
      return false;
    };
    // Get kind and mid before borrowing receiver mutably
    let kind = transceiver.kind();
    let mid = transceiver.mid().clone().unwrap_or_default();

    let Some(receiver) = transceiver.receiver_mut() else {
      return false;
    };
    // A DTMF or comfort-noise packet does not say what the stream is sent with: the stream
    // is placed by its first media packet. Nor does a repair packet (RTX, FEC): it is
    // another stream's.
    let Some(codec) = receiver
      .receivable_codecs()
      .find(|codec| {
        codec.payload_type == payload_type
          && !is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
          && !is_repair_mime_type(&codec.rtp_codec.mime_type)
      })
      .cloned()
    else {
      return false;
    };

    let receive_codings = vec![RTCRtpCodingParameters {
      rid: "".to_string(),
      ssrc: Some(ssrc),
      rtx: None,
      fec: None,
      ..Default::default()
    }];
    receiver.set_coding_parameters(receive_codings);
    let placed = &mut self.ctx.cold_mut().placed_ssrcs;
    if placed.len() < MAX_REMOTE_CNAMES {
      placed.insert(ssrc);
    }

    let parameters = receiver.stream_parameters(self.media_engine);
    // An undeclared SSRC arrived without any `a=ssrc-group` to associate it with, so there is
    // no repair flow to report — the codings above are built with `fec: None`.
    RTCRtpReceiverInternal::interceptor_remote_stream_op(
      self.interceptor,
      true,
      ssrc,
      None,
      None,
      codec.payload_type,
      None,
      None,
      &codec.rtp_codec,
      &parameters.rtp_parameters.header_extensions,
      &parameters.rtp_parameters.codecs,
    );

    let track_id = receiver.track().track_id().to_owned();
    let stream_id = receiver.track().stream_id().to_owned();
    let ccfb = negotiates_ccfb(
      codec
        .rtp_codec
        .rtcp_feedback
        .iter()
        .map(|f| (f.typ.as_str(), f.parameter.as_str())),
    );
    // assert it inserts a new entry
    let new_entry = receiver
      .track_mut()
      .set_codec_by_ssrc(codec.rtp_codec, ssrc);
    assert!(new_entry);

    // Create inbound stream accumulator before firing OnOpen event
    // Note: undeclared SSRC case doesn't have RTX/FEC info
    self.stats.get_or_create_inbound_rtp_streams(
      ssrc, kind, &track_id, &mid, None, None, index,
    );
    self.stats.set_inbound_ccfb(ssrc, ccfb);

    self.ctx.newly_bound = Some(index);
    // The track the new SSRC took over is open already.
    if !takeover {
      self.emit_on_open(now, index, track_id, stream_id, ssrc, None);
    }
    true
  }

  /// RFC 5576 section 5: "If only a single source with a given CNAME has collided, the other
  /// RTP session members can infer a correspondence between the source's old and new SSRC
  /// IDs without requiring an updated session description. However, if more than one source
  /// collides at once, or if sources are leaving and re-joining, this inference is not
  /// possible." A media packet from an SSRC no description declares, in transceiver
  /// `index`'s section whose receiver has several declared sources (an
  /// `a=ssrc-group:SIM`), takes the place of the declared source that left (an RTCP BYE,
  /// which RFC 3550 section 8.2 sends for the old SSRC of a collision, or the RTCP
  /// session's member timeout, RFC 3550 section 6.3.5; `departed_declared`), when exactly
  /// one of the section's declared sources has left and not come back, counting only those
  /// whose CNAME (the one their SDES named, else the one the description declared) is the
  /// new source's, where both are known. With none, or two or more, nothing is replaced and
  /// the packet is dropped, as without the inference.
  ///
  /// The source's stream moves to the new SSRC: the old stream and its repair flows are
  /// unbound, the new one is bound with the packet's codec (its RTX stream is associated
  /// again, by request: [`Self::associate_rtx_by_request`]), and the track carries on (no
  /// second announcement).
  fn replace_departed_source(
    &mut self,
    index: usize,
    ssrc: SSRC,
    payload_type: PayloadType,
  ) -> bool {
    let Some(transceiver) = self.rtp_transceivers.get(index) else {
      return false;
    };
    let Some(receiver) = transceiver.receiver().as_ref() else {
      return false;
    };
    let cname_of = |source: SSRC| {
      let c = self.ctx.cold.as_ref()?;
      c.remote_cnames
        .get(&source)
        .or_else(|| c.declared_cnames.get(&source))
    };
    let new_cname = self
      .ctx
      .cold
      .as_ref()
      .and_then(|c| c.remote_cnames.get(&ssrc));
    let departed: Vec<SSRC> = receiver
      .get_coding_parameters()
      .iter()
      .filter(|coding| coding.rid.is_empty())
      .filter_map(|coding| coding.ssrc)
      .filter(|source| {
        self
          .ctx
          .cold
          .as_ref()
          .is_some_and(|c| c.departed_declared.contains(source))
      })
      .filter(|source| match (new_cname, cname_of(*source)) {
        (Some(new), Some(old)) => new == old,
        _ => true,
      })
      .collect();
    let [old] = departed[..] else {
      debug!(
        "ssrc {ssrc}: the declared sources {departed:?} of transceiver {index} left, \
                 not one: nothing replaced (RFC 5576 section 5)"
      );
      return false;
    };
    let Some(codec) = receiver
      .receivable_codecs()
      .find(|codec| {
        codec.payload_type == payload_type
          && !is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
          && !is_repair_mime_type(&codec.rtp_codec.mime_type)
      })
      .cloned()
    else {
      return false;
    };
    let kind = transceiver.kind();
    let mid = transceiver.mid().clone().unwrap_or_default();
    let Some(receiver) = self.rtp_transceivers[index].receiver_mut() else {
      return false;
    };
    let repairs: Vec<SSRC> = receiver
      .get_coding_parameters()
      .iter()
      .filter(|coding| coding.ssrc == Some(old))
      .flat_map(|coding| {
        [
          coding.rtx.as_ref().map(|rtx| rtx.ssrc),
          coding.fec.as_ref().map(|fec| fec.ssrc),
        ]
      })
      .flatten()
      .collect();
    for info in receiver.remote_stream_infos(self.media_engine) {
      if info.ssrc == old || repairs.contains(&info.ssrc) {
        self.interceptor.unbind_remote_stream(&info);
      }
    }
    let replace = |coding: &mut RTCRtpCodingParameters| {
      if coding.ssrc == Some(old) {
        coding.ssrc = Some(ssrc);
        coding.rtx = None;
        coding.fec = None;
      }
    };
    let mut parameters = receiver.get_coding_parameters().to_vec();
    parameters.iter_mut().for_each(replace);
    receiver.set_coding_parameters(parameters);
    let mut codings = receiver.track().codings().to_vec();
    codings
      .iter_mut()
      .for_each(|coding| replace(&mut coding.rtp_coding_parameters));
    receiver.track_mut().set_codings(codings);
    receiver
      .track_mut()
      .set_codec_by_ssrc(codec.rtp_codec.clone(), ssrc);
    let stream = receiver.stream_parameters(self.media_engine);
    RTCRtpReceiverInternal::interceptor_remote_stream_op(
      self.interceptor,
      true,
      ssrc,
      None,
      None,
      codec.payload_type,
      None,
      None,
      &codec.rtp_codec,
      &stream.rtp_parameters.header_extensions,
      &stream.rtp_parameters.codecs,
    );
    let track_id = receiver.track().track_id().to_owned();
    debug!(
      "ssrc {ssrc} takes the place of the declared source {old}, the one of transceiver \
             {index} that left (RFC 5576 section 5)"
    );
    for repair in repairs {
      self.ctx.ssrc_owners.remove(repair);
    }
    self.ctx.ssrc_owners.remove(old);
    if let Some(c) = self.ctx.cold.as_mut() {
      c.departed_declared.remove(&old);
    }
    if let Some(c) = self.ctx.cold.as_mut() {
      c.rtx_requests.remove(&old);
    }
    self.stats.remove_inbound_rtp_stream(old);
    self.stats.get_or_create_inbound_rtp_streams(
      ssrc, kind, &track_id, &mid, None, None, index,
    );
    self.stats.set_inbound_ccfb(
      ssrc,
      negotiates_ccfb(
        codec
          .rtp_codec
          .rtcp_feedback
          .iter()
          .map(|f| (f.typ.as_str(), f.parameter.as_str())),
      ),
    );
    self.ctx.newly_bound = Some(index);
    true
  }

  /// RFC 6051 section 3.3: the `ntp-64` or `ntp-56` timestamp `packet` carries, if its
  /// stream negotiated either, as the stream's newest RTP-to-NTP mapping.
  fn record_in_band_ntp(
    &mut self,
    packet: &rtp::Packet,
    now: Instant,
    ntp_64_id: u8,
    ntp_56_id: u8,
  ) {
    use shared::marshal::Unmarshal;
    if packet.header.extensions.is_empty() {
      return;
    }
    let Some(stream) =
      self.stats.inbound_rtp_streams.get_mut(&packet.header.ssrc)
    else {
      return;
    };
    let ntp = if let Some(mut value) = (ntp_64_id != 0)
      .then_some(ntp_64_id)
      .and_then(|id| packet.header.get_extension_ref(id))
    {
      rtp::extension::ntp_timestamp_extension::Ntp64Extension::unmarshal(
        &mut value,
      )
      .ok()
      .map(|extension| extension.ntp_time)
    } else if let Some(mut value) = (ntp_56_id != 0)
      .then_some(ntp_56_id)
      .and_then(|id| packet.header.get_extension_ref(id))
    {
      let report = stream.remote_ntp_time;
      rtp::extension::ntp_timestamp_extension::Ntp56Extension::unmarshal(
        &mut value,
      )
      .ok()
      .zip(report)
      .map(|(extension, report)| extension.ntp_time(report))
    } else {
      None
    };
    // RFC 7164 section 5: "generating or using NTP timestamps during the entire last second
    // of a day on which a positive leap second has been scheduled SHOULD be avoided"; one
    // is assumed at the end of every month (section 5.1). A timestamp from the two seconds
    // around it is not used, as a sender report's is not (`rtcp_session` `observe_rtcp`):
    // the stream keeps the mapping it had.
    if let Some(ntp) =
      ntp.filter(|ntp| *ntp != 0 && !shared::time::near_leap_second(*ntp))
    {
      stream.in_band_ntp = Some((ntp, packet.header.timestamp, now));
      stream.on_in_band_ntp_clock();
    }
  }

  /// RFC 4588 section 5.3: "Upon reception of original RTP packets with a new SSRC, the
  /// receiver MUST perform the SSRC association again". An RTX packet from an SSRC no
  /// description or header extension associates, whose payload type is an RTX format of
  /// transceiver `index`'s section (its `apt` a media format there), belongs to the one
  /// original stream of that section's single-stream receiver (the MID, or the section's
  /// payload types, named the section; SSRC multiplexing, one original per section, so the
  /// association is not ambiguous): it becomes that stream's RTX SSRC, in place of the one
  /// before (the sender moved both, RFC 7160 section 4.1, or restarted its RTX stream).
  ///
  /// `None` when the packet is not RTX of such a receiver; `Some(false)` when it is RTX but
  /// there is no original stream to associate it with yet (it is dropped).
  fn associate_rtx_by_apt(
    &mut self,
    index: usize,
    ssrc: SSRC,
    payload_type: PayloadType,
  ) -> Option<bool> {
    let codec = self.rtx_format_of(index, payload_type)?;
    let receiver = self.rtp_transceivers.get(index)?.receiver().as_ref()?;
    // Before its original stream there is nothing to associate it with: a retransmission
    // is never a stream of its own.
    if receiver.get_coding_parameters().is_empty() {
      return Some(false);
    }
    let single = receiver.get_coding_parameters().len() == 1
      && receiver.get_coding_parameters()[0].rid.is_empty();
    if !single {
      return None;
    }
    let Some(primary) = receiver.get_coding_parameters()[0]
      .ssrc
      .filter(|primary| *primary != ssrc)
    else {
      return Some(false);
    };
    debug!(
      "rtx ssrc {ssrc} associated with ssrc {primary} by its payload type (RFC 4588 5.3)"
    );
    Some(self.set_rtx_association(index, primary, ssrc, &codec))
  }

  /// The RTX format `payload_type` of transceiver `index`'s section, when its `apt` is a
  /// media format there (RFC 4588 section 8.1).
  fn rtx_format_of(
    &self,
    index: usize,
    payload_type: PayloadType,
  ) -> Option<RTCRtpCodecParameters> {
    let receiver = self.rtp_transceivers.get(index)?.receiver().as_ref()?;
    let codec = receiver.get_codec_preferences().iter().find(|codec| {
      codec.payload_type == payload_type
        && codec.rtp_codec.mime_type.eq_ignore_ascii_case(
          crate::peer_connection::configuration::media_engine::MIME_TYPE_RTX,
        )
    })?;
    let apt = crate::rtp_transceiver::rtp_sender::rtp_codec::parse_rtx_apt(
      &codec.rtp_codec.sdp_fmtp_line,
    )?;
    receiver
      .get_codec_preferences()
      .iter()
      .any(|media| media.payload_type == apt)
      .then(|| codec.clone())
  }

  /// Makes `ssrc` the RTX stream of the original stream `primary` of transceiver `index`'s
  /// receiver, in place of the one before (unbound), and binds it to the interceptors as a
  /// stream of its own. False when the receiver has no such stream.
  fn set_rtx_association(
    &mut self,
    index: usize,
    primary: SSRC,
    ssrc: SSRC,
    codec: &RTCRtpCodecParameters,
  ) -> bool {
    let Some(receiver) = self
      .rtp_transceivers
      .get_mut(index)
      .and_then(|transceiver| transceiver.receiver_mut().as_mut())
    else {
      return false;
    };
    let mut codings = receiver.get_coding_parameters().to_vec();
    let Some(coding) = codings
      .iter_mut()
      .find(|coding| coding.ssrc == Some(primary))
    else {
      return false;
    };
    let replaced = coding.rtx.as_ref().map(|rtx| rtx.ssrc);
    coding.rtx = Some(RTCRtpRtxParameters { ssrc });
    receiver.set_coding_parameters(codings);
    let parameters = receiver.get_parameters(self.media_engine);
    let flow = repair_flow_codec(&codec.rtp_codec);
    for (bind, repair) in
      [(false, replaced.filter(|r| *r != 0)), (true, Some(ssrc))]
    {
      let Some(repair) = repair else {
        continue;
      };
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        bind,
        repair,
        None,
        None,
        codec.payload_type,
        None,
        None,
        &flow,
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }
    if let Some(replaced) = replaced {
      self.ctx.ssrc_owners.remove(replaced);
    }
    // Resolved: its requests no longer bear on any association.
    if let Some(c) = self.ctx.cold.as_mut() {
      c.rtx_requests.remove(&primary);
    }
    self.stats.update_inbound_rtx_ssrc(primary, ssrc);
    true
  }

  /// RFC 4588 section 5.3: the original streams of transceiver `index`'s receiver whose
  /// retransmission stream is to be associated by request, when the receiver has several
  /// streams (with one, [`Self::associate_rtx_by_apt`] settles it): each that has an SSRC
  /// and no RTX stream yet, where nothing else would name one (an `a=ssrc-group:FID` gives
  /// it with the description; a layer named by a rid gets it from the RepairedRtpStreamId
  /// when that header extension is negotiated). Empty when the section negotiates no RTX
  /// format.
  fn awaiting_rtx_association(&self, index: usize) -> Vec<SSRC> {
    let Some(transceiver) = self.rtp_transceivers.get(index) else {
      return vec![];
    };
    let Some(receiver) = transceiver.receiver().as_ref() else {
      return vec![];
    };
    let codings = receiver.get_coding_parameters();
    if transceiver.stopped()
      || codings.len() < 2
      || !receiver.get_codec_preferences().iter().any(|codec| {
        codec.rtp_codec.mime_type.eq_ignore_ascii_case(
          crate::peer_connection::configuration::media_engine::MIME_TYPE_RTX,
        )
      })
    {
      return vec![];
    }
    let rrid_negotiated = self.media_engine.receive_header_extension_id(
      ::sdp::extmap::SDES_REPAIR_RTP_STREAM_ID_URI,
    ) != 0;
    codings
      .iter()
      .filter(|coding| {
        coding.rtx.is_none() && (coding.rid.is_empty() || !rrid_negotiated)
      })
      .filter_map(|coding| coding.ssrc)
      .collect()
  }

  /// RFC 4588 section 5.3, SSRC multiplexing: "Upon reception of a retransmission packet
  /// whose original sequence number has been previously requested, the receiver can derive
  /// that the SSRC of the retransmission packet is associated to the sender SSRC from which
  /// the packet was requested." An RTX packet from an SSRC nothing associates, whose payload
  /// type is an RTX format of transceiver `index`'s section, is associated with the one
  /// original stream of that section's receiver ([`Self::awaiting_rtx_association`]) that
  /// has an outstanding request (`rtx_requests`) for its original sequence number
  /// (`first_payload_bytes`), when that stream's CNAME, if known, is the RTX stream's ("look
  /// for two streams that have the same CNAME"). Nothing is associated on a guess: a packet
  /// that answers no outstanding request, or that two streams' requests would both match
  /// (which [`Self::hold_ambiguous_requests`] keeps from happening with this endpoint's own
  /// requests), or that carries no original sequence number (a padding-only probe), is
  /// dropped, and the next retransmission tries again.
  ///
  /// `None` when the packet is not RTX of such a receiver.
  fn associate_rtx_by_request(
    &mut self,
    now: Instant,
    index: usize,
    ssrc: SSRC,
    payload_type: PayloadType,
    first_payload_bytes: Option<u16>,
  ) -> Option<bool> {
    let codec = self.rtx_format_of(index, payload_type)?;
    let awaiting = self.awaiting_rtx_association(index);
    if awaiting.is_empty() {
      return None;
    }
    let Some(osn) = first_payload_bytes else {
      return Some(false);
    };
    let cold = self.ctx.cold.as_ref();
    let cname = cold.and_then(|c| c.remote_cnames.get(&ssrc));
    let answered: Vec<SSRC> = awaiting
      .into_iter()
      .filter(|original| {
        cold
          .and_then(|c| c.rtx_requests.get(original))
          .and_then(|requests| requests.get(&osn))
          .is_some_and(|sent| {
            now.saturating_duration_since(*sent) < RTX_REQUEST_LIFETIME
          })
      })
      .filter(|original| {
        match (cname, cold.and_then(|c| c.remote_cnames.get(original))) {
          (Some(rtx), Some(original)) => rtx == original,
          _ => true,
        }
      })
      .collect();
    let [primary] = answered[..] else {
      debug!(
        "rtx ssrc {ssrc}: original sequence number {osn} answers the outstanding \
                 requests of {answered:?}, not of one stream: not associated (RFC 4588 5.3)"
      );
      return Some(false);
    };
    debug!(
      "rtx ssrc {ssrc} associated with ssrc {primary} by the request for {osn} it \
             answers (RFC 4588 5.3)"
    );
    Some(self.set_rtx_association(index, primary, ssrc, &codec))
  }

  /// RFC 4588 section 5.3: "the receiver MUST NOT have two outstanding requests for the same
  /// packet sequence number in two different original streams before the association is
  /// resolved." Applied to the retransmission requests (RFC 4585 Generic NACKs) leaving the
  /// chain, from the NACK generator or the application: a sequence number asked of an
  /// original stream awaiting association by request
  /// ([`Self::awaiting_rtx_association`]) is taken out of the request while another stream
  /// awaiting it in the same receiver has an outstanding request for the same number; the
  /// generator asks again a round trip later, and the request goes out once the other is
  /// answered, lapsed ([`RTX_REQUEST_LIFETIME`]) or resolved. What is sent is remembered as
  /// outstanding (`rtx_requests`), until the packet arrives. A NACK left with nothing is
  /// removed. Nothing changes for any other stream.
  fn hold_ambiguous_requests(
    &mut self,
    now: Instant,
    rtcp_packets: &mut Vec<Box<dyn rtcp::Packet>>,
  ) {
    use rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack;
    use rtcp::transport_feedbacks::transport_layer_nack::nack_pairs_from_sequence_numbers;
    let mut emptied = false;
    for packet in rtcp_packets.iter_mut() {
      let Some(nack) = packet.as_any().downcast_ref::<TransportLayerNack>()
      else {
        continue;
      };
      let media_ssrc = nack.media_ssrc;
      let every_awaiting: Vec<Vec<SSRC>> = (0..self.rtp_transceivers.len())
        .map(|index| self.awaiting_rtx_association(index))
        .collect();
      let Some(awaiting) = every_awaiting
        .iter()
        .find(|awaiting| awaiting.contains(&media_ssrc))
        .cloned()
      else {
        continue;
      };
      let asked: Vec<u16> = nack
        .nacks
        .iter()
        .flat_map(|pair| pair.packet_list())
        .collect();
      // Every request that lapsed goes, and so does every stream's that no longer awaits
      // association (another description declared its retransmission stream, say): left
      // in, they would count against `MAX_RTX_REQUESTS` for good and hold back the
      // requests of the streams that still await it.
      let rtx_requests = &mut self.ctx.cold_mut().rtx_requests;
      rtx_requests.retain(|original, requests| {
        if !every_awaiting.iter().any(|ssrcs| ssrcs.contains(original)) {
          return false;
        }
        requests.retain(|_, sent| {
          now.saturating_duration_since(*sent) < RTX_REQUEST_LIFETIME
        });
        !requests.is_empty()
      });
      let mut remembered: usize = rtx_requests.values().map(HashMap::len).sum();
      let mut sent = Vec::with_capacity(asked.len());
      for sequence_number in asked {
        let elsewhere = awaiting.iter().any(|original| {
          *original != media_ssrc
            && rtx_requests
              .get(original)
              .is_some_and(|requests| requests.contains_key(&sequence_number))
        });
        let requests = rtx_requests.entry(media_ssrc).or_default();
        let known = requests.contains_key(&sequence_number);
        if elsewhere || (!known && remembered >= MAX_RTX_REQUESTS) {
          continue;
        }
        if !known {
          remembered += 1;
        }
        requests.insert(sequence_number, now);
        sent.push(sequence_number);
      }
      if rtx_requests.get(&media_ssrc).is_some_and(HashMap::is_empty) {
        rtx_requests.remove(&media_ssrc);
      }
      let total: usize =
        nack.nacks.iter().map(|pair| pair.packet_list().len()).sum();
      if sent.len() < total {
        debug!(
          "held {} of the {total} requests to ssrc {media_ssrc}: another original \
                     stream awaiting association has them outstanding (RFC 4588 5.3)",
          total - sent.len()
        );
        emptied |= sent.is_empty();
        *packet = Box::new(TransportLayerNack {
          sender_ssrc: nack.sender_ssrc,
          media_ssrc,
          nacks: nack_pairs_from_sequence_numbers(&sent),
        });
      }
    }
    if emptied {
      rtcp_packets.retain(|packet| {
        packet
          .as_any()
          .downcast_ref::<TransportLayerNack>()
          .is_none_or(|nack| !nack.nacks.is_empty())
      });
    }
  }

  /// A repair (RTX) stream announced only by the `repaired-rtp-stream-id` header extension
  /// (RFC 8852 `rrid`): associate its SSRC with the base layer's RTX parameters, so later
  /// packets resolve through [`rtx_primary_for`](Self::rtx_primary_for) and are
  /// de-encapsulated onto the primary, and bind it to the interceptors as a stream of its own.
  ///
  /// Brainwires fork (upstream still has this as TODO #12); see FORK.md.
  fn bind_repair_by_rrid(
    &mut self,
    ssrc: SSRC,
    payload_type: PayloadType,
    mid: &str,
    rrid: &str,
  ) -> bool {
    let Some((index, transceiver)) = self
      .rtp_transceivers
      .iter_mut()
      .enumerate()
      .find(|(_, transceiver)| transceiver.mid().as_deref() == Some(mid))
    else {
      return false;
    };
    let Some(receiver) = transceiver.receiver_mut() else {
      return false;
    };
    // In this branch the packet is the repair flow, so its payload type is the RTX one.
    let Some(codec) = receiver
      .receivable_codecs()
      .find(|codec| codec.payload_type == payload_type)
      .cloned()
    else {
      return false;
    };

    let (primary_ssrc, replaced_ssrc) = match receiver
      .get_coding_parameter_mut_by_rid(rrid)
    {
      Some(coding) => {
        if coding.rtx.as_ref().is_some_and(|rtx| rtx.ssrc == ssrc) {
          // Already associated and bound.
          return true;
        }
        let replaced = coding.rtx.as_ref().map(|rtx| rtx.ssrc);
        match coding.rtx.as_mut() {
          Some(rtx) => rtx.ssrc = ssrc,
          None => coding.rtx = Some(RTCRtpRtxParameters { ssrc }),
        }
        (coding.ssrc, replaced)
      }
      None => {
        log::warn!(
          "dropping repair/RTX SSRC association: no base coding parameters found for \
                     rrid='{rrid}' (repair_ssrc={ssrc}, mid='{mid}')"
        );
        return false;
      }
    };

    let parameters = receiver.stream_parameters(self.media_engine);
    // A repair SSRC this one replaces (the sender restarted its RTX stream) is unbound, so
    // interceptors do not keep state for a stream that no longer exists.
    if let Some(replaced) = replaced_ssrc
      && replaced != 0
    {
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        false,
        replaced,
        None,
        None,
        codec.payload_type,
        None,
        None,
        &repair_flow_codec(&codec.rtp_codec),
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }
    RTCRtpReceiverInternal::interceptor_remote_stream_op(
      self.interceptor,
      true,
      ssrc,
      None,
      None,
      codec.payload_type,
      None,
      None,
      &repair_flow_codec(&codec.rtp_codec),
      &parameters.rtp_parameters.header_extensions,
      &[],
    );

    // Attribute RTX packets to the primary stream's stats.
    if let Some(primary_ssrc) = primary_ssrc {
      self.stats.update_inbound_rtx_ssrc(primary_ssrc, ssrc);
    }
    self.ctx.newly_bound = Some(index);
    true
  }

  /// Simulcast: the layer is identified by the `mid`/`rid` header extensions rather than by an
  /// SSRC the SDP declared.
  fn bind_by_rid(
    &mut self,
    now: Instant,
    ssrc: SSRC,
    payload_type: PayloadType,
    rtp_header: &rtp::Header,
  ) -> bool {
    let (mid, rid, rrid) = self.stream_ids(rtp_header);
    if mid.is_empty() || (rid.is_empty() && rrid.is_empty()) {
      return false;
    }
    if !rrid.is_empty() {
      return self.bind_repair_by_rrid(ssrc, payload_type, &mid, &rrid);
    }

    // If rtp header extension has valid mid, find receiver based on mid, instead of rid,
    // since rid is not unique across m= lines
    let Some((id, transceiver)) = self
      .rtp_transceivers
      .iter_mut()
      .enumerate()
      .find(|(_, transceiver)| {
        transceiver
          .mid()
          .as_deref()
          .is_some_and(|t_mid| t_mid == mid)
      })
    else {
      return false;
    };

    // Get kind before borrowing receiver mutably
    let kind = transceiver.kind();

    let Some(receiver) = transceiver.receiver_mut() else {
      return false;
    };
    let Some(codec) = receiver
      .receivable_codecs()
      // A layer is established by its primary codec; repair flows are associated through
      // the coding's rtx/fec SSRCs (or rrid), not by binding the layer to a repair codec.
      .find(|codec| {
        codec.payload_type == payload_type
          && !is_repair_mime_type(&codec.rtp_codec.mime_type)
          && !is_auxiliary_mime_type(&codec.rtp_codec.mime_type)
      })
      .cloned()
    else {
      return false;
    };

    // Validate rid against SDP. If invalid then drop it.
    let previous_ssrc =
      match receiver.get_coding_parameter_mut_by_rid(rid.as_str()) {
        None => return false,
        Some(coding) if coding.ssrc == Some(ssrc) => return true,
        Some(coding) => coding.ssrc,
      };

    // A layer moves to a new SSRC at most once per interval, counted from its first bind as
    // well as from each move, and the stream it leaves is unbound: a layer holds one bound
    // stream however often its SSRC changes.
    let key = (mid.clone(), rid.clone());
    if let Some(previous_ssrc) = previous_ssrc
      && self
        .ctx
        .cold
        .as_ref()
        .and_then(|c| c.rid_rebinds.get(&key))
        .is_some_and(|last| {
          now.saturating_duration_since(*last) < MIN_RID_SSRC_REBIND_INTERVAL
        })
    {
      debug!(
        "ignoring ssrc {ssrc} for mid={mid} rid={rid}: the layer was bound to ssrc \
                 {previous_ssrc} too recently"
      );
      return false;
    }
    let rid_rebinds = &mut self.ctx.cold_mut().rid_rebinds;
    rid_rebinds.retain(|_, last| {
      now.saturating_duration_since(*last) < MIN_RID_SSRC_REBIND_INTERVAL
    });
    rid_rebinds.insert(key, now);

    if let Some(previous_ssrc) = previous_ssrc {
      let parameters = receiver.stream_parameters(self.media_engine);
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        false,
        previous_ssrc,
        None,
        None,
        codec.payload_type,
        None,
        None,
        &codec.rtp_codec,
        &parameters.rtp_parameters.header_extensions,
        &parameters.rtp_parameters.codecs,
      );
      self.stats.remove_inbound_rtp_stream(previous_ssrc);
      self.ctx.ssrc_owners.remove(previous_ssrc);
    }

    match receiver.get_coding_parameter_mut_by_rid(rid.as_str()) {
      Some(coding) => coding.ssrc = Some(ssrc),
      None => return false,
    }

    // Get RTX and FEC SSRCs from coding parameters.
    //
    // Resolved before the bind rather than after it: each simulcast layer has its own repair
    // flow, so the association has to be the one belonging to *this* coding, and it is what the
    // bind below hands to the interceptors.
    let (rtx_ssrc, fec_ssrc) = receiver
      .get_coding_parameters()
      .iter()
      .find(|c| c.ssrc == Some(ssrc))
      .map(|c| {
        (
          c.rtx.as_ref().map(|r| r.ssrc),
          c.fec.as_ref().map(|f| f.ssrc),
        )
      })
      .unwrap_or((None, None));

    let parameters = receiver.stream_parameters(self.media_engine);
    // Both halves or neither, per repair flow — see `interceptor_remote_streams_op`. RTX and
    // FEC are handled identically: both repair this stream from a separate SSRC.
    let rtx = rtx_ssrc.zip(find_rtx_payload_type(
      codec.payload_type,
      &parameters.rtp_parameters.codecs,
    ));
    let fec =
      fec_ssrc.zip(find_receive_fec_format(&parameters.rtp_parameters.codecs));

    RTCRtpReceiverInternal::interceptor_remote_stream_op(
      self.interceptor,
      true,
      ssrc,
      rtx.map(|(ssrc_rtx, _)| ssrc_rtx),
      fec.as_ref().map(|(ssrc_fec, _)| *ssrc_fec),
      codec.payload_type,
      rtx.map(|(_, payload_type_rtx)| payload_type_rtx),
      fec.as_ref().map(|(_, fec_format)| fec_format),
      &codec.rtp_codec,
      &parameters.rtp_parameters.header_extensions,
      &parameters.rtp_parameters.codecs,
    );

    // And each repair flow in its own right, as `interceptor_remote_streams_op` does: naming it
    // as an association on the primary tells an interceptor which flow repairs which, not that
    // a stream with its own SSRC and sequence-number space is arriving. Simulcast is where this
    // matters most — every layer has its own retransmission flow, and NACK-driven repair is
    // what keeps the upper layers usable.
    if let Some((ssrc_rtx, payload_type_rtx)) = rtx {
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        true,
        ssrc_rtx,
        None,
        None,
        payload_type_rtx,
        None,
        None,
        &repair_flow_codec(&codec.rtp_codec),
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }

    if let Some((ssrc_fec, fec_format)) = fec {
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.interceptor,
        true,
        ssrc_fec,
        None,
        None,
        fec_format.payload_type,
        None,
        None,
        &repair_flow_codec(&codec.rtp_codec),
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }

    let track_id = receiver.track().track_id().to_owned();
    let stream_id = receiver.track().stream_id().to_owned();
    let ccfb = negotiates_ccfb(
      codec
        .rtp_codec
        .rtcp_feedback
        .iter()
        .map(|f| (f.typ.as_str(), f.parameter.as_str())),
    );
    let new_entry =
      receiver
        .track_mut()
        .set_codec_ssrc_by_rid(codec.rtp_codec, ssrc, &rid);
    assert!(!new_entry);

    // Create inbound stream accumulator before firing OnOpen event
    self.stats.get_or_create_inbound_rtp_streams(
      ssrc, kind, &track_id, &mid, rtx_ssrc, fec_ssrc, id,
    );
    self.stats.set_inbound_ccfb(ssrc, ccfb);

    self.ctx.newly_bound = Some(id);
    self.emit_on_open(now, id, track_id, stream_id, ssrc, Some(rid));
    true
  }

  /// Fire `RTCTrackEvent::OnOpen` for the first RTP packet of a stream.
  ///
  /// Queued to the interceptor handler's events rather than the endpoint's, which is where
  /// establishment now happens. Events and media travel in separate queues to the application, so
  /// their relative order was never guaranteed; what is guaranteed either way is that the
  /// accumulator above exists before this fires.
  fn emit_on_open(
    &mut self,
    now: Instant,
    receiver_id: usize,
    track_id: MediaStreamTrackId,
    stream_id: String,
    ssrc: SSRC,
    rid: Option<String>,
  ) {
    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
      now,
      event: RTCEventInternal::RTCPeerConnectionEvent(
        RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(
          RTCTrackEventInit {
            receiver_id: RTCRtpReceiverId(receiver_id),
            track_id,
            stream_ids: vec![stream_id],
            ssrc,
            rid,
          },
        )),
      ),
    });
  }

  /// webrtc-encoded-transform 6.4: a PLI or FIR for an SSRC a sender sends is a
  /// `keyframerequest` for the encoding of that SSRC, with its RID; each is followed by
  /// `OnKeyFrameRequestOrigin`, the same request with where it came from. `local` is the
  /// [`interceptor::LocalKeyFrameRequest`] the packet carries when an interceptor of this
  /// chain made it; without one it came from the remote peer, whatever its sender SSRC.
  fn announce_key_frame_requests(
    &mut self,
    now: Instant,
    packets: &[Box<dyn rtcp::Packet>],
    local: Option<interceptor::LocalKeyFrameRequest>,
  ) {
    use rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
    use rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;

    use crate::peer_connection::event::RTCKeyFrameRequestEvent;
    use crate::peer_connection::event::RTCKeyFrameRequestOrigin;
    let mut requested: Vec<(u32, RTCKeyFrameRequestOrigin)> = Vec::new();
    for packet in packets {
      let any = packet.as_any();
      if let Some(pli) = any.downcast_ref::<PictureLossIndication>() {
        let origin = local.map_or(
          RTCKeyFrameRequestOrigin::RemotePictureLossIndication,
          RTCKeyFrameRequestOrigin::Local,
        );
        requested.push((pli.media_ssrc, origin));
      } else if let Some(fir) = any.downcast_ref::<FullIntraRequest>() {
        let origin = local.map_or(
          RTCKeyFrameRequestOrigin::RemoteFullIntraRequest,
          RTCKeyFrameRequestOrigin::Local,
        );
        requested.extend(fir.fir.iter().map(|entry| (entry.ssrc, origin)));
      }
    }
    for (ssrc, origin) in requested {
      let found =
        self
          .rtp_transceivers
          .iter()
          .enumerate()
          .find_map(|(id, t)| {
            let sender = t.sender().as_ref()?;
            if t.stopped() {
              return None;
            }
            sender
              .send_encodings()
              .iter()
              .find(|e| e.rtp_coding_parameters.ssrc == Some(ssrc))
              .map(|e| (id, e.rtp_coding_parameters.rid.clone()))
          });
      if let Some((id, rid)) = found {
        let sender = crate::rtp_transceiver::RTCRtpSenderId::from(id);
        let rid = (!rid.is_empty()).then_some(rid);
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
          now,
          event: RTCEventInternal::RTCPeerConnectionEvent(
            RTCPeerConnectionEvent::OnKeyFrameRequest {
              sender,
              rid: rid.clone(),
            },
          ),
        });
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
          now,
          event: RTCEventInternal::RTCPeerConnectionEvent(
            RTCPeerConnectionEvent::OnKeyFrameRequestOrigin(
              RTCKeyFrameRequestEvent {
                sender,
                rid,
                origin,
              },
            ),
          ),
        });
      }
    }
  }

  /// Media the pacer discarded (`PacerDiscard`): `OnPacerDiscard` for the sender that sends
  /// the stream, with its RID.
  fn announce_pacer_discard(
    &mut self,
    now: Instant,
    discard: &interceptor::PacerDiscard,
  ) {
    let found = self
      .rtp_transceivers
      .iter()
      .enumerate()
      .find_map(|(id, t)| {
        let sender = t.sender().as_ref()?;
        if t.stopped() {
          return None;
        }
        sender
          .send_encodings()
          .iter()
          .find(|e| e.rtp_coding_parameters.ssrc == Some(discard.ssrc))
          .map(|e| (id, e.rtp_coding_parameters.rid.clone()))
      });
    if let Some((id, rid)) = found {
      self.ctx.event_outs.push_back(TaggedRTCEventInternal {
        now,
        event: RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnPacerDiscard {
            sender: crate::rtp_transceiver::RTCRtpSenderId::from(id),
            rid: (!rid.is_empty()).then_some(rid),
            frames: discard.frames,
            packets: discard.sequence_numbers.len(),
            octets: discard.octets,
            target_bitrate: discard.target_bitrate,
          },
        ),
      });
    }
  }

  /// A flow the RTP circuit breaker ceased or restarted (`CircuitBreakerNotice`):
  /// `OnCircuitBreaker` for the sender that sends it (the flow is its encoding's media,
  /// RTX or FEC SSRC), with the encoding's RID. The target is divided again: a ceased
  /// encoding takes no share of it, a restarted one has its share back.
  fn announce_circuit_breaker(
    &mut self,
    now: Instant,
    notice: &interceptor::CircuitBreakerNotice,
  ) {
    let changed = if notice.ceased.is_some() {
      self.ctx.cold_mut().ceased_flows.insert(notice.ssrc)
    } else {
      self
        .ctx
        .cold
        .as_mut()
        .is_some_and(|c| c.ceased_flows.remove(&notice.ssrc))
    };
    if changed && let Some(cold) = self.ctx.cold.as_ref() {
      for (key, total) in cold.transport_targets.clone() {
        let stats = &*self.stats;
        let shares =
          crate::peer_connection::priority::allocate_target_bitrate_on(
            self.rtp_transceivers,
            total,
            |mid: &str| stats.section_transport_key(mid) == key,
            &cold.ceased_flows,
            cold.data_channel_flows.get(&key).copied(),
          );
        // The shares only: `total` is the target the streams were last given, zero
        // while the pacer has the source paused, and not the path's estimate
        // (`availableOutgoingBitrate` keeps what the congestion controller said).
        self.stats.on_target_shares(key, total, &shares);
      }
    }
    let found = self
      .rtp_transceivers
      .iter()
      .enumerate()
      .find_map(|(id, t)| {
        let sender = t.sender().as_ref()?;
        sender
          .send_encodings()
          .iter()
          .find(|e| {
            let coding = &e.rtp_coding_parameters;
            coding.ssrc == Some(notice.ssrc)
              || coding
                .rtx
                .as_ref()
                .is_some_and(|rtx| rtx.ssrc == notice.ssrc)
              || coding
                .fec
                .as_ref()
                .is_some_and(|fec| fec.ssrc == notice.ssrc)
          })
          .map(|e| (id, e.rtp_coding_parameters.rid.clone()))
      });
    if let Some((id, rid)) = found {
      self.ctx.event_outs.push_back(TaggedRTCEventInternal {
        now,
        event: RTCEventInternal::RTCPeerConnectionEvent(
          RTCPeerConnectionEvent::OnCircuitBreaker {
            sender: crate::rtp_transceiver::RTCRtpSenderId::from(id),
            rid: (!rid.is_empty()).then_some(rid),
            ssrc: notice.ssrc,
            ceased: notice.ceased,
            restart_after: notice.restart_after,
          },
        ),
      });
    }
  }

  /// Records the SSRC and CSRCs of a packet the chain released, on the receiver that owns
  /// the SSRC (`RTCRtpReceiver::get_synchronization_sources`, `get_contributing_sources`).
  fn record_sources(&mut self, now: Instant, header: &rtp::Header) {
    let Some(id) = self.ctx.ssrc_owners.find(
      header.ssrc,
      self.rtp_transceivers,
      receiver_declares_ssrc,
    ) else {
      return;
    };
    // RFC 8834 section 10: header extensions that are not signalled are ignored. The media
    // engine maps each id it ever negotiated, in any section, and keeps a mapping that a
    // later description left out; what the receiving section negotiated
    // (`[[NegotiatedHeaderExtensions]]`, set when an answer is applied) decides whether an
    // element is read. Before the section's first answer it has no such list and the
    // engine's mapping is used.
    let (
      audio_level_id,
      csrc_audio_level_id,
      abs_capture_time_id,
      dependency_descriptor_id,
    ) = if header.extension {
      let cache = self.media_hot_cache();
      (
        cache.audio_level_id,
        cache.csrc_audio_level_id,
        cache.abs_capture_time_id,
        cache.dependency_descriptor_video_id,
      )
    } else {
      (0, 0, 0, 0)
    };
    let negotiated = self.rtp_transceivers[id].negotiated_header_extensions();
    let is_audio = self.rtp_transceivers[id].kind()
      == crate::rtp_transceiver::rtp_sender::RtpCodecKind::Audio;
    let signalled = |uri: &str| {
      negotiated.is_empty()
        || negotiated.iter().any(|extension| {
          extension.uri == uri && extension.direction.has_recv()
        })
    };
    // RFC 6464: one octet, the voice activity flag and the level in -dBov.
    let audio_level = (is_audio
      && audio_level_id != 0
      && signalled(::sdp::extmap::AUDIO_LEVEL_URI))
    .then(|| header.get_extension_ref(audio_level_id))
    .flatten()
    .and_then(|payload| payload.first().copied());
    // RFC 6465: one level per CSRC.
    let csrc_levels = (is_audio
            && csrc_audio_level_id != 0
            && signalled(crate::rtp_transceiver::rtp_receiver::internal::CSRC_AUDIO_LEVEL_URI))
        .then(|| header.get_extension_ref(csrc_audio_level_id))
        .flatten()
        .and_then(|mut payload| {
            use shared::marshal::Unmarshal;
            rtp::extension::csrc_audio_level_extension::CsrcAudioLevelExtension::unmarshal(
                &mut payload,
            )
            .ok()
        });
    // webrtc-extensions 8: the absolute capture time, audio or video.
    let capture = (abs_capture_time_id != 0 && signalled(rtp::extension::ABS_CAPTURE_TIME_URI))
            .then(|| header.get_extension_ref(abs_capture_time_id))
            .flatten()
            .and_then(|mut payload| {
                use shared::marshal::Unmarshal;
                rtp::extension::abs_capture_time_extension::AbsCaptureTimeExtension::unmarshal(
                    &mut payload,
                )
                .ok()
            })
            // RFC 7164 section 5 (as for `ntp-64` in `record_in_band_ntp`): a capture time in
            // the two seconds around the end of a month is not used; the frame and the source
            // have none, as when the element is absent.
            .filter(|capture| !shared::time::near_leap_second(capture.timestamp));
    // The AV1 RTP specification's Dependency Descriptor (appendix A), on video: what
    // places the frame in the stream's frame numbering (webrtc-encoded-transform 4.2).
    let dependency_descriptor = (!is_audio
      && dependency_descriptor_id != 0
      && signalled(
        rtp::codec::dependency_descriptor::DEPENDENCY_DESCRIPTOR_URI,
      ))
    .then(|| header.get_extension(dependency_descriptor_id))
    .flatten();
    // The format's clock rate is only needed when interpolating or updating abs-capture-time.
    let clock_rate = if capture.is_some()
      || self.rtp_transceivers[id]
        .receiver()
        .as_ref()
        .is_some_and(|r| r.has_capture_time(header.ssrc))
    {
      self
        .media_engine
        .codec_by_payload(header.payload_type)
        .map(|(codec, _)| codec.rtp_codec.clock_rate)
        .or_else(|| {
          self.rtp_transceivers[id]
            .receiver()
            .as_ref()
            .and_then(|receiver| {
              receiver
                .receivable_codecs()
                .find(|codec| codec.payload_type == header.payload_type)
                .map(|codec| codec.rtp_codec.clock_rate)
            })
        })
    } else {
      None
    };
    let wall_clock = *self
      .ctx
      .wall_clock
      .get_or_insert_with(|| SystemInstant::now(now));
    // RFC 6464 section 4: the V bit is in use unless the extension was negotiated with
    // `vad=off` (no attribute is `vad=on`). Only read when an audio level was present.
    let vad = audio_level.is_some()
      && self
        .media_engine
        .negotiated_header_extensions
        .values()
        .find(|e| e.is_audio && e.uri == ::sdp::extmap::AUDIO_LEVEL_URI)
        .is_none_or(|e| {
          rtp::extension::audio_level_extension::parse_vad_attribute(
            e.attributes.as_deref(),
          )
          .unwrap_or(true)
        });
    let receptive = self.rtp_transceivers[id].receptive();
    let Some((ssrc_changed, csrc_changed)) = self.rtp_transceivers[id]
      .receiver_mut()
      .as_mut()
      .map(|receiver| {
        receiver.record_sources(
          now,
          wall_clock,
          header,
          audio_level,
          csrc_levels.as_ref().map(|ext| ext.levels.as_slice()),
          vad,
          capture,
          clock_rate,
          dependency_descriptor.as_deref(),
        )
      })
    else {
      return;
    };
    // W3C webrtc 5.3: the larger target of the receivers synchronized with this one,
    // looked up only for a new stream (it is not touched by recording the sources).
    let jitter_buffer_target = ssrc_changed
      .then(|| {
        crate::rtp_transceiver::rtp_receiver::synchronized_jitter_buffer_target(
          self.rtp_transceivers,
          id,
        )
      })
      .flatten();
    if let Some(receiver) = self.rtp_transceivers[id].receiver_mut() {
      // W3C webrtc 5.3 jitterBufferTarget: a stream the receiver did not have when the
      // target was set is given it now (`RTCRtpReceiver::set_jitter_buffer_target`).
      if ssrc_changed && let Some(target) = jitter_buffer_target {
        let control = interceptor::JitterBufferControl {
          ssrcs: vec![header.ssrc],
          target: Some(target),
        };
        if let Err(err) =
          self.interceptor.handle_write(control.into_packet(now))
        {
          log::warn!("jitter buffer target for ssrc {}: {err}", header.ssrc);
        }
      }
      // webrtc-extensions 11: `ssrcchange`, then `csrcchange`, once both lists are
      // updated.
      let receiver_id = crate::rtp_transceiver::RTCRtpReceiverId::from(id);
      for (changed, event) in [
        (
          ssrc_changed,
          RTCPeerConnectionEvent::OnSsrcChange(receiver_id),
        ),
        (
          csrc_changed,
          RTCPeerConnectionEvent::OnCsrcChange(receiver_id),
        ),
      ] {
        if changed {
          self.ctx.event_outs.push_back(TaggedRTCEventInternal {
            now,
            event: RTCEventInternal::RTCPeerConnectionEvent(event),
          });
        }
      }
      // W3C webrtc 9.3: data for a muted, not ended track of a receptive transceiver
      // unmutes it.
      let track = receiver.track_mut();
      if receptive
        && track.muted()
        && track.ready_state() != MediaStreamTrackState::Ended
      {
        track.set_muted(false);
        let track_id = track.track_id().clone();
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
          now,
          event: RTCEventInternal::RTCPeerConnectionEvent(
            RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnUnmute(track_id)),
          ),
        });
      }
    }
  }

  /// The most remote FEC streams bound for the FEC sessions' transports. A FEC session has
  /// one stream for each stream of the transceiver it protects.
  const MAX_FEC_SESSION_REMOTE_STREAMS: usize = 64;

  /// Takes a packet read on a FEC session's transport into the chain (RFC 5109 section
  /// 14.1). There the FEC stream has the SSRC of the media stream it protects (section
  /// 7.2); the chain, which keys what it keeps on the SSRC, knows it by the mapped one
  /// (`FecSessionSsrcMap`), in RTP and in the session's RTCP alike.
  ///
  /// An RTP packet is FEC of a stream the protected transceiver receives, marked for the
  /// FEC decoder (`FecSessionPacket`); one that names any other SSRC is discarded: the
  /// session protects that transceiver's streams and no other. The FEC stream is bound as a
  /// remote stream of the session with its first packet, so the session's RTCP reports on
  /// it (RFC 3550 section 6.4).
  fn read_of_fec_session(
    &mut self,
    now: Instant,
    transport: shared::TransportContext,
    session: usize,
    fec: crate::peer_connection::fec_session::FecSessionTransport,
    packet: Packet,
  ) -> Result<()> {
    let Some(map) = self.ctx.cold.as_ref().and_then(|c| c.fec_session_map)
    else {
      return Ok(());
    };
    let mut message: AttributedPacket = match packet {
      Packet::Rtp(mut rtp_packet) => {
        let media_ssrc = rtp_packet.header.ssrc;
        let protected = self.rtp_transceivers.iter().any(|transceiver| {
          transceiver.protected_by() == Some(fec.token)
            && transceiver.receiver().as_ref().is_some_and(|receiver| {
              receiver
                .get_coding_parameters()
                .iter()
                .any(|coding| coding.ssrc == Some(media_ssrc))
            })
        });
        if !protected {
          debug!(
            "FEC session packet for SSRC {media_ssrc}, not a protected stream"
          );
          return Ok(());
        }
        // FEC received for the stream it protects, counted on what the wire carried
        // as a FEC SSRC's packet is (webrtc-stats 7.1, 8.5 `fecPacketsReceived`).
        let payload_bytes = rtp_packet.payload.len();
        self.stats.on_fec_session_received(
          media_ssrc,
          rtp_packet.marshal_size() - payload_bytes,
          payload_bytes,
          now,
        );
        map.map_rtp(&mut rtp_packet);
        let chain_ssrc = rtp_packet.header.ssrc;
        let remote_streams =
          &mut self.ctx.cold_mut().fec_session_remote_streams;
        if !remote_streams
          .iter()
          .any(|(_, info)| info.ssrc == chain_ssrc)
          && remote_streams.len() < Self::MAX_FEC_SESSION_REMOTE_STREAMS
        {
          // Arrivals recorded and reported on the session's own transport, for
          // the remote's congestion controller of that path.
          let (rtp_header_extensions, rtcp_feedback) =
            fec.feedback.stream_info();
          let info = interceptor::StreamInfo {
            ssrc: chain_ssrc,
            payload_type: fec.payload_type,
            mime_type: format!("{}/ulpfec", fec.kind),
            clock_rate: fec.clock_rate,
            rtp_header_extensions,
            rtcp_feedback,
            ..Default::default()
          };
          self.interceptor.bind_remote_stream(&info);
          remote_streams.push((session, info));
        }
        let mut message: AttributedPacket = Packet::Rtp(rtp_packet).into();
        message.add(Attribute::Custom(std::sync::Arc::new(
          interceptor::FecSessionPacket {
            media_ssrc,
            payload_type: fec.payload_type,
            one_level_only: fec.one_level_only,
          },
        )));
        message
      }
      Packet::Rtcp(packets) => {
        let mapped = map.map_rtcp(&packets);
        if mapped.is_empty() {
          return Ok(());
        }
        Packet::Rtcp(mapped).into()
      }
      #[allow(unreachable_patterns)]
      _ => return Ok(()),
    };
    message.add(interceptor::RtpSession(session).attribute());
    Ok(self.interceptor.handle_read(TaggedPacket {
      now,
      transport,
      message,
    })?)
  }

  fn get_rtp_header_extension_ids(
    &self,
    rtp_header: &rtp::Header,
  ) -> Option<(String, String, String)> {
    if !rtp_header.extension {
      return None;
    }

    // Each of the three extensions is read when it is negotiated, on its own: a session
    // that negotiated MID without RtpStreamId (no simulcast) still associates by MID.
    // The negotiated id, or the one a pending local offer maps the extension to.
    let negotiated_id =
      |uri: &str| -> u16 { self.media_engine.receive_header_extension_id(uri) };
    let mid_extension_id = negotiated_id(::sdp::extmap::SDES_MID_URI);
    let rid_extension_id = negotiated_id(::sdp::extmap::SDES_RTP_STREAM_ID_URI);
    let rrid_extension_id =
      negotiated_id(::sdp::extmap::SDES_REPAIR_RTP_STREAM_ID_URI);
    if mid_extension_id == 0 && rid_extension_id == 0 && rrid_extension_id == 0
    {
      return None;
    }

    let mid = if mid_extension_id != 0
      && let Some(payload) =
        rtp_header.get_extension_ref(mid_extension_id as u8)
    {
      std::str::from_utf8(payload).unwrap_or_default().to_owned()
    } else {
      String::new()
    };

    // RFC 8852 section 3: an RtpStreamId or RepairedRtpStreamId is 1 to 255 ASCII letters
    // and digits. The element is read through the typed codec, so one that is anything
    // else names no stream: it is taken as absent, as an RTCP SDES item of that kind is
    // (`process_sdes_mids`).
    use shared::marshal::Unmarshal;
    let rid = if rid_extension_id != 0
      && let Some(mut payload) =
        rtp_header.get_extension_ref(rid_extension_id as u8)
    {
      rtp::extension::sdes_extension::RtpStreamId::unmarshal(&mut payload)
        .map(|rid| rid.as_str().to_owned())
        .unwrap_or_default()
    } else {
      String::new()
    };

    let rrid = if rrid_extension_id != 0
      && let Some(mut payload) =
        rtp_header.get_extension_ref(rrid_extension_id as u8)
    {
      rtp::extension::sdes_extension::RepairedRtpStreamId::unmarshal(
        &mut payload,
      )
      .map(|rrid| rrid.as_str().to_owned())
      .unwrap_or_default()
    } else {
      String::new()
    };

    Some((mid, rid, rrid))
  }
}

impl<'a>
  sansio::Protocol<
    TaggedRTCMessageInternal,
    TaggedRTCMessageInternal,
    TaggedRTCEventInternal,
  > for InterceptorHandler<'a>
{
  type Rout = TaggedRTCMessageInternal;
  type Wout = TaggedRTCMessageInternal;
  type Eout = TaggedRTCEventInternal;
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
    if self.ctx.is_dtls_handshake_complete {
      // Fast path for decrypted, framing-validated compound RTCP wire bytes.
      if let RTCMessageInternal::Rtp(RTPMessage::RawRtcp(raw)) = msg.message {
        if self.rtp_session.is_none()
          && self.interceptor.supports_raw_rtcp_read()
          && interceptor::rtcp_wire::is_fast_path_rtcp(&raw)
        {
          self.process_read_raw_rtcp_for_stats(&raw, msg.now);
          self.process_raw_sdes_mids(&raw);
          self.ctx.sdes_send_policy.on_raw_rtcp(&raw);
          self.interceptor.handle_read_raw_rtcp(
            msg.now,
            msg.transport,
            &raw,
          )?;
          return Ok(());
        }
        // Fallback: non-fast-path RTCP (CCFB/TWCC/NACK/PLI/BYE/ECN-XR) or multi-transport
        // or custom interceptor chain -> unmarshal and run the full `Packet::Rtcp` path.
        let rtcp_packets = rtcp::packet::unmarshal_lenient(&mut &raw[..])?;
        if rtcp_packets.is_empty() {
          return Err(Error::EmptyRtcpPackets);
        }
        let packet = Packet::Rtcp(rtcp_packets);
        if let Some(session) = self.rtp_session
          && let Some(fec) = self
            .ctx
            .cold
            .as_ref()
            .and_then(|c| c.fec_session_transports.get(&session).copied())
        {
          return self.read_of_fec_session(
            msg.now,
            msg.transport,
            session,
            fec,
            packet,
          );
        }
        if let Packet::Rtcp(ref rtcp_packets) = packet {
          self.process_read_rtcp_for_stats(rtcp_packets, msg.now);
          self.process_sdes_mids(rtcp_packets);
          self.process_goodbyes(msg.now, rtcp_packets);
          self.ctx.sdes_send_policy.on_rtcp(rtcp_packets);
        }
        self.interceptor.handle_read_session(
          self.rtp_session,
          TaggedPacket {
            now: msg.now,
            transport: msg.transport,
            message: packet.into(),
          },
        )?;
        return Ok(());
      }
    }
    if self.ctx.is_dtls_handshake_complete
      && let RTCMessageInternal::Rtp(RTPMessage::Packet(mut packet)) =
        msg.message
    {
      // What arrived on the transport of a FEC session (RFC 5109 section 14.1) is that
      // session's: FEC under the SSRC of the media stream it protects, and the RTCP of
      // an RTP session of its own. None of it is media of a receiver.
      if let Some(session) = self.rtp_session
        && let Some(fec) = self
          .ctx
          .cold
          .as_ref()
          .and_then(|c| c.fec_session_transports.get(&session).copied())
      {
        return self.read_of_fec_session(
          msg.now,
          msg.transport,
          session,
          fec,
          packet,
        );
      }
      let mut retransmitted = None;
      match &mut packet {
        Packet::Rtp(rtp_packet) => {
          // Establish the stream *before* the chain is handed the packet. The codec can only
          // be resolved from an arriving payload type, so this is the first moment it can be
          // done — and doing it here rather than in the endpoint handler, which sits
          // application-ward of the chain, is what stops the first packet of every stream
          // from traversing interceptors that have not yet been told the stream exists.
          // See "Stream establishment" below.
          let first_payload_bytes = rtp_packet
            .payload
            .get(..2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
          self.ensure_remote_stream_bound(
            msg.now,
            &rtp_packet.header,
            first_payload_bytes,
          );

          // What arrived, before anything rewrites it: the SSRC it came on, its
          // payload, and the rest of it (header and padding, RFC 3550 section 5.1).
          let ssrc = rtp_packet.header.ssrc;
          let payload_bytes = rtp_packet.payload.len();
          let overhead_bytes = rtp_packet.header.marshal_size()
            + if rtp_packet.header.padding {
              usize::from(rtp_packet.header.padding_size)
            } else {
              0
            };

          // RFC 4588 5: a retransmission is the original packet again, and the
          // receiver's own machinery has to see it as that. De-encapsulated here, before
          // the chain, the NACK generator stops asking for a packet RTX repaired, the
          // receiver report counts it as received, and a jitter buffer can slot it in.
          // De-encapsulated after the chain (in the endpoint handler, as it was), all
          // three only ever saw a packet on the RTX SSRC.
          //
          // A padding-only RTX packet (a bandwidth probe, no OSN) carries nothing to
          // recover and goes on unchanged: its transport-wide sequence number still has
          // to reach the TWCC recorder, or the probe reads as lost.
          //
          // What the retransmission was on the wire travels with it
          // (`Attribute::Retransmitted`): reception statistics count it on the RTX
          // stream it arrived on, so the primary stream's receiver report keeps
          // showing the loss the path had (RFC 4588 3).
          retransmitted = self.deencapsulate_if_rtx(rtp_packet);

          // A packet that was asked for is no longer outstanding (RFC 4588 section
          // 5.3), whether it came again or late.
          if let Some(cold) = self.ctx.cold.as_mut()
            && !cold.rtx_requests.is_empty()
            && let Some(requests) =
              cold.rtx_requests.get_mut(&rtp_packet.header.ssrc)
          {
            requests.remove(&rtp_packet.header.sequence_number);
            if requests.is_empty() {
              cold.rtx_requests.remove(&rtp_packet.header.ssrc);
            }
          }

          // The arrival is counted here, before the chain and on what the wire
          // carried: webrtc-stats counts the packets received for the SSRC (RFC 3550
          // section 6.4.1), which is every arrival, whatever an interceptor later
          // does with it, and no packet a FEC decoder rebuilds. Reached only now that
          // the accumulator exists: `ensure_remote_stream_bound` creates it.
          if retransmitted.is_some() {
            self.stats.on_retransmission_received(
              rtp_packet.header.ssrc,
              overhead_bytes,
              payload_bytes,
              msg.now,
            );
            if rtp_packet.header.extension {
              let cd_id = self.media_hot_cache().corruption_detection_video_id;
              if cd_id != 0
                && rtp_packet.header.get_extension_ref(cd_id).is_some()
                && let Some(stream) = self
                  .stats
                  .inbound_rtp_streams
                  .get_mut(&rtp_packet.header.ssrc)
              {
                stream.corruption_detection_received = true;
              }
            }
            self
              .stats
              .on_rtp_ecn_received(rtp_packet.header.ssrc, msg.transport.ecn);
          } else {
            let (clock_rate, cd_id, ntp_64_id, ntp_56_id) = {
              let cache = self.media_hot_cache();
              let pt = rtp_packet.header.payload_type as usize;
              let cr = if pt < 128 {
                cache.pt_clock_rates[pt]
              } else {
                0
              };
              (
                cr,
                cache.corruption_detection_video_id,
                cache.ntp_64_id,
                cache.ntp_56_id,
              )
            };
            let has_cd = rtp_packet.header.extension
              && cd_id != 0
              && rtp_packet.header.get_extension_ref(cd_id).is_some();
            let ecn_enabled = self.stats.ecn;
            if let Some(stream) = self.stats.inbound_rtp_streams.get_mut(&ssrc)
            {
              stream.on_rtp_received(overhead_bytes, payload_bytes, msg.now);
              if clock_rate != 0 {
                stream.on_media_clock(rtp_packet.header.timestamp, clock_rate);
              }
              if has_cd {
                stream.corruption_detection_received = true;
              }
              if ecn_enabled {
                stream.on_ecn_received(msg.transport.ecn);
              }
            } else {
              self.stats.on_rtp_received(
                ssrc,
                overhead_bytes,
                payload_bytes,
                msg.now,
              );
            }
            if rtp_packet.header.extension && (ntp_64_id != 0 || ntp_56_id != 0)
            {
              self
                .record_in_band_ntp(rtp_packet, msg.now, ntp_64_id, ntp_56_id);
            }
          }
        }
        Packet::Rtcp(rtcp_packets) => {
          // Counted here, before the chain, for the same reason as the RTP accounting
          // above: the chain's terminus consumes RTCP that no interceptor marks, so
          // `poll_read` never sees most incoming SR/RR/NACK/PLI/FIR/CCFB. This is the
          // read-side counterpart of `process_write_rtcp_for_stats` in `poll_write`.
          self.process_read_rtcp_for_stats(rtcp_packets, msg.now);
          self.process_sdes_mids(rtcp_packets);
          self.process_goodbyes(msg.now, rtcp_packets);
          self.ctx.sdes_send_policy.on_rtcp(rtcp_packets);
        }
        _ => {}
      }

      let mut message: AttributedPacket = packet.into();
      if let Some((ssrc, sequence_number)) = retransmitted {
        message.add(Attribute::Retransmitted {
          ssrc,
          sequence_number,
        });
      }
      self.interceptor.handle_read_session(
        self.rtp_session,
        TaggedPacket {
          now: msg.now,
          transport: msg.transport,
          message,
        },
      )?;
    } else {
      debug!("interceptor read bypass {:?}", msg.transport.peer_addr);
      self.ctx.read_outs.push_back(msg);
    }
    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    // What the chain has goes behind what is queued: while something is, the chain is
    // not asked (a caller drains until `None`, and the last call asks it).
    if self.ctx.is_dtls_handshake_complete && self.ctx.read_outs.is_empty() {
      while let Some(packet) = self.interceptor.poll_read() {
        // Attributes are how information crosses interceptors, and this is where the ones
        // that mean something beyond the chain are recorded. The estimate reaches the
        // application through `get_stats` rather than through an event of its own: it is
        // one more number about the send side, and it belongs with the rest of them.
        for attribute in &packet.message.attributes {
          match attribute {
            Attribute::TargetBitrateChanged { bits_per_second } => {
              // One controller per transport (`PerRtpSession`): the estimate is
              // that transport's, named by the session tag. Its selected pair's
              // `availableOutgoingBitrate`, and the `targetBitrate` of each
              // outbound stream on it: its share by priority and maxBitrate
              // (`allocate_target_bitrate_on`). The connection's figure is the
              // sum over the transports.
              let key = interceptor::RtpSession::of(&packet.message)
                .unwrap_or_else(|| self.stats.active_transport());
              let total_target = {
                let cold = self.ctx.cold_mut();
                cold.transport_targets.insert(key, *bits_per_second);
                cold.transport_targets.values().sum()
              };
              self.ctx.target_bitrate = Some(total_target);
              let cold = self.ctx.cold.as_ref().expect("just inserted");
              let stats = &*self.stats;
              let on_transport =
                |mid: &str| stats.section_transport_key(mid) == key;
              let shares =
                crate::peer_connection::priority::allocate_target_bitrate_on(
                  self.rtp_transceivers,
                  *bits_per_second,
                  on_transport,
                  &cold.ceased_flows,
                  cold.data_channel_flows.get(&key).copied(),
                );
              self.stats.on_target_bitrate(key, *bits_per_second, &shares);
              // A pause of the source (the pacer's queue is long) is a target
              // of zero for the streams; the path's estimate is unchanged.
              if let Some(pause) =
                packet.message.custom::<interceptor::PacerPause>()
              {
                self
                  .stats
                  .on_outgoing_estimate(key, pause.target_bits_per_second);
              }
            }
            Attribute::Custom(value) => {
              if let Some(event) = value.downcast_ref::<RtcpSessionEvent>() {
                let event = event.clone();
                self.process_session_event(packet.now, &event);
              } else if let Some(discard) =
                value.downcast_ref::<interceptor::PacerDiscard>()
              {
                self.announce_pacer_discard(packet.now, discard);
              } else if let Some(notice) =
                value.downcast_ref::<interceptor::CircuitBreakerNotice>()
              {
                let notice = *notice;
                self.announce_circuit_breaker(packet.now, &notice);
              } else if let Some(fec) =
                value.downcast_ref::<interceptor::UlpfecReceiveStats>()
              {
                self.stats.on_ulpfec_receive_stats(*fec);
              }
            }
            _ => {}
          }
        }

        // An empty RTCP packet is an attribute carrier, not a message: the terminus strips
        // an annotated report down to this so its attributes can reach here. Its work is
        // done, and surfacing it would hand the application a packet with nothing in it.
        if matches!(&packet.message.packet, Packet::Rtcp(packets) if packets.is_empty())
        {
          continue;
        }

        // A RED packet that held only ULPFEC travels the read leg emptied, so the
        // interceptors that count sequence numbers see its number, and it is delivered
        // so for the same reason: it took a sequence number of the media stream (RFC
        // 5109 section 14.2 as browsers send it), and the receiver that puts frames
        // together must not take that number for a missing media packet. A packet
        // without a payload is present and is no media, as padding in the stream is
        // (libwebrtc's receiver does the same with a FEC packet:
        // `NotifyReceiverOfEmptyPacket`, video/rtp_video_stream_receiver2.cc:1603-1637
        // at a222406d).

        // What was read on a FEC session's transport (RFC 5109 section 14.1) and no
        // interceptor took: FEC with no decoder in the chain, or that session's RTCP.
        // Neither is a receiver's media or feedback for the application. (The
        // endpoint would find no receiver for such a packet today; this keeps it so
        // whatever the endpoint does with an SSRC it does not know.)
        if let Some(cold) = self.ctx.cold.as_ref()
          && !cold.fec_session_transports.is_empty()
          && interceptor::RtpSession::of(&packet.message).is_some_and(
            |session| cold.fec_session_transports.contains_key(&session),
          )
        {
          continue;
        }

        match &packet.message.packet {
          Packet::Rtcp(rtcp_packet) => {
            trace!("Interceptor forwarded a RTCP packet {:?}", rtcp_packet);
            let local = packet
              .message
              .custom::<interceptor::LocalKeyFrameRequest>()
              .copied();
            self.announce_key_frame_requests(packet.now, rtcp_packet, local);
          }
          // Media on its way to the application: its sources are the receiver's
          // synchronization and contributing sources from now on.
          Packet::Rtp(rtp_packet) => {
            if packet.message.has(&Attribute::RecoveredByFec) {
              self.stats.on_recovered_by_fec(rtp_packet.header.ssrc);
            }
            self.record_sources(packet.now, &rtp_packet.header);
          }
          _ => {}
        }

        self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
          now: packet.now,
          transport: packet.transport,
          message: RTCMessageInternal::Rtp(RTPMessage::Packet(
            packet.message.packet,
          )),
        });
      }
    }

    self.ctx.read_outs.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
    if self.ctx.is_dtls_handshake_complete
      && let RTCMessageInternal::Rtp(RTPMessage::Packet(packet)) = msg.message
    {
      // When the application wrote the packet: what the time an interceptor holds it
      // (a pacer) is measured from (`totalPacketSendDelay`).
      if let Packet::Rtp(rtp_packet) = &packet {
        self.stats.on_rtp_written(
          rtp_packet.header.ssrc,
          rtp_packet.header.sequence_number,
          msg.now,
        );
      }
      self.interceptor.handle_write(TaggedPacket {
        now: msg.now,
        transport: msg.transport,
        message: packet.into(),
      })?;
    } else {
      debug!("interceptor bypass {:?}", msg.transport.peer_addr);
      self.ctx.write_outs.push_back(msg);
    }
    Ok(())
  }

  fn poll_write(&mut self) -> Option<Self::Wout> {
    // As for `poll_read`: the chain is asked once what is queued is out.
    if self.ctx.is_dtls_handshake_complete && self.ctx.write_outs.is_empty() {
      while let Some(polled) = self.interceptor.poll_write_raw() {
        let mut packet = match polled {
          interceptor::WritePoll::RawRtcp {
            now,
            transport,
            bytes,
          } => {
            self.stats.on_raw_rtcp_sent(&bytes, now);
            self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
              now,
              transport,
              message: RTCMessageInternal::Rtp(RTPMessage::RawRtcp(bytes)),
            });
            trace!("interceptor write raw rtcp {:?}", transport.peer_addr);
            continue;
          }
          interceptor::WritePoll::Packet(packet) => packet,
        };
        // An empty RTCP packet is an attribute carrier (a control message no
        // interceptor took): nothing to send.
        if matches!(&packet.message.packet, Packet::Rtcp(packets) if packets.is_empty())
        {
          continue;
        }
        // RFC 4588 section 5.3: no two outstanding requests for one sequence number in
        // two original streams awaiting association by request.
        if let Packet::Rtcp(rtcp_packets) = &mut packet.message.packet {
          self.hold_ambiguous_requests(packet.now, rtcp_packets);
          if rtcp_packets.is_empty() {
            continue;
          }
        }
        self.add_sdes_cname(&mut packet);
        // Process outgoing packets for stats
        match &packet.message.packet {
          Packet::Rtcp(rtcp_packets) => {
            self.process_write_rtcp_for_stats(rtcp_packets, packet.now);
          }
          Packet::Rtp(rtp_packet) => {
            // Counted on the stream the packet belongs to: its own SSRC or its
            // RTX SSRC. The NACK responder tags what it sends again, which is how
            // a retransmission on the stream's own SSRC (no RTX negotiated) is
            // told from a first transmission.
            let payload_bytes = rtp_packet.payload.len();
            let retransmission =
              packet.message.attributes.iter().any(|attribute| {
                matches!(attribute, Attribute::Retransmission)
              });
            self.stats.on_rtp_sent(
              rtp_packet.header.ssrc,
              rtp_packet.header.sequence_number,
              rtp_packet.marshal_size() - payload_bytes,
              payload_bytes,
              retransmission,
              packet.now,
            );
            // The FEC an encoder put in it, counted for the stream it protects
            // (the packet's own SSRC may be a FEC SSRC or a FEC session's alias).
            if let Some(sent) = packet.message.custom::<interceptor::FecSent>()
            {
              self.stats.on_fec_sent(*sent);
            }
          }
          _ => {}
        }

        // The ECN codepoint the application's socket layer sets on the datagram: ECT(1)
        // for the RTP packets of a stream that sends it, Not-ECT for everything else,
        // whatever context an interceptor copied onto the packet.
        packet.transport.ecn = match &packet.message.packet {
          Packet::Rtp(rtp_packet) => self.stats.ecn_for_rtp_sent(
            rtp_packet.header.ssrc,
            rtp_packet.header.sequence_number,
            packet.now,
          ),
          _ => None,
        };

        // With several transports, the RTCP an RTP session's instance wrote names the
        // session: it goes down that session's transport, also when none of its SSRCs
        // is a section's (a receive-only endpoint's reporting SSRC).
        let session = self
          .rtp_session
          .and_then(|_| interceptor::RtpSession::of(&packet.message));
        let message = match (session, packet.message.packet) {
          (Some(session), Packet::Rtcp(packets)) => {
            RTPMessage::SessionRtcp(session, packets)
          }
          (_, packet) => RTPMessage::Packet(packet),
        };
        self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
          now: packet.now,
          transport: packet.transport,
          message: RTCMessageInternal::Rtp(message),
        });
        trace!("interceptor write {:?}", packet.transport.peer_addr);
      }
    }

    self.ctx.write_outs.pop_front()
  }

  fn handle_event(&mut self, evt: TaggedRTCEventInternal) -> Result<()> {
    if let RTCEventInternal::DTLSHandshakeComplete(_) = &evt.event {
      debug!("interceptor recv dtls handshake complete");
      self.ctx.is_dtls_handshake_complete = true;
      // The RTCP session of the transport joins once it also carries a negotiated RTP
      // m= section (`RTCPeerConnection::sync_rtcp_sessions`), not at the handshake: a
      // data-channel-only connection has no RTP session and sends no RTCP.
    }

    crate::peer_connection::event::queue_event(&mut self.ctx.event_outs, evt);
    Ok(())
  }

  fn poll_event(&mut self) -> Option<Self::Eout> {
    // self.interceptor.poll_event(());

    self.ctx.event_outs.pop_front()
  }

  fn handle_timeout(&mut self, now: Instant) -> Result<()> {
    if self.ctx.is_dtls_handshake_complete {
      Ok(self.interceptor.handle_timeout(now)?)
    } else {
      Ok(())
    }
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    if self.ctx.is_dtls_handshake_complete {
      self.interceptor.poll_timeout()
    } else {
      None
    }
  }

  fn close(&mut self) -> Result<()> {
    Ok(self.interceptor.close()?)
  }
}

/// The octets SRTCP adds to a compound packet under `context`'s profile (RFC 3711 section
/// 3.3 and 3.4, RFC 7714 section 9): the E flag and SRTCP index, the MKI when the context uses
/// one (DTLS-SRTP does not, RFC 8827 section 6.5), and the HMAC or AEAD tag. 0 without SRTP.
pub(crate) fn srtcp_overhead(
  context: Option<&srtp::context::Context>,
) -> usize {
  context.map_or(0, |context| {
    let profile = context.profile();
    4 + mki_len(context)
      + profile.rtcp_auth_tag_len()
      + profile.aead_auth_tag_len()
  })
}

/// The octets SRTP adds to an RTP packet under `context`'s profile (RFC 3711 section 3.1, RFC
/// 7714 section 8): the MKI when the context uses one and the authentication tag, 80 or 32
/// bits of HMAC-SHA1 or the 16-octet AEAD tag. 0 without SRTP.
pub(crate) fn srtp_overhead(context: Option<&srtp::context::Context>) -> usize {
  context.map_or(0, |context| {
    let profile = context.profile();
    mki_len(context) + profile.rtp_auth_tag_len() + profile.aead_auth_tag_len()
  })
}

/// The length of the MKI the context puts in each packet it protects, 0 when it uses none.
fn mki_len(context: &srtp::context::Context) -> usize {
  context.sending_mki().map_or(0, <[u8]>::len)
}

#[cfg(test)]
mod boundary_tests {
  //! The last hop inbound: an attribute becomes a statistic.
  //!
  //! `Ein`/`Eout` on the interceptor trait are `()`, so an attribute riding on a packet is the
  //! only channel between interceptors. It carries information as far as the end of the chain and
  //! no further — these tests are about what happens at that end, where the congestion
  //! controller's estimate stops being chain business and becomes something `get_stats` reports.

  use interceptor::AttributedPacket;
  use interceptor::StreamInfo;
  use rtcp::payload_feedbacks::full_intra_request::FirEntry;
  use rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
  use rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
  use rtcp::receiver_report::ReceiverReport;
  use rtcp::reception_report::ReceptionReport;
  use rtcp::sender_report::SenderReport;
  use rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack;
  use sansio::Protocol;
  use shared::TransportContext;

  use super::*;
  use crate::statistics::accumulator::InboundRtpStreamAccumulator;
  use crate::statistics::accumulator::OutboundRtpStreamAccumulator;

  /// A stand-in for a chain, so a test can put an arbitrary attribute on the read leg. A real
  /// chain cannot be made to emit one from outside, which is what needs checking here.
  #[derive(Default)]
  struct FakeChain {
    reads: VecDeque<TaggedPacket>,
    writes: VecDeque<TaggedPacket>,
  }

  impl Protocol<TaggedPacket, TaggedPacket, ()> for FakeChain {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> interceptor::Result<()> {
      self.reads.push_back(msg);
      Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
      self.reads.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> interceptor::Result<()> {
      self.writes.push_back(msg);
      Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
      self.writes.pop_front()
    }
    fn handle_event(&mut self, _: ()) -> interceptor::Result<()> {
      Ok(())
    }
    fn poll_event(&mut self) -> Option<()> {
      None
    }
    fn handle_timeout(&mut self, _: Instant) -> interceptor::Result<()> {
      Ok(())
    }
    fn poll_timeout(&mut self) -> Option<Instant> {
      None
    }
    fn close(&mut self) -> interceptor::Result<()> {
      Ok(())
    }
  }

  impl Interceptor for FakeChain {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
  }

  fn carrier(attribute: Attribute) -> TaggedPacket {
    TaggedPacket {
      now: Instant::now(),
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(Vec::new())).with(attribute),
    }
  }

  /// A context past the handshake — before it, the handler bypasses the chain entirely.
  fn connected() -> InterceptorHandlerContext {
    InterceptorHandlerContext {
      is_dtls_handshake_complete: true,
      ..Default::default()
    }
  }

  /// The estimate lands in the stats, which is the whole of how it reaches an application.
  #[test]
  fn an_estimate_becomes_a_stat() {
    let mut ctx = connected();
    let mut chain = FakeChain::default();
    let mut stats = RTCStatsAccumulator::default();
    stats.outbound_rtp_streams.insert(
      7,
      OutboundRtpStreamAccumulator {
        ssrc: 7,
        ..Default::default()
      },
    );

    chain
      .handle_read(carrier(Attribute::TargetBitrateChanged {
        bits_per_second: 750_000.0,
      }))
      .expect("seed");

    let mut transceivers = vec![];
    let media_engine = MediaEngine::default();
    let mut handler = InterceptorHandler::new(
      &mut ctx,
      &mut transceivers,
      &media_engine,
      &mut chain,
      &mut stats,
      None,
    );
    let message = handler.poll_read();

    assert!(
      message.is_none(),
      "the carrier is not a message — an empty RTCP packet means nothing to an application"
    );
    assert_eq!(
      750_000.0, stats.outbound_rtp_streams[&7].target_bitrate,
      "the estimate must reach the stats, or nothing outside the chain ever learns it"
    );
  }

  /// A FEC-only RED packet reaches the end of the chain as an emptied RTP packet marked
  /// `UlpfecRepair`, and is delivered so: it has a sequence number of the media stream,
  /// which the application's frame assembly must see as received. Media, marked or not, is
  /// delivered.
  #[test]
  fn a_fec_only_packet_reaches_the_application_without_a_payload() {
    let mut ctx = connected();
    let mut chain = FakeChain::default();
    let mut stats = RTCStatsAccumulator::default();
    let rtp_message = |sequence_number: u16| {
      AttributedPacket::new(Packet::Rtp(rtp::Packet {
        header: rtp::header::Header {
          version: 2,
          sequence_number,
          ssrc: 7,
          ..Default::default()
        },
        ..Default::default()
      }))
    };
    for message in [
      rtp_message(1),
      rtp_message(2).with(Attribute::Custom(std::sync::Arc::new(
        interceptor::UlpfecRepair,
      ))),
      rtp_message(3).with(Attribute::RecoveredByFec),
    ] {
      chain
        .handle_read(TaggedPacket {
          now: Instant::now(),
          transport: TransportContext::default(),
          message,
        })
        .expect("seed");
    }

    let mut transceivers = vec![];
    let media_engine = MediaEngine::default();
    let mut handler = InterceptorHandler::new(
      &mut ctx,
      &mut transceivers,
      &media_engine,
      &mut chain,
      &mut stats,
      None,
    );
    let mut delivered = Vec::new();
    while let Some(message) = handler.poll_read() {
      if let RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(packet))) =
        message.message
      {
        delivered.push(packet.header.sequence_number);
      }
    }
    assert_eq!(vec![1, 2, 3], delivered);
  }

  /// A per-packet attribute is chain business. `RecoveredByFec` tells the NACK generator not to
  /// ask for a packet again; an application has nothing to do with it, so it stops here.
  #[test]
  fn a_per_packet_attribute_changes_no_stats() {
    let mut ctx = connected();
    let mut chain = FakeChain::default();
    let mut stats = RTCStatsAccumulator::default();
    stats.outbound_rtp_streams.insert(
      7,
      OutboundRtpStreamAccumulator {
        ssrc: 7,
        ..Default::default()
      },
    );

    chain
      .handle_read(carrier(Attribute::RecoveredByFec))
      .expect("seed");

    let mut transceivers = vec![];
    let media_engine = MediaEngine::default();
    let mut handler = InterceptorHandler::new(
      &mut ctx,
      &mut transceivers,
      &media_engine,
      &mut chain,
      &mut stats,
      None,
    );
    while handler.poll_read().is_some() {}

    assert_eq!(
      0.0, stats.outbound_rtp_streams[&7].target_bitrate,
      "only the estimate writes this field"
    );
  }

  /// A real RTCP packet still reaches the application when it asked for one — the carrier drop
  /// keys on emptiness, not on RTCP.
  #[test]
  fn a_real_report_still_reaches_the_application() {
    let mut ctx = connected();
    let mut chain = FakeChain::default();
    let mut stats = RTCStatsAccumulator::default();

    chain
      .handle_read(TaggedPacket {
        now: Instant::now(),
        transport: TransportContext::default(),
        message: AttributedPacket::new(Packet::Rtcp(vec![Box::new(
          ReceiverReport::default(),
        )])),
      })
      .expect("seed");

    let mut transceivers = vec![];
    let media_engine = MediaEngine::default();
    let mut handler = InterceptorHandler::new(
      &mut ctx,
      &mut transceivers,
      &media_engine,
      &mut chain,
      &mut stats,
      None,
    );

    assert!(
      handler.poll_read().is_some(),
      "dropping the carrier must not drop RTCP the application asked for"
    );
  }

  /// Feeds one incoming RTCP compound packet through `handle_read` and returns what the chain was
  /// handed, so a test can check both the stats and that the packet still went on into the chain.
  fn read_rtcp(
    stats: &mut RTCStatsAccumulator,
    now: Instant,
    packets: Vec<Box<dyn rtcp::Packet>>,
  ) -> VecDeque<TaggedPacket> {
    let mut ctx = connected();
    let mut chain = FakeChain::default();
    let mut transceivers = vec![];
    let media_engine = MediaEngine::default();
    let mut handler = InterceptorHandler::new(
      &mut ctx,
      &mut transceivers,
      &media_engine,
      &mut chain,
      stats,
      None,
    );
    handler
      .handle_read(TaggedRTCMessageInternal {
        now,
        transport: TransportContext::default(),
        message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(
          packets,
        ))),
      })
      .expect("handle_read");
    chain.reads
  }

  fn outbound(ssrc: u32) -> OutboundRtpStreamAccumulator {
    OutboundRtpStreamAccumulator {
      ssrc,
      ..Default::default()
    }
  }

  /// A receiver report about one of our streams is counted before the chain gets it: the
  /// chain's terminus consumes it, so `poll_read` never would (#310).
  #[test]
  fn incoming_receiver_report_reaches_the_stats() {
    let now = Instant::now();
    let mut stats = RTCStatsAccumulator::default();
    stats.outbound_rtp_streams.insert(7, outbound(7));

    let reads = read_rtcp(
      &mut stats,
      now,
      vec![Box::new(ReceiverReport {
        reports: vec![ReceptionReport {
          ssrc: 7,
          fraction_lost: 64,
          total_lost: 3,
          last_sequence_number: 100,
          jitter: 9,
          ..Default::default()
        }],
        ..Default::default()
      })],
    );

    assert_eq!(1, reads.len(), "the report must still go into the chain");
    let stream = &stats.outbound_rtp_streams[&7];
    assert_eq!(3, stream.remote_packets_lost);
    assert_eq!(Some(9), stream.remote_jitter);
    assert_eq!(0.25, stream.remote_fraction_lost);
    assert_eq!(1, stream.remote_reports_received);
    // The report echoes no sender report (LSR 0), so it measures no round trip.
    assert_eq!(0, stream.rtt_measurements);

    let remote = stream.snapshot_remote(now);
    assert_eq!(3, remote.received_rtp_stream_stats.packets_lost);
    // No codec registered on the bare accumulator: the clock rate is unknown, so is the
    // jitter in seconds.
    assert_eq!(None, remote.received_rtp_stream_stats.jitter);
    assert_eq!(0.25, remote.fraction_lost);
  }

  /// NACK, PLI and FIR are feedback about our outbound stream and land in its counters.
  #[test]
  fn incoming_feedback_reaches_the_outbound_stats() {
    let mut stats = RTCStatsAccumulator::default();
    stats.outbound_rtp_streams.insert(7, outbound(7));

    let reads = read_rtcp(
      &mut stats,
      Instant::now(),
      vec![
        Box::new(PictureLossIndication {
          media_ssrc: 7,
          ..Default::default()
        }),
        Box::new(TransportLayerNack {
          media_ssrc: 7,
          ..Default::default()
        }),
        Box::new(FullIntraRequest {
          fir: vec![FirEntry {
            ssrc: 7,
            sequence_number: 1,
          }],
          ..Default::default()
        }),
      ],
    );

    assert_eq!(1, reads.len(), "the feedback must still go into the chain");
    let stream = &stats.outbound_rtp_streams[&7];
    assert_eq!(1, stream.pli_count);
    assert_eq!(1, stream.nack_count);
    assert_eq!(1, stream.fir_count);
  }

  /// A sender report describes the remote sender of one of our inbound streams.
  #[test]
  fn incoming_sender_report_reaches_the_inbound_stats() {
    let now = Instant::now();
    let mut stats = RTCStatsAccumulator::default();
    stats.inbound_rtp_streams.insert(
      9,
      InboundRtpStreamAccumulator {
        ssrc: 9,
        ..Default::default()
      },
    );

    let reads = read_rtcp(
      &mut stats,
      now,
      vec![Box::new(SenderReport {
        ssrc: 9,
        packet_count: 10,
        octet_count: 1000,
        ..Default::default()
      })],
    );

    assert_eq!(1, reads.len(), "the report must still go into the chain");
    let stream = &stats.inbound_rtp_streams[&9];
    assert_eq!(10, stream.remote_packets_sent);
    assert_eq!(1000, stream.remote_bytes_sent);
    assert_eq!(Some(now), stream.remote_report_received_at);
    assert_eq!(1, stream.reports_received);
  }

  /// RFC 9143 section 9.2: "RTCP packets that cannot be associated with an appropriate "m="
  /// section MUST still be processed as usual by the RTP layer". A sender report from a
  /// source no section has (no stream of either direction is known) goes into the chain,
  /// whose RTCP session takes its sender as a member and its size into the report interval.
  #[test]
  fn rtcp_that_matches_no_section_still_goes_to_the_rtp_layer() {
    let mut stats = RTCStatsAccumulator::default();
    let reads = read_rtcp(
      &mut stats,
      Instant::now(),
      vec![Box::new(SenderReport {
        ssrc: 0x7777,
        packet_count: 1,
        octet_count: 100,
        ..Default::default()
      })],
    );
    assert!(stats.inbound_rtp_streams.is_empty());
    let reached = reads.iter().any(|read| {
            matches!(&read.message.packet, Packet::Rtcp(packets) if packets.iter().any(|p| {
                p.as_any()
                    .downcast_ref::<SenderReport>()
                    .is_some_and(|sr| sr.ssrc == 0x7777)
            }))
        });
    assert!(reached, "the report did not reach the RTP layer");
  }
}

#[cfg(test)]
mod stream_binding_tests {
  //! Binding an inbound stream to the interceptors, on the first packet that identifies it.
  //!
  //! These drive `InterceptorHandler::handle_read` rather than the chain directly, because the
  //! property under test is an *ordering*: the stream must be bound before the chain is handed
  //! the packet that resolved it. A test that called the chain itself could not tell the
  //! difference.

  use std::sync::Arc;
  use std::sync::Mutex;

  use bytes::Bytes;
  use interceptor::StreamInfo;
  use sansio::Protocol as _;
  use shared::TransportContext;

  use super::*;
  use crate::media_stream::track::MediaStreamTrack;
  use crate::peer_connection::configuration::media_engine::MIME_TYPE_RTX;
  use crate::rtp_transceiver::RTCRtpTransceiverDirection;
  use crate::rtp_transceiver::RTCRtpTransceiverInit;
  use crate::rtp_transceiver::rtp_sender::RTCRtpCodec;
  use crate::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
  use crate::rtp_transceiver::rtp_sender::RTCRtpEncodingParameters;
  use crate::rtp_transceiver::rtp_sender::RTCRtpHeaderExtensionCapability;
  use crate::rtp_transceiver::rtp_sender::RTCRtpRtxParameters;
  use crate::rtp_transceiver::rtp_sender::RtpCodecKind;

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
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: fmtp.to_owned(),
        rtcp_feedback: vec![],
      },
      payload_type,
    }
  }

  #[derive(Clone, Default)]
  struct Recorder {
    bound: Arc<Mutex<Vec<StreamInfo>>>,
    unbound: Arc<Mutex<Vec<StreamInfo>>>,
  }

  impl Recorder {
    fn bound_ssrcs(&self) -> Vec<u32> {
      self
        .bound
        .lock()
        .unwrap()
        .iter()
        .map(|info| info.ssrc)
        .collect()
    }
  }

  impl sansio::Protocol<TaggedPacket, TaggedPacket, ()> for Recorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, _msg: TaggedPacket) -> interceptor::Result<()> {
      Ok(())
    }
    fn poll_read(&mut self) -> Option<Self::Rout> {
      None
    }
    fn handle_write(&mut self, _msg: TaggedPacket) -> interceptor::Result<()> {
      Ok(())
    }
    fn poll_write(&mut self) -> Option<Self::Wout> {
      None
    }
    fn handle_timeout(&mut self, _now: Instant) -> interceptor::Result<()> {
      Ok(())
    }
    fn poll_timeout(&mut self) -> Option<Instant> {
      None
    }
  }

  impl Interceptor for Recorder {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, info: &StreamInfo) {
      self.bound.lock().unwrap().push(info.clone());
    }
    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
      self.unbound.lock().unwrap().push(info.clone());
    }
  }

  /// A receiver for a remote track whose SSRC was declared in the SDP but whose codec is not yet
  /// known — the state `RTCPeerConnection::start_rtp` leaves a declared-SSRC track in, with the
  /// codec deferred until the first RTP packet names a payload type.
  fn declared_ssrc_transceiver(
    ssrc: u32,
    payload_type: u8,
    rtx: Option<(u32, u8)>,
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

    let mut preferences = vec![codec(payload_type, "video/VP8", "")];
    if let Some((_, rtx_payload_type)) = rtx {
      preferences.push(codec(
        rtx_payload_type,
        "video/rtx",
        &format!("apt={payload_type}"),
      ));
    }

    let receiver = transceiver.receiver_mut().as_mut().unwrap();
    receiver.set_coding_parameters(vec![coding(
      ssrc,
      rtx.map(|(rtx_ssrc, _)| rtx_ssrc),
    )]);
    receiver.set_codec_preferences(preferences);
    receiver.set_track(MediaStreamTrack::new(
      "stream".to_string(),
      "track".to_string(),
      "label".to_string(),
      RtpCodecKind::Video,
      vec![RTCRtpEncodingParameters {
        rtp_coding_parameters: coding(ssrc, rtx.map(|(rtx_ssrc, _)| rtx_ssrc)),
        active: true,
        // Empty: not known until a packet arrives. This is the whole point.
        codec: RTCRtpCodec::default(),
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

  /// A media engine that has negotiated VP8 and its RTX pairing.
  ///
  /// `MediaEngine::default()` registers nothing, and the repair payload type is resolved against
  /// the *negotiated* codecs — so with an empty engine `find_rtx_payload_type` returns `None`,
  /// no repair flow is ever recognised, and a test asserting one would fail for a reason that has
  /// nothing to do with binding.
  fn media_engine_with_rtx() -> MediaEngine {
    let mut media_engine = MediaEngine::default();
    media_engine
      .register_codec(codec(96, "video/VP8", ""), RtpCodecKind::Video)
      .expect("vp8");
    media_engine
      .register_codec(codec(97, MIME_TYPE_RTX, "apt=96"), RtpCodecKind::Video)
      .expect("rtx");
    media_engine
  }

  /// Drive `packets` RTP packets through `InterceptorHandler::handle_read`.
  ///
  /// The handler, not the chain directly: the property under test is that the stream is bound
  /// *before* the chain is handed the packet, and only the handler can get that wrong.
  fn feed(
    transceivers: &mut Vec<RTCRtpTransceiverInternal>,
    interceptor: &mut Recorder,
    ssrc: u32,
    payload_type: u8,
    packets: u16,
  ) {
    let media_engine = media_engine_with_rtx();
    let mut stats = RTCStatsAccumulator::new();
    let mut ctx = InterceptorHandlerContext {
      // Media is bypassed entirely until the handshake finishes, so without this the handler
      // would forward every packet untouched and each test would pass vacuously.
      is_dtls_handshake_complete: true,
      ..Default::default()
    };
    let mut handler = InterceptorHandler::new(
      &mut ctx,
      transceivers,
      &media_engine,
      interceptor,
      &mut stats,
      None,
    );

    for sequence_number in 1..=packets {
      let packet = rtp::Packet {
        header: rtp::Header {
          payload_type,
          sequence_number,
          timestamp: 12_345,
          ssrc,
          ..Default::default()
        },
        payload: Bytes::from_static(&[0xDE, 0xAD]),
      };
      handler
        .handle_read(TaggedRTCMessageInternal {
          now: Instant::now(),
          transport: TransportContext::default(),
          message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
            packet,
          ))),
        })
        .expect("handle_read");
    }
  }

  /// A declared-SSRC remote stream reaches the interceptors once its codec resolves.
  ///
  /// The track is built from the remote SDP before any packet arrives, so its codec is empty then
  /// and the bind attempted at that point resolves nothing — see `RTCPeerConnection::start_rtp`.
  /// The first RTP packet is the first moment the stream can be described, and if it is not bound
  /// there it never is.
  ///
  /// The failure this guards against is silent: media flows perfectly and only the *feedback* is
  /// missing, because the interceptors that generate receiver reports, TWCC, NACK and PLI sit in
  /// the chain having never been told the stream exists. A publisher then sees its
  /// `remote-inbound-rtp` stats stay empty and quietly lowers its bitrate.
  #[test]
  fn a_declared_ssrc_stream_is_bound_when_its_codec_resolves() {
    let (ssrc, payload_type) = (1000u32, 96u8);
    let mut transceivers =
      vec![declared_ssrc_transceiver(ssrc, payload_type, None)];
    let recorder = Recorder::default();
    let mut interceptor = recorder.clone();

    feed(&mut transceivers, &mut interceptor, ssrc, payload_type, 1);

    assert_eq!(
      vec![ssrc],
      recorder.bound_ssrcs(),
      "the stream must be bound once its codec is known"
    );
  }

  /// Bound exactly once, however many packets arrive.
  ///
  /// The bind rides the same branch that resolves the codec, and that branch is guarded on the
  /// codec still being empty. Binding per packet would re-register the stream on every one,
  /// resetting whatever the interceptors keep per stream — sequence tracking, loss counters,
  /// jitter — so the feedback would be wrong rather than absent.
  #[test]
  fn a_declared_ssrc_stream_is_bound_only_once() {
    let (ssrc, payload_type) = (1000u32, 96u8);
    let mut transceivers =
      vec![declared_ssrc_transceiver(ssrc, payload_type, None)];
    let recorder = Recorder::default();
    let mut interceptor = recorder.clone();

    feed(&mut transceivers, &mut interceptor, ssrc, payload_type, 5);

    assert_eq!(
      vec![ssrc],
      recorder.bound_ssrcs(),
      "five packets, one bind: the codec is only unresolved once"
    );
  }

  /// The repair flow is bound in its own right, not merely named as an association on the primary.
  ///
  /// `interceptor_remote_streams_op` binds all three — primary, RTX, FEC — and `stop` unbinds all
  /// three. Binding only the primary here would leave the RTX stream unbound while still being
  /// unbound at teardown, and an interceptor tracking arrivals would never learn that the
  /// retransmission SSRC exists.
  #[test]
  fn a_declared_ssrc_stream_binds_its_repair_flow_too() {
    let (ssrc, payload_type) = (1000u32, 96u8);
    let (rtx_ssrc, rtx_payload_type) = (2000u32, 97u8);
    let mut transceivers = vec![declared_ssrc_transceiver(
      ssrc,
      payload_type,
      Some((rtx_ssrc, rtx_payload_type)),
    )];
    let recorder = Recorder::default();
    let mut interceptor = recorder.clone();

    feed(&mut transceivers, &mut interceptor, ssrc, payload_type, 1);

    assert_eq!(
      vec![ssrc, rtx_ssrc],
      recorder.bound_ssrcs(),
      "the primary and its retransmission stream are both real streams"
    );
  }

  /// A simulcast layer binds its repair flow in its own right, as the declared-SSRC path does.
  ///
  /// The RID path already bound the primary, naming the RTX SSRC as an *association* on it —
  /// which tells an interceptor which flow repairs which, not that a stream with its own SSRC and
  /// sequence-number space is arriving. Simulcast is where that matters most: every layer has its
  /// own retransmission flow, and NACK-driven repair is what keeps the upper layers usable.
  ///
  /// It also kept the pair unbalanced — `stop` unbinds all three per coding, so the repair flow
  /// was unbound having never been bound.
  #[test]
  fn a_simulcast_layer_binds_its_repair_flow_too() {
    let (ssrc, payload_type) = (1000u32, 96u8);
    let (rtx_ssrc, rtx_payload_type) = (2000u32, 97u8);

    let mut media_engine = media_engine_with_rtx();
    media_engine
      .register_header_extension(
        RTCRtpHeaderExtensionCapability {
          uri: ::sdp::extmap::SDES_MID_URI.to_owned(),
        },
        RtpCodecKind::Video,
        None,
      )
      .expect("mid extension");
    media_engine
      .register_header_extension(
        RTCRtpHeaderExtensionCapability {
          uri: ::sdp::extmap::SDES_RTP_STREAM_ID_URI.to_owned(),
        },
        RtpCodecKind::Video,
        None,
      )
      .expect("rid extension");

    // Registering makes an extension *offerable*; the handler resolves mid/rid through the
    // *negotiated* set, which SDP fills in. Negotiate them here, as an answer would.
    media_engine
      .update_header_extension(
        1,
        ::sdp::extmap::SDES_MID_URI,
        RtpCodecKind::Video,
      )
      .expect("negotiate mid");
    media_engine
      .update_header_extension(
        2,
        ::sdp::extmap::SDES_RTP_STREAM_ID_URI,
        RtpCodecKind::Video,
      )
      .expect("negotiate rid");

    // Ask the engine which ids it assigned rather than assuming: the handler resolves mid/rid
    // through the same lookup, so a guess that disagreed would make this test fail for a
    // reason unrelated to binding.
    let (mid_extension_id, _, _) =
      media_engine.get_header_extension_id(RTCRtpHeaderExtensionCapability {
        uri: ::sdp::extmap::SDES_MID_URI.to_owned(),
      });
    let (rid_extension_id, _, _) =
      media_engine.get_header_extension_id(RTCRtpHeaderExtensionCapability {
        uri: ::sdp::extmap::SDES_RTP_STREAM_ID_URI.to_owned(),
      });

    // A layer whose SSRC is not yet known: the RID path is what learns it from the first packet.
    let mut transceiver = RTCRtpTransceiverInternal::new(
      RtpCodecKind::Video,
      None,
      RTCRtpTransceiverInit {
        direction: RTCRtpTransceiverDirection::Recvonly,
        streams: vec![],
        send_encodings: vec![],
      },
    );
    transceiver.set_mid("0".to_owned()).expect("mid");
    {
      let receiver = transceiver.receiver_mut().as_mut().unwrap();
      receiver.set_coding_parameters(vec![RTCRtpCodingParameters {
        rid: "h".to_owned(),
        ssrc: None,
        rtx: Some(RTCRtpRtxParameters { ssrc: rtx_ssrc }),
        fec: None,
        ..Default::default()
      }]);
      receiver.set_codec_preferences(vec![
        codec(payload_type, "video/VP8", ""),
        codec(
          rtx_payload_type,
          MIME_TYPE_RTX,
          &format!("apt={payload_type}"),
        ),
      ]);
      receiver.set_track(MediaStreamTrack::new(
        "stream".to_string(),
        "track".to_string(),
        "label".to_string(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
          rtp_coding_parameters: RTCRtpCodingParameters {
            rid: "h".to_owned(),
            ssrc: None,
            rtx: Some(RTCRtpRtxParameters { ssrc: rtx_ssrc }),
            fec: None,
            ..Default::default()
          },
          active: true,
          codec: RTCRtpCodec::default(),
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
    }
    let mut transceivers = vec![transceiver];

    let recorder = Recorder::default();
    let mut interceptor = recorder.clone();
    let mut stats = RTCStatsAccumulator::new();
    let mut ctx = InterceptorHandlerContext {
      is_dtls_handshake_complete: true,
      ..Default::default()
    };

    let mut header = rtp::Header {
      extension: true,
      // One-byte extension form (RFC 8285). Without it the header is read as RFC 3550 and
      // rejects these ids outright.
      extension_profile: 0xBEDE,
      payload_type,
      sequence_number: 1,
      timestamp: 12_345,
      ssrc,
      ..Default::default()
    };
    header
      .set_extension(mid_extension_id as u8, Bytes::from_static(b"0"))
      .expect("mid extension");
    header
      .set_extension(rid_extension_id as u8, Bytes::from_static(b"h"))
      .expect("rid extension");

    {
      let mut handler = InterceptorHandler::new(
        &mut ctx,
        &mut transceivers,
        &media_engine,
        &mut interceptor,
        &mut stats,
        None,
      );
      handler
        .handle_read(TaggedRTCMessageInternal {
          now: Instant::now(),
          transport: TransportContext::default(),
          message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
            rtp::Packet {
              header,
              payload: Bytes::from_static(&[0xDE, 0xAD]),
            },
          ))),
        })
        .expect("handle_read");
    }

    assert_eq!(
      vec![ssrc, rtx_ssrc],
      recorder.bound_ssrcs(),
      "the layer and its retransmission stream are both real streams"
    );
  }

  /// A media engine with VP8 + RTX and the mid / rid header extensions negotiated, and a
  /// receiving transceiver (mid "0") with one simulcast layer "h" whose SSRC is not yet known.
  /// Returns the engine, the transceiver and the mid / rid extension ids.
  fn simulcast_receiver(
    rtx_ssrc: u32,
  ) -> (MediaEngine, RTCRtpTransceiverInternal, u8, u8) {
    simulcast_receiver_of_layer(rtx_ssrc, "h")
  }

  /// As [`simulcast_receiver`], with the layer's rid `rid`.
  fn simulcast_receiver_of_layer(
    rtx_ssrc: u32,
    rid: &str,
  ) -> (MediaEngine, RTCRtpTransceiverInternal, u8, u8) {
    let (payload_type, rtx_payload_type) = (96u8, 97u8);
    let mut media_engine = media_engine_with_rtx();
    for uri in [
      ::sdp::extmap::SDES_MID_URI,
      ::sdp::extmap::SDES_RTP_STREAM_ID_URI,
    ] {
      media_engine
        .register_header_extension(
          RTCRtpHeaderExtensionCapability {
            uri: uri.to_owned(),
          },
          RtpCodecKind::Video,
          None,
        )
        .expect("extension");
    }
    media_engine
      .update_header_extension(
        1,
        ::sdp::extmap::SDES_MID_URI,
        RtpCodecKind::Video,
      )
      .expect("negotiate mid");
    media_engine
      .update_header_extension(
        2,
        ::sdp::extmap::SDES_RTP_STREAM_ID_URI,
        RtpCodecKind::Video,
      )
      .expect("negotiate rid");
    let (mid_extension_id, _, _) =
      media_engine.get_header_extension_id(RTCRtpHeaderExtensionCapability {
        uri: ::sdp::extmap::SDES_MID_URI.to_owned(),
      });
    let (rid_extension_id, _, _) =
      media_engine.get_header_extension_id(RTCRtpHeaderExtensionCapability {
        uri: ::sdp::extmap::SDES_RTP_STREAM_ID_URI.to_owned(),
      });

    let layer = RTCRtpCodingParameters {
      rid: rid.to_owned(),
      ssrc: None,
      rtx: Some(RTCRtpRtxParameters { ssrc: rtx_ssrc }),
      fec: None,
      ..Default::default()
    };
    let mut transceiver = RTCRtpTransceiverInternal::new(
      RtpCodecKind::Video,
      None,
      RTCRtpTransceiverInit {
        direction: RTCRtpTransceiverDirection::Recvonly,
        streams: vec![],
        send_encodings: vec![],
      },
    );
    transceiver.set_mid("0".to_owned()).expect("mid");
    {
      let receiver = transceiver.receiver_mut().as_mut().unwrap();
      receiver.set_coding_parameters(vec![layer.clone()]);
      receiver.set_codec_preferences(vec![
        codec(payload_type, "video/VP8", ""),
        codec(
          rtx_payload_type,
          MIME_TYPE_RTX,
          &format!("apt={payload_type}"),
        ),
      ]);
      receiver.set_track(MediaStreamTrack::new(
        "stream".to_string(),
        "track".to_string(),
        "label".to_string(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
          rtp_coding_parameters: layer,
          active: true,
          codec: RTCRtpCodec::default(),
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
    }
    (
      media_engine,
      transceiver,
      mid_extension_id as u8,
      rid_extension_id as u8,
    )
  }

  /// A simulcast layer that keeps arriving under new SSRCs holds one bound stream: the stream
  /// it leaves is unbound and its stats dropped, and it moves at most once per
  /// `MIN_RID_SSRC_REBIND_INTERVAL`, so the bindings, stats entries and `OnTrack` events stay
  /// bounded.
  #[test]
  fn a_simulcast_layer_moving_to_new_ssrcs_holds_one_stream() {
    let rtx_ssrc = 2000u32;
    let (media_engine, transceiver, mid_id, rid_id) =
      simulcast_receiver(rtx_ssrc);
    let mut transceivers = vec![transceiver];
    let recorder = Recorder::default();
    let mut interceptor = recorder.clone();
    let mut stats = RTCStatsAccumulator::new();
    let mut ctx = InterceptorHandlerContext {
      is_dtls_handshake_complete: true,
      ..Default::default()
    };

    let start = Instant::now();
    let mut feed_one = |ctx: &mut InterceptorHandlerContext,
                        stats: &mut RTCStatsAccumulator,
                        now: Instant,
                        ssrc: u32| {
      let mut header = rtp::Header {
        extension: true,
        extension_profile: 0xBEDE,
        payload_type: 96,
        sequence_number: 1,
        timestamp: 12_345,
        ssrc,
        ..Default::default()
      };
      header
        .set_extension(mid_id, Bytes::from_static(b"0"))
        .expect("mid extension");
      header
        .set_extension(rid_id, Bytes::from_static(b"h"))
        .expect("rid extension");
      let mut handler = InterceptorHandler::new(
        ctx,
        &mut transceivers,
        &media_engine,
        &mut interceptor,
        stats,
        None,
      );
      handler
        .handle_read(TaggedRTCMessageInternal {
          now,
          transport: TransportContext::default(),
          message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
            rtp::Packet {
              header,
              payload: Bytes::from_static(&[0xDE, 0xAD]),
            },
          ))),
        })
        .expect("handle_read");
    };

    // The first SSRC establishes the layer; a flood of others right after it does not move it.
    for ssrc in 10_000u32..12_000 {
      feed_one(&mut ctx, &mut stats, start, ssrc);
    }
    assert_eq!(vec![10_000, rtx_ssrc], recorder.bound_ssrcs());
    assert!(recorder.unbound.lock().unwrap().is_empty());
    assert_eq!(stats.inbound_rtp_streams.len(), 1);
    assert!(stats.inbound_rtp_streams.contains_key(&10_000));
    assert_eq!(ctx.event_outs.len(), 1, "one OnTrack for one layer");
    assert!(ctx.ssrc_owners.len() <= 1);

    // Once the interval has passed the layer may move, and the stream it leaves is unbound.
    let later = start + MIN_RID_SSRC_REBIND_INTERVAL;
    feed_one(&mut ctx, &mut stats, later, 20_000);
    for ssrc in 20_001u32..21_000 {
      feed_one(&mut ctx, &mut stats, later, ssrc);
    }
    assert_eq!(
      vec![10_000, rtx_ssrc, 20_000, rtx_ssrc],
      recorder.bound_ssrcs()
    );
    let unbound: Vec<u32> = recorder
      .unbound
      .lock()
      .unwrap()
      .iter()
      .map(|info| info.ssrc)
      .collect();
    assert_eq!(vec![10_000], unbound);
    assert_eq!(stats.inbound_rtp_streams.len(), 1);
    assert!(stats.inbound_rtp_streams.contains_key(&20_000));
    assert_eq!(ctx.event_outs.len(), 2);
    assert!(ctx.ssrc_owners.len() <= 1);
    assert!(ctx.cold.as_ref().map_or(0, |c| c.rid_rebinds.len()) <= 1);
  }
  /// RFC 8852 section 3: RtpStreamId values are 1 to 255 ASCII letters and digits only. A
  /// RID element that is anything else names no layer, even one whose rid has the same
  /// bytes: the packet is not bound by it. The same packet with a rid of letters and digits
  /// is.
  #[test]
  fn a_rid_element_that_is_not_letters_and_digits_binds_no_layer() {
    for (rid, binds) in [("h_1", false), ("h1", true)] {
      let rtx_ssrc = 2000u32;
      let (media_engine, transceiver, mid_id, rid_id) =
        simulcast_receiver_of_layer(rtx_ssrc, rid);
      let mut transceivers = vec![transceiver];
      let recorder = Recorder::default();
      let mut interceptor = recorder.clone();
      let mut stats = RTCStatsAccumulator::new();
      let mut ctx = InterceptorHandlerContext {
        is_dtls_handshake_complete: true,
        ..Default::default()
      };
      let mut header = rtp::Header {
        extension: true,
        extension_profile: 0xBEDE,
        payload_type: 96,
        sequence_number: 1,
        timestamp: 12_345,
        ssrc: 10_000,
        ..Default::default()
      };
      header
        .set_extension(mid_id, Bytes::from_static(b"0"))
        .expect("mid extension");
      header
        .set_extension(rid_id, Bytes::copy_from_slice(rid.as_bytes()))
        .expect("rid extension");
      let mut handler = InterceptorHandler::new(
        &mut ctx,
        &mut transceivers,
        &media_engine,
        &mut interceptor,
        &mut stats,
        None,
      );
      let _ = handler.handle_read(TaggedRTCMessageInternal {
        now: Instant::now(),
        transport: TransportContext::default(),
        message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
          rtp::Packet {
            header,
            payload: Bytes::from_static(&[0xDE, 0xAD]),
          },
        ))),
      });
      assert_eq!(
        binds,
        recorder.bound_ssrcs().contains(&10_000),
        "rid {rid:?}: {:?}",
        recorder.bound_ssrcs()
      );
    }
  }
}
