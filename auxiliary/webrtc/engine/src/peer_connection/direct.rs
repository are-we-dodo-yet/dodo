//! SDP-less direct wiring for [`RTCPeerConnection`].
//!
//! Standard WebRTC connects two peers by exchanging JSEP SDP offers and answers
//! (`create_offer`, `set_local_description`, `set_remote_description`). Server-to-server
//! links, SFU cascades, custom native clients, and test harnesses often already agree on
//! ICE credentials, DTLS fingerprints, codecs, payload types, SSRCs, and SCTP ports out of
//! band and have no reason to synthesize or parse SDP.
//!
//! [`DirectApi`] is a short-lived borrowed facade returned by
//! [`RTCPeerConnection::direct_api`] that configures the exact same ICE, DTLS, SRTP, SCTP,
//! and RTP interceptor pipeline directly in Rust. It adds zero inline state to the packet
//! hot path and zero branches to `handle_read` / `handle_write` / `poll_*`.
//!
//! # Mutual exclusion with JSEP offer/answer
//!
//! A peer connection uses either SDP offer/answer **or** [`DirectApi`], never both:
//! - Calling any mutating [`DirectApi`] method after a local or remote SDP description has
//!   been set returns [`Error::InvalidStateError`].
//! - Calling `create_offer`, `create_answer`, `set_local_description`, or
//!   `set_remote_description` after [`DirectApi`] has mutated the connection returns
//!   [`Error::InvalidStateError`].

use std::time::Instant;

use shared::util::math_rand_alpha;

use crate::error::Error;
use crate::error::Result;
use crate::media_stream::MediaStreamTrackId;
use crate::media_stream::track::MediaStreamTrack;
use crate::peer_connection::RTCPeerConnection;
use crate::peer_connection::handler::endpoint::repair_flow_codec;
use crate::peer_connection::transport::dtls::fingerprint::RTCDtlsFingerprint;
use crate::peer_connection::transport::dtls::parameters::RTCDtlsParameters;
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::peer_connection::transport::ice::candidate::RTCIceCandidateInit;
use crate::peer_connection::transport::ice::parameters::RTCIceParameters;
use crate::peer_connection::transport::ice::role::RTCIceRole;
use crate::peer_connection::transport::sctp::capabilities::SCTPTransportCapabilities;
use crate::rtp_transceiver::PayloadType;
use crate::rtp_transceiver::RTCRtpReceiverId;
use crate::rtp_transceiver::RTCRtpSenderId;
use crate::rtp_transceiver::RTCRtpTransceiverId;
use crate::rtp_transceiver::RTCRtpTransceiverInit;
use crate::rtp_transceiver::SSRC;
use crate::rtp_transceiver::direction::RTCRtpTransceiverDirection;
use crate::rtp_transceiver::internal::RTCRtpTransceiverInternal;
use crate::rtp_transceiver::rtp_receiver::internal::RTCRtpReceiverInternal;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use crate::rtp_transceiver::rtp_sender::RTCRtpHeaderExtensionCapability;
use crate::rtp_transceiver::rtp_sender::RTCRtpHeaderExtensionParameters;
use crate::rtp_transceiver::rtp_sender::RTCRtpHeaderExtensionToNegotiate;
use crate::rtp_transceiver::rtp_sender::rtcp_parameters::negotiates_ccfb;
use crate::rtp_transceiver::rtp_sender::rtp_codec::RTCRtpCodec;
use crate::rtp_transceiver::rtp_sender::rtp_codec::RtpCodecKind;
use crate::rtp_transceiver::rtp_sender::rtp_codec::find_rtx_payload_type;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpCodingParameters;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpFecParameters;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpRtxParameters;
use crate::rtp_transceiver::rtp_sender::rtp_encoding_parameters::RTCRtpEncodingParameters;

/// Remote SCTP transport capabilities supplied to [`DirectApi::enable_sctp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RTCSctpCapabilities {
  /// Maximum SCTP message size in bytes the remote peer can receive (RFC 8841 section 6.1).
  /// A value of `0` denotes the peer has no explicit limit; `rtci` caps it at its local
  /// send ceiling.
  pub max_message_size: u32,
}

impl Default for RTCSctpCapabilities {
  fn default() -> Self {
    Self {
      max_message_size: 262_144,
    }
  }
}

/// Parameters for declaring a local outbound RTP stream via [`DirectApi::declare_send_stream`].
#[derive(Debug, Clone)]
pub struct DirectSendStream {
  /// Optional media identification tag (`mid`). When `None`, `rtci` assigns the next
  /// unused numeric `mid`.
  pub mid: Option<String>,
  /// Media kind (`Audio` or `Video`).
  pub kind: RtpCodecKind,
  /// Primary RTP SSRC for this outbound stream (must be non-zero).
  pub ssrc: SSRC,
  /// Optional RFC 4588 retransmission (RTX) SSRC paired with [`Self::ssrc`].
  pub rtx_ssrc: Option<SSRC>,
  /// Optional FEC repair SSRC paired with [`Self::ssrc`].
  pub fec_ssrc: Option<SSRC>,
  /// Optional simulcast restriction identifier (`rid`).
  pub rid: Option<String>,
  /// Negotiated primary RTP codec parameters (including payload type, MIME type, clock
  /// rate, and RTCP feedback declarations such as `nack`, `nack pli`, `ccm fir`,
  /// `transport-cc`, or `ack ccfb`).
  pub codec: RTCRtpCodecParameters,
  /// Optional RFC 4588 RTX payload type associated with [`Self::codec`].
  pub rtx_payload_type: Option<PayloadType>,
  /// RTP header extensions active for this stream (e.g. `sdes:mid`, `transport-wide-cc`,
  /// `abs-send-time`).
  pub header_extensions: Vec<RTCRtpHeaderExtensionParameters>,
  /// Whether reduced-size RTCP (RFC 5506) is enabled on this transceiver.
  pub rtcp_reduced_size: bool,
}

/// Parameters for declaring a remote inbound RTP stream via [`DirectApi::declare_receive_stream`].
#[derive(Debug, Clone)]
pub struct DirectReceiveStream {
  /// Optional media identification tag (`mid`). When `None`, `rtci` assigns the next
  /// unused numeric `mid`.
  pub mid: Option<String>,
  /// Media kind (`Audio` or `Video`).
  pub kind: RtpCodecKind,
  /// Primary RTP SSRC expected from the remote peer (must be non-zero).
  pub ssrc: SSRC,
  /// Optional RFC 4588 retransmission (RTX) SSRC paired with [`Self::ssrc`].
  pub rtx_ssrc: Option<SSRC>,
  /// Optional simulcast restriction identifier (`rid`).
  pub rid: Option<String>,
  /// Negotiated primary RTP codec parameters (including payload type, MIME type, clock
  /// rate, and RTCP feedback declarations).
  pub codec: RTCRtpCodecParameters,
  /// Optional RFC 4588 RTX payload type associated with [`Self::codec`].
  pub rtx_payload_type: Option<PayloadType>,
  /// RTP header extensions active for this stream.
  pub header_extensions: Vec<RTCRtpHeaderExtensionParameters>,
  /// Optional application-chosen [`MediaStreamTrackId`]. When `None`, a random track ID
  /// is generated.
  pub track_id: Option<MediaStreamTrackId>,
}

/// Borrowed SDP-less configuration facade for [`RTCPeerConnection`].
///
/// Obtained via [`RTCPeerConnection::direct_api`].
pub struct DirectApi<'a> {
  pub(crate) pc: &'a mut RTCPeerConnection,
}

impl<'a> DirectApi<'a> {
  /// Returns the local ICE `(username_fragment, password)` pair generated for this
  /// connection's default ICE transport.
  pub fn local_ice_credentials(&self) -> Result<(String, String)> {
    if self.pc.is_closed() {
      return Err(Error::ErrConnectionClosed);
    }
    let (ufrag, pwd) = self.pc.ice_transport().get_local_user_credentials();
    Ok((ufrag.to_owned(), pwd.to_owned()))
  }

  /// Returns the local DTLS certificate fingerprints for this connection's default DTLS
  /// transport.
  pub fn local_dtls_fingerprints(&self) -> Result<Vec<RTCDtlsFingerprint>> {
    if self.pc.is_closed() {
      return Err(Error::ErrConnectionClosed);
    }
    let dtls_transport = self.pc.dtls_transport();
    let crypto = dtls_transport.crypto_provider.crypto();
    let cnsa_2_0 = dtls_transport.cnsa_2_0.is_some();
    let mut fingerprints = Vec::new();
    for cert in &dtls_transport.certificates {
      if cnsa_2_0 {
        fingerprints
          .push(cert.fingerprint(crypto, crypto::HashAlgorithm::Sha384)?);
      } else {
        fingerprints.extend(cert.get_fingerprints(crypto)?);
      }
    }
    Ok(fingerprints)
  }

  /// Adds a local ICE candidate gathered by the application (same semantics as
  /// [`RTCPeerConnection::add_local_candidate`]).
  pub fn add_local_candidate(
    &mut self,
    candidate: RTCIceCandidateInit,
  ) -> Result<()> {
    self.pc.ensure_direct_api()?;
    self.pc.add_local_candidate(candidate)
  }

  /// Adds a remote ICE candidate without requiring a remote SDP description.
  ///
  /// An empty `candidate` string (or `"candidate:"`) is treated as end-of-remote-candidates
  /// (same as [`Self::end_of_remote_candidates`]).
  pub fn add_remote_candidate(
    &mut self,
    candidate: RTCIceCandidateInit,
  ) -> Result<()> {
    self.pc.ensure_direct_api()?;
    let candidate_value = candidate
      .candidate
      .strip_prefix("candidate:")
      .unwrap_or(&candidate.candidate);
    if candidate_value
      .bytes()
      .any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    {
      return Err(Error::SdpInvalidValue(
        "ICE candidate contains CR, LF or NUL".to_owned(),
      ));
    }
    if candidate_value.is_empty() {
      return self.end_of_remote_candidates();
    }
    self.pc.note_remote_tcp_candidate(candidate_value);
    self.pc.add_ice_remote_candidate(candidate_value)
  }

  /// Signals that the remote peer will send no further ICE candidates (RFC 8838).
  pub fn end_of_remote_candidates(&mut self) -> Result<()> {
    self.pc.ensure_direct_api()?;
    self
      .pc
      .ice_transport_mut()
      .agent
      .set_remote_end_of_candidates();
    Ok(())
  }

  /// Starts the ICE and DTLS transports directly without an SDP exchange.
  ///
  /// - `ice_role`: local ICE role (`Controlling` or `Controlled`).
  /// - `remote_ice`: remote ICE credentials (`username_fragment`, `password`, `ice_lite`).
  /// - `remote_dtls`: remote DTLS role and certificate fingerprints. Passing
  ///   [`RTCDtlsRole::Auto`](crate::peer_connection::transport::RTCDtlsRole::Auto) derives
  ///   opposite DTLS roles from `ice_role` (`Controlling` -> `Server`, `Controlled` ->
  ///   `Client`).
  /// - `with_srtp`: whether the DTLS handshake must negotiate `use_srtp` (set `true` if
  ///   this connection will carry RTP/RTCP media, `false` for DataChannel-only links).
  pub fn start_transport(
    &mut self,
    now: Instant,
    ice_role: RTCIceRole,
    remote_ice: RTCIceParameters,
    remote_dtls: RTCDtlsParameters,
    with_srtp: bool,
  ) -> Result<()> {
    self.pc.ensure_direct_api()?;
    self.pc.pipeline_context.now = now;
    if with_srtp {
      self.pc.dtls_transport_mut().srtp_required = true;
    }
    self
      .pc
      .start_transports(now, ice_role, remote_ice, remote_dtls)
  }

  /// Configures and starts the SCTP transport for DataChannels.
  ///
  /// May be called either before [`Self::start_transport`] / DTLS completion (in which
  /// case the SCTP association initiates automatically when DTLS connects) or after DTLS
  /// is already connected (in which case SCTP initiates immediately at `now`).
  pub fn enable_sctp(
    &mut self,
    now: Instant,
    remote_caps: RTCSctpCapabilities,
    local_port: u16,
    remote_port: u16,
  ) -> Result<()> {
    self.pc.ensure_direct_api()?;
    self.pc.pipeline_context.now = now;
    self.pc.sctp_transport_mut().start(
      SCTPTransportCapabilities {
        max_message_size: remote_caps.max_message_size,
      },
      local_port,
      remote_port,
    )?;
    if self.pc.dtls_transport().state() == RTCDtlsTransportState::Connected {
      self.pc.get_sctp_handler().connect(now)?;
    }
    self.pc.update_connection_state(false);
    Ok(())
  }

  /// Declares a local outbound RTP stream, registers its codec and header extensions on
  /// the media engine, binds the stream into the interceptor chain, and returns the new
  /// `(transceiver_id, sender_id)`.
  ///
  /// May be called before [`Self::start_transport`] or mid-call to add additional streams
  /// dynamically.
  pub fn declare_send_stream(
    &mut self,
    now: Instant,
    stream: DirectSendStream,
  ) -> Result<(RTCRtpTransceiverId, RTCRtpSenderId)> {
    self.pc.ensure_direct_api()?;
    validate_direct_stream(stream.kind, stream.ssrc)?;
    self.pc.pipeline_context.now = now;
    if self.pc.dtls_transport().state() == RTCDtlsTransportState::New {
      self.pc.dtls_transport_mut().srtp_required = true;
    }

    let codecs =
      build_direct_codecs(&stream.codec, stream.kind, stream.rtx_payload_type);
    self.register_direct_codecs_and_extensions(
      stream.kind,
      &codecs,
      &stream.header_extensions,
    )?;

    let mid = match stream.mid {
      Some(mid) => mid,
      None => self.pc.next_direct_mid(),
    };

    let coding = RTCRtpCodingParameters {
      rid: stream.rid.unwrap_or_default(),
      ssrc: Some(stream.ssrc),
      rtx: stream.rtx_ssrc.map(|ssrc| RTCRtpRtxParameters { ssrc }),
      fec: stream.fec_ssrc.map(|ssrc| RTCRtpFecParameters { ssrc }),
      ..Default::default()
    };
    let encoding = RTCRtpEncodingParameters {
      rtp_coding_parameters: coding,
      codec: stream.codec.rtp_codec.clone(),
      active: true,
      ..Default::default()
    };

    let track = MediaStreamTrack::new(
      math_rand_alpha(16),
      math_rand_alpha(16),
      format!("direct {}", stream.kind),
      stream.kind,
      vec![encoding.clone()],
    );
    let init = RTCRtpTransceiverInit {
      direction: RTCRtpTransceiverDirection::Sendonly,
      send_encodings: vec![encoding],
      streams: vec![],
    };
    let mut transceiver =
      RTCRtpTransceiverInternal::new(stream.kind, Some(track), init);
    transceiver.set_mid(mid)?;
    transceiver.set_current_direction(RTCRtpTransceiverDirection::Sendonly);
    transceiver.set_rtcp_reduced_size(stream.rtcp_reduced_size);

    let negotiated_exts =
      direct_negotiated_extensions(&stream.header_extensions);
    transceiver.set_negotiated_header_extensions(negotiated_exts);

    if let Some(sender) = transceiver.sender_mut() {
      sender.set_codec_preferences(codecs);
      sender.set_negotiated();
      sender.set_rtcp_reduced_size(stream.rtcp_reduced_size);
    }

    let transceiver_id = self.pc.rtp_transceivers.len();
    self.pc.rtp_transceivers.push(transceiver);
    self.pc.rtp_dscp_cache = None;
    self.pc.start_rtp_senders()?;

    Ok((transceiver_id, RTCRtpSenderId::from(transceiver_id)))
  }

  /// Declares a remote inbound RTP stream, registers its codec and header extensions on
  /// the media engine, eagerly binds the remote SSRC (and optional RTX SSRC) into the
  /// interceptor chain and stats accumulators, and returns `(transceiver_id, receiver_id)`.
  ///
  /// Eager binding ensures RTCP feedback (PLI, FIR, NACK, TWCC, CCFB) works immediately
  /// from packet 0 without waiting for a first RTP packet to establish the stream.
  pub fn declare_receive_stream(
    &mut self,
    now: Instant,
    stream: DirectReceiveStream,
  ) -> Result<(RTCRtpTransceiverId, RTCRtpReceiverId)> {
    self.pc.ensure_direct_api()?;
    validate_direct_stream(stream.kind, stream.ssrc)?;
    self.pc.pipeline_context.now = now;
    if self.pc.dtls_transport().state() == RTCDtlsTransportState::New {
      self.pc.dtls_transport_mut().srtp_required = true;
    }

    let codecs =
      build_direct_codecs(&stream.codec, stream.kind, stream.rtx_payload_type);
    self.register_direct_codecs_and_extensions(
      stream.kind,
      &codecs,
      &stream.header_extensions,
    )?;

    let mid = match stream.mid {
      Some(mid) => mid,
      None => self.pc.next_direct_mid(),
    };
    let requested_track_id = stream.track_id;
    let track_id = requested_track_id
      .clone()
      .unwrap_or_else(|| MediaStreamTrackId::from(math_rand_alpha(16)));
    let stream_id = math_rand_alpha(16);

    let coding = RTCRtpCodingParameters {
      rid: stream.rid.unwrap_or_default(),
      ssrc: Some(stream.ssrc),
      rtx: stream.rtx_ssrc.map(|ssrc| RTCRtpRtxParameters { ssrc }),
      fec: None,
      ..Default::default()
    };
    let encoding = RTCRtpEncodingParameters {
      rtp_coding_parameters: coding.clone(),
      codec: stream.codec.rtp_codec.clone(),
      active: true,
      ..Default::default()
    };
    let remote_track = MediaStreamTrack::new(
      stream_id,
      track_id.clone(),
      format!("remote {}", stream.kind),
      stream.kind,
      vec![encoding],
    );

    let init = RTCRtpTransceiverInit {
      direction: RTCRtpTransceiverDirection::Recvonly,
      send_encodings: vec![],
      streams: vec![],
    };
    let mut transceiver =
      RTCRtpTransceiverInternal::new(stream.kind, None, init);
    transceiver.set_mid(mid.clone())?;
    transceiver.set_current_direction(RTCRtpTransceiverDirection::Recvonly);
    transceiver.set_receptive(true);

    let negotiated_exts =
      direct_negotiated_extensions(&stream.header_extensions);
    transceiver.set_negotiated_header_extensions(negotiated_exts.clone());

    let effective_track_id = if let Some(receiver) = transceiver.receiver_mut()
    {
      receiver.set_codec_preferences(codecs);
      receiver.set_coding_parameters(vec![coding]);
      receiver.set_remote_track(remote_track);
      if let Some(custom_id) = requested_track_id {
        receiver.track_mut().track_id = custom_id;
      }
      receiver.set_negotiated_header_extensions(negotiated_exts);
      receiver.track().track_id().clone()
    } else {
      track_id
    };

    let transceiver_id = self.pc.rtp_transceivers.len();
    self.pc.rtp_transceivers.push(transceiver);
    self.pc.rtp_dscp_cache = None;

    // Eagerly bind the remote stream (and optional RTX stream) into the interceptor chain
    // so PLI/FIR/NACK/TWCC/CCFB are active before the first RTP packet arrives.
    let parameters = self.pc.rtp_transceivers[transceiver_id]
      .receiver_mut()
      .as_mut()
      .expect("transceiver has a receiver")
      .stream_parameters(&self.pc.media_engine);
    let rtx = stream.rtx_ssrc.zip(find_rtx_payload_type(
      stream.codec.payload_type,
      &parameters.rtp_parameters.codecs,
    ));

    RTCRtpReceiverInternal::interceptor_remote_stream_op(
      self.pc.interceptor.as_mut(),
      true,
      stream.ssrc,
      rtx.map(|(rtx_ssrc, _)| rtx_ssrc),
      None,
      stream.codec.payload_type,
      rtx.map(|(_, rtx_pt)| rtx_pt),
      None,
      &stream.codec.rtp_codec,
      &parameters.rtp_parameters.header_extensions,
      &parameters.rtp_parameters.codecs,
    );
    if let Some((rtx_ssrc, rtx_pt)) = rtx {
      RTCRtpReceiverInternal::interceptor_remote_stream_op(
        self.pc.interceptor.as_mut(),
        true,
        rtx_ssrc,
        None,
        None,
        rtx_pt,
        None,
        None,
        &repair_flow_codec(&stream.codec.rtp_codec),
        &parameters.rtp_parameters.header_extensions,
        &[],
      );
    }

    let ccfb = negotiates_ccfb(
      stream
        .codec
        .rtp_codec
        .rtcp_feedback
        .iter()
        .map(|f| (f.typ.as_str(), f.parameter.as_str())),
    );
    self
      .pc
      .pipeline_context
      .stats
      .get_or_create_inbound_rtp_streams(
        stream.ssrc,
        stream.kind,
        &effective_track_id,
        &mid,
        stream.rtx_ssrc,
        None,
        transceiver_id,
      );
    self
      .pc
      .pipeline_context
      .stats
      .set_inbound_ccfb(stream.ssrc, ccfb);

    // Invalidate cached SSRC->transceiver maps so the new receiver is visible immediately.
    self
      .pc
      .pipeline_context
      .endpoint_handler_context
      .clear_ssrc_owners();
    self
      .pc
      .pipeline_context
      .interceptor_handler_context
      .ssrc_owners
      .clear();

    Ok((transceiver_id, RTCRtpReceiverId::from(transceiver_id)))
  }

  /// Enables or disables RFC 9335 SRTP Cryptex (encrypted RTP header extensions and
  /// CSRCs) on all transports of this connection.
  pub fn set_cryptex(&mut self, enabled: bool) {
    if self.pc.is_closed() || self.pc.has_sdp_description() {
      return;
    }
    let cold = self.pc.cold.get_or_insert_with(Default::default);
    cold.direct_api_active = true;
    cold.direct_cryptex = enabled;
    self.pc.update_cryptex();
  }

  /// Enables or disables ECN marking and reporting for directly wired streams.
  pub fn set_ecn(&mut self, enabled: bool) {
    if self.pc.is_closed() || self.pc.has_sdp_description() {
      return;
    }
    let cold = self.pc.cold.get_or_insert_with(Default::default);
    cold.direct_api_active = true;
    cold.direct_ecn = enabled;
    self.pc.pipeline_context.stats.ecn = enabled;

    let ecn = self.pc.negotiated_ecn(None);
    let updates: Vec<(SSRC, bool)> = self
      .pc
      .rtp_transceivers
      .iter()
      .filter_map(|t| t.sender().as_ref())
      .flat_map(|s| s.bound_streams().iter())
      .map(|info| {
        let ccfb = negotiates_ccfb(
          info
            .rtcp_feedback
            .iter()
            .map(|f| (f.typ.as_str(), f.parameter.as_str())),
        );
        (info.ssrc, ccfb)
      })
      .collect();
    for (ssrc, ccfb) in updates {
      self
        .pc
        .pipeline_context
        .stats
        .set_outbound_ccfb(ssrc, ccfb, ecn);
    }
  }

  fn register_direct_codecs_and_extensions(
    &mut self,
    kind: RtpCodecKind,
    codecs: &[RTCRtpCodecParameters],
    header_extensions: &[RTCRtpHeaderExtensionParameters],
  ) -> Result<()> {
    match kind {
      RtpCodecKind::Audio => self.pc.media_engine.negotiated_audio = true,
      RtpCodecKind::Video => self.pc.media_engine.negotiated_video = true,
      _ => {}
    }
    self.pc.media_engine.push_codecs(codecs.to_vec(), kind);

    for ext in header_extensions {
      if !self
        .pc
        .media_engine
        .header_extensions
        .iter()
        .any(|registered| registered.uri == ext.uri)
      {
        self.pc.media_engine.register_header_extension(
          RTCRtpHeaderExtensionCapability {
            uri: ext.uri.clone(),
          },
          kind,
          None,
        )?;
      } else {
        // Ensure the registered extension includes this media kind so
        // `update_header_extension` sets `is_audio` / `is_video`.
        let exts =
          std::sync::Arc::make_mut(&mut self.pc.media_engine.header_extensions);
        if let Some(registered) = exts.iter_mut().find(|r| r.uri == ext.uri) {
          if kind == RtpCodecKind::Audio {
            registered.is_audio = true;
          } else if kind == RtpCodecKind::Video {
            registered.is_video = true;
          }
        }
      }
      self
        .pc
        .media_engine
        .update_header_extension(ext.id, &ext.uri, kind)?;
    }
    self.pc.update_encrypted_header_extensions();
    Ok(())
  }
}

fn validate_direct_stream(kind: RtpCodecKind, ssrc: SSRC) -> Result<()> {
  if !matches!(kind, RtpCodecKind::Audio | RtpCodecKind::Video) {
    return Err(Error::TypeError(
      "direct stream kind must be Audio or Video".to_owned(),
    ));
  }
  if ssrc == 0 {
    return Err(Error::TypeError(
      "direct stream SSRC must be non-zero".to_owned(),
    ));
  }
  Ok(())
}

fn build_direct_codecs(
  codec: &RTCRtpCodecParameters,
  kind: RtpCodecKind,
  rtx_payload_type: Option<PayloadType>,
) -> Vec<RTCRtpCodecParameters> {
  let mut codecs = vec![codec.clone()];
  if let Some(rtx_pt) = rtx_payload_type {
    codecs.push(RTCRtpCodecParameters {
      rtp_codec: RTCRtpCodec {
        mime_type: format!("{kind}/rtx"),
        clock_rate: codec.rtp_codec.clock_rate,
        channels: 0,
        sdp_fmtp_line: format!("apt={}", codec.payload_type),
        rtcp_feedback: vec![],
      },
      payload_type: rtx_pt,
    });
  }
  codecs
}

fn direct_negotiated_extensions(
  header_extensions: &[RTCRtpHeaderExtensionParameters],
) -> Vec<RTCRtpHeaderExtensionToNegotiate> {
  header_extensions
    .iter()
    .map(|ext| RTCRtpHeaderExtensionToNegotiate {
      uri: ext.uri.clone(),
      direction: RTCRtpTransceiverDirection::Sendrecv,
    })
    .collect()
}
