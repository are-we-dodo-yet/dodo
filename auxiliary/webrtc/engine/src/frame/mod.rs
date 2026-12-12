//! The frame-level media API on a peer connection: encoded frames in, encoded frames out.
//!
//! [`FrameSender`] binds to a negotiated [`RTCRtpSender`] and writes whole encoded frames of
//! its codec, one [`FramePacketizer`] per encoding: simulcast is a frame per encoding (each
//! with its own SSRC; the engine stamps the MID and RtpStreamId header extensions, RFC 8852,
//! RFC 8853), SVC a frame per layer with its [`FrameInfo::layer`] after
//! [`FrameSender::set_scalability_mode`]. [`FrameReceiver`] binds to an [`RTCRtpReceiver`]
//! and gives back complete frames of every stream of its track, asking for key frames (PLI,
//! or FIR where only that was negotiated) when it gives a loss up.
//!
//! The encoder and the decoder are the application's (bring your own: hardware, libvpx, an
//! Opus encoder, an end-to-end encrypted payload); `rtci-video` adds codecs, rate control and
//! a full video receiver on top. The types of the frame API itself live in
//! [`rtci_media::frame`](media::frame) and are re-exported here.
//!
//! ```rust,ignore
//! // After negotiation (the answer applied):
//! let mut video = FrameSender::new(&mut pc, sender_id)?;
//! // Each encoded frame, at its capture time on the 90 kHz clock:
//! video.write_frame(&mut pc, now, 0, &EncodedFrame::new(bytes, ts).with_keyframe(key))?;
//! // Every event: a PLI or FIR from the peer, a pacer discard.
//! if !video.key_frames_requested(&event).is_empty() { /* encode a key frame next */ }
//!
//! let mut remote = FrameReceiver::new(&mut pc, receiver_id, AssemblerConfig::default())?;
//! // Every RTCMessage::RtpPacket(track, packet) of its track:
//! remote.handle_rtp(now, &packet);
//! while let Some(frame) = remote.poll_frame() { decoder.decode(&frame.data) }
//! // After each input and at poll_timeout(): key-frame requests go out.
//! remote.poll(&mut pc, now)?;
//! ```
//!
//! # Stability
//!
//! Part of the API 1.0 keeps (issue 119): see [`rtci_media::frame`](media::frame).
//!
//! [`RTCRtpSender`]: crate::rtp_transceiver::rtp_sender::RTCRtpSender
//! [`RTCRtpReceiver`]: crate::rtp_transceiver::rtp_receiver::RTCRtpReceiver

use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;
use std::time::Instant;

pub use media::frame::AssemblerConfig;
pub use media::frame::AssemblerStats;
pub use media::frame::EncodedFrame;
pub use media::frame::FrameAssembler;
pub use media::frame::FrameCodec;
pub use media::frame::FrameInfo;
pub use media::frame::FramePacketizer;
pub use media::frame::KeyFrameReason;
pub use media::frame::KeyFrameRequest;
pub use media::frame::PacketizerConfig;
pub use media::frame::ReceivedFrame;
use rtcp::payload_feedbacks::full_intra_request::FirEntry;
use rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtp::codec::dependency_descriptor::DEPENDENCY_DESCRIPTOR_URI;
use rtp::codec::svc::ScalabilityMode;
use shared::error::Error;
use shared::error::Result;

use crate::media_stream::MediaStreamTrackId;
use crate::peer_connection::RTCPeerConnection;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::rtp_transceiver::RTCRtpReceiverId;
use crate::rtp_transceiver::RTCRtpSenderId;

/// The largest RTP packet a [`FrameSender`] puts on the wire, the engine's header extensions
/// included (room for SRTP within IPv6's 1280-octet minimum MTU). The payloads are made
/// smaller by what the engine may add ([`max_packet_expansion`]).
///
/// [`max_packet_expansion`]: crate::rtp_transceiver::rtp_sender::RTCRtpSender::max_packet_expansion
pub const DEFAULT_RTP_MTU: usize = 1200;

/// One encoding of a [`FrameSender`].
#[derive(Debug)]
struct SendEncoding {
  rid: String,
  packetizer: FramePacketizer,
}

/// Writes encoded frames to a negotiated `RTCRtpSender`.
#[derive(Debug)]
pub struct FrameSender {
  sender: RTCRtpSenderId,
  codec: FrameCodec,
  payload_type: u8,
  encodings: Vec<SendEncoding>,
}

impl FrameSender {
  /// Binds to `sender` after negotiation: its first negotiated codec the frame API handles
  /// (the one an encoding that names none is sent with) and its payload type, each
  /// encoding's SSRC and RID, the Dependency Descriptor's extension id when negotiated, and
  /// each encoding's `scalabilityMode`. H.264, H.265 and Opus are packetized with the
  /// connection's payloader (H.264's negotiated `packetization-mode`), VP8 as the
  /// connection's behaviour profile cuts it. Sequence numbers, timestamp offsets and the
  /// descriptor's frame numbers start at random values (RFC 3550 section 5.1).
  ///
  /// Bind again after a renegotiation that changed the codec or the encodings.
  ///
  /// # Errors
  ///
  /// No such sender; no encoding with an SSRC yet ([`Error::ErrSenderWithNoSSRCs`]); no
  /// negotiated codec the frame API handles ([`Error::ErrNoPayloaderForCodec`]); an
  /// encoding's scalability mode the codec cannot carry.
  pub fn new(
    pc: &mut RTCPeerConnection,
    sender: RTCRtpSenderId,
  ) -> Result<Self> {
    let vp8_ignore_partitions = pc.media_engine.vp8_ignore_partitions;
    let mut s = pc
      .rtp_sender(sender)
      .ok_or_else(|| Error::Other("no such RTP sender".to_owned()))?;
    let expansion = s.max_packet_expansion();
    let parameters = s.get_parameters().clone();
    let (codec, negotiated) = parameters
      .rtp_parameters
      .codecs
      .iter()
      .find_map(|c| {
        FrameCodec::from_mime_type(&c.rtp_codec.mime_type).map(|f| (f, c))
      })
      .ok_or(Error::ErrNoPayloaderForCodec)?;
    let payload_type = negotiated.payload_type;
    let payloader = match codec {
      FrameCodec::H264 | FrameCodec::H265 | FrameCodec::Opus => {
        Some(s.payloader(&negotiated.rtp_codec)?)
      }
      _ => None,
    };
    let descriptor = parameters
      .rtp_parameters
      .header_extensions
      .iter()
      .find(|e| e.uri == DEPENDENCY_DESCRIPTOR_URI)
      .and_then(|e| u8::try_from(e.id).ok());
    let mtu = DEFAULT_RTP_MTU.saturating_sub(expansion);

    let mut encodings = Vec::new();
    for (index, encoding) in parameters.encodings.iter().enumerate() {
      let Some(ssrc) = encoding.rtp_coding_parameters.ssrc else {
        continue;
      };
      let mut config = PacketizerConfig::new(ssrc, payload_type)
        .with_mtu(mtu)
        .with_start(
          shared::random::random::<u16>(),
          shared::random::random::<u32>(),
        )
        .with_vp8_ignore_partitions(vp8_ignore_partitions);
      if let Some(id) = descriptor {
        config = config
          .with_dependency_descriptor(id, shared::random::random::<u16>());
      }
      let mut packetizer = match &payloader {
        Some(p) => FramePacketizer::with_payloader(codec, p.clone(), config),
        None => FramePacketizer::new(codec, config),
      };
      if let Some(name) = &encoding.scalability_mode {
        let mode = ScalabilityMode::from_str(name)?;
        packetizer.set_scalability_mode(Some(mode), None)?;
        s.set_configured_scalability_mode(index, Some(name.as_str()))?;
      }
      encodings.push(SendEncoding {
        rid: encoding.rtp_coding_parameters.rid.clone(),
        packetizer,
      });
    }
    if encodings.is_empty() {
      return Err(Error::ErrSenderWithNoSSRCs);
    }
    Ok(Self {
      sender,
      codec,
      payload_type,
      encodings,
    })
  }

  /// The codec frames are written in.
  pub fn codec(&self) -> FrameCodec {
    self.codec
  }

  /// The negotiated payload type.
  pub fn payload_type(&self) -> u8 {
    self.payload_type
  }

  /// The encodings, in the sender's order (`getParameters().encodings`): each one's RID
  /// (empty without simulcast) and SSRC.
  pub fn encodings(&self) -> impl Iterator<Item = (&str, u32)> + '_ {
    self
      .encodings
      .iter()
      .map(|e| (e.rid.as_str(), e.packetizer.ssrc()))
  }

  /// The index of the encoding with RID `rid`.
  pub fn encoding_of(&self, rid: &str) -> Option<usize> {
    self.encodings.iter().position(|e| e.rid == rid)
  }

  /// The packetizer of encoding `encoding`, for what this type does not wrap.
  pub fn packetizer(
    &mut self,
    encoding: usize,
  ) -> Option<&mut FramePacketizer> {
    self.encodings.get_mut(encoding).map(|e| &mut e.packetizer)
  }

  /// Sets the scalability mode of encoding `encoding` (see
  /// [`FramePacketizer::set_scalability_mode`]) and reports it to the sender, so that
  /// `getParameters()` gives the mode configured (webrtc-svc 3.2.3). `resolution` is the
  /// highest spatial layer's size, for the structures.
  ///
  /// # Errors
  ///
  /// [`Error::RangeError`] for an encoding the sender does not have; a mode the codec cannot
  /// carry.
  pub fn set_scalability_mode(
    &mut self,
    pc: &mut RTCPeerConnection,
    encoding: usize,
    mode: Option<ScalabilityMode>,
    resolution: Option<(u32, u32)>,
  ) -> Result<()> {
    let e = self
      .encodings
      .get_mut(encoding)
      .ok_or_else(|| Error::RangeError(format!("no encoding {encoding}")))?;
    e.packetizer.set_scalability_mode(mode, resolution)?;
    let mut s = pc
      .rtp_sender(self.sender)
      .ok_or_else(|| Error::Other("no such RTP sender".to_owned()))?;
    s.set_configured_scalability_mode(encoding, mode.map(|m| m.as_str()))
  }

  /// Packetizes `frame` for encoding `encoding` (0 without simulcast) and writes its
  /// packets to the sender; returns how many. The sender drops them while the encoding is
  /// inactive, as `write_rtp` does.
  ///
  /// # Errors
  ///
  /// [`Error::RangeError`] for an encoding the sender does not have; what
  /// [`FramePacketizer::packetize`] refuses; what `write_rtp` refuses.
  pub fn write_frame(
    &mut self,
    pc: &mut RTCPeerConnection,
    now: Instant,
    encoding: usize,
    frame: &EncodedFrame,
  ) -> Result<usize> {
    let e = self
      .encodings
      .get_mut(encoding)
      .ok_or_else(|| Error::RangeError(format!("no encoding {encoding}")))?;
    let packets = e.packetizer.packetize(frame)?;
    let count = packets.len();
    let mut s = pc
      .rtp_sender(self.sender)
      .ok_or_else(|| Error::Other("no such RTP sender".to_owned()))?;
    for packet in packets {
      s.write_rtp(now, packet)?;
    }
    Ok(count)
  }

  /// [`write_frame`](Self::write_frame) to the encoding with RID `rid`.
  ///
  /// # Errors
  ///
  /// [`Error::RangeError`] for a RID the sender does not have; as `write_frame`.
  pub fn write_frame_to_rid(
    &mut self,
    pc: &mut RTCPeerConnection,
    now: Instant,
    rid: &str,
    frame: &EncodedFrame,
  ) -> Result<usize> {
    let encoding = self.encoding_of(rid).ok_or_else(|| {
      Error::RangeError(format!("no encoding with RID {rid:?}"))
    })?;
    self.write_frame(pc, now, encoding, frame)
  }

  /// The encodings whose next frame should be a key frame after `event`: a key-frame
  /// request for this sender (a PLI or FIR from the peer, or one the engine made, such as a
  /// pacer discard), for the RID it names or, naming none, every encoding. Empty for any
  /// other event.
  pub fn key_frames_requested(
    &self,
    event: &RTCPeerConnectionEvent,
  ) -> Vec<usize> {
    match event {
      RTCPeerConnectionEvent::OnKeyFrameRequest { sender, rid }
        if *sender == self.sender =>
      {
        match rid.as_deref().filter(|r| !r.is_empty()) {
          Some(rid) => self.encoding_of(rid).into_iter().collect(),
          None => (0..self.encodings.len()).collect(),
        }
      }
      _ => Vec::new(),
    }
  }

  /// The bitrate the engine gives each encoding, by index, in bits per second
  /// (`RTCRtpSender::target_bitrates`: the congestion controller's target shared among the
  /// encodings by priority and `maxBitrate`; 0 is a pause). What each encoder aims for.
  pub fn target_bitrates(
    &self,
    pc: &mut RTCPeerConnection,
  ) -> Vec<(usize, f64)> {
    let Some(s) = pc.rtp_sender(self.sender) else {
      return Vec::new();
    };
    s.target_bitrates()
      .into_iter()
      .filter_map(|(ssrc, bps)| {
        self
          .encodings
          .iter()
          .position(|e| e.packetizer.ssrc() == ssrc)
          .map(|i| (i, bps))
      })
      .collect()
  }
}

/// Assembles the frames of a negotiated `RTCRtpReceiver`'s track: one [`FrameAssembler`] per
/// SSRC (each simulcast stream is its own).
#[derive(Debug)]
pub struct FrameReceiver {
  receiver: RTCRtpReceiverId,
  track: MediaStreamTrackId,
  codecs: BTreeMap<u8, FrameCodec>,
  pli: bool,
  fir: bool,
  fir_sequence: u8,
  config: AssemblerConfig,
  streams: BTreeMap<u32, FrameAssembler>,
  rtt: Option<Duration>,
  requests_sent: u64,
}

impl FrameReceiver {
  /// Binds to `receiver` after negotiation: the payload types of its codecs the frame API
  /// handles, whether the peer takes PLI (`a=rtcp-fb:* nack pli`) or FIR (`ccm fir`), and
  /// the Dependency Descriptor's id when negotiated (set into `config`).
  ///
  /// # Errors
  ///
  /// No such receiver.
  pub fn new(
    pc: &mut RTCPeerConnection,
    receiver: RTCRtpReceiverId,
    mut config: AssemblerConfig,
  ) -> Result<Self> {
    let mut r = pc
      .rtp_receiver(receiver)
      .ok_or_else(|| Error::Other("no such RTP receiver".to_owned()))?;
    let track = r.track().track_id().clone();
    let parameters = r.get_parameters().rtp_parameters.clone();
    let mut codecs = BTreeMap::new();
    let (mut pli, mut fir) = (false, false);
    for c in &parameters.codecs {
      if let Some(codec) = FrameCodec::from_mime_type(&c.rtp_codec.mime_type) {
        codecs.insert(c.payload_type, codec);
        for fb in &c.rtp_codec.rtcp_feedback {
          pli |= fb.typ == "nack" && fb.parameter == "pli";
          fir |= fb.typ == "ccm" && fb.parameter == "fir";
        }
      }
    }
    if config.dependency_descriptor_id.is_none() {
      config.dependency_descriptor_id = parameters
        .header_extensions
        .iter()
        .find(|e| e.uri == DEPENDENCY_DESCRIPTOR_URI)
        .and_then(|e| u8::try_from(e.id).ok());
    }
    Ok(Self {
      receiver,
      track,
      codecs,
      pli,
      fir,
      fir_sequence: 0,
      config,
      streams: BTreeMap::new(),
      rtt: None,
      requests_sent: 0,
    })
  }

  /// The track whose packets this receiver takes.
  pub fn track_id(&self) -> &MediaStreamTrackId {
    &self.track
  }

  /// The SSRCs received.
  pub fn ssrcs(&self) -> impl Iterator<Item = u32> + '_ {
    self.streams.keys().copied()
  }

  /// The assembler of `ssrc`, for its statistics and settings.
  pub fn assembler(&mut self, ssrc: u32) -> Option<&mut FrameAssembler> {
    self.streams.get_mut(&ssrc)
  }

  /// Key-frame requests sent (PLI or FIR).
  pub fn key_frame_requests_sent(&self) -> u64 {
    self.requests_sent
  }

  /// The round-trip time, which the assemblers' waits follow (the remote-inbound or
  /// candidate-pair statistics give it).
  pub fn set_rtt(&mut self, rtt: Duration) {
    self.rtt = Some(rtt);
    for stream in self.streams.values_mut() {
      stream.set_rtt(rtt);
    }
  }

  /// Takes an RTP packet of this receiver's track (`RTCMessage::RtpPacket`) that arrived at
  /// `now`. A payload type that is not one of the track's media codecs (RTX and FEC, which
  /// the engine has already repaired from) is ignored; a stream that changes codec starts
  /// a new assembler.
  pub fn handle_rtp(&mut self, now: Instant, packet: &rtp::Packet) {
    let Some(&codec) = self.codecs.get(&packet.header.payload_type) else {
      return;
    };
    let ssrc = packet.header.ssrc;
    if self.streams.get(&ssrc).is_none_or(|s| s.codec() != codec) {
      let mut assembler = FrameAssembler::new(codec, self.config.clone());
      if let Some(rtt) = self.rtt {
        assembler.set_rtt(rtt);
      }
      self.streams.insert(ssrc, assembler);
    }
    if let Some(stream) = self.streams.get_mut(&ssrc) {
      stream.push(now, packet.clone());
    }
  }

  /// The next complete frame of any of the track's streams (each stream's in decode order;
  /// [`ReceivedFrame::ssrc`] says which).
  pub fn poll_frame(&mut self) -> Option<ReceivedFrame> {
    self
      .streams
      .values_mut()
      .find_map(FrameAssembler::poll_frame)
  }

  /// Runs the assemblers' timers and sends the key-frame requests they made: a PLI where the
  /// peer negotiated `nack pli`, otherwise a FIR where it negotiated `ccm fir`, otherwise
  /// nothing (RFC 4585 section 4.2: feedback the peer did not negotiate is not sent).
  /// Returns the requests sent. Call it after [`handle_rtp`](Self::handle_rtp) and at
  /// [`poll_timeout`](Self::poll_timeout).
  ///
  /// # Errors
  ///
  /// No such receiver; the engine refuses the RTCP.
  pub fn poll(
    &mut self,
    pc: &mut RTCPeerConnection,
    now: Instant,
  ) -> Result<usize> {
    let mut packets: Vec<Box<dyn rtcp::Packet>> = Vec::new();
    for stream in self.streams.values_mut() {
      stream.handle_timeout(now);
      while let Some(request) = stream.poll_key_frame_request() {
        if self.pli {
          packets.push(Box::new(PictureLossIndication {
            sender_ssrc: 0,
            media_ssrc: request.ssrc,
          }));
        } else if self.fir {
          self.fir_sequence = self.fir_sequence.wrapping_add(1);
          packets.push(Box::new(FullIntraRequest {
            sender_ssrc: 0,
            media_ssrc: 0,
            fir: vec![FirEntry {
              ssrc: request.ssrc,
              sequence_number: self.fir_sequence,
            }],
          }));
        }
      }
    }
    let count = packets.len();
    if count > 0 {
      let mut r = pc
        .rtp_receiver(self.receiver)
        .ok_or_else(|| Error::Other("no such RTP receiver".to_owned()))?;
      r.write_rtcp(now, packets)?;
      self.requests_sent += count as u64;
    }
    Ok(count)
  }

  /// When [`poll`](Self::poll) is next due.
  pub fn poll_timeout(&self) -> Option<Instant> {
    self
      .streams
      .values()
      .filter_map(FrameAssembler::poll_timeout)
      .min()
  }
}
