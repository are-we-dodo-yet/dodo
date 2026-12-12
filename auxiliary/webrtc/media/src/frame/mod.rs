//! Encoded frames in and out of RTP: the frame-level media API.
//!
//! An application with an encoder of its own (a hardware encoder, libvpx, an Opus encoder, an
//! end-to-end encrypted payload) hands over whole encoded frames and gets whole encoded frames
//! back; the payload formats, the RTP header fields and the frame boundaries are this module's.
//!
//! * [`FramePacketizer`] turns one [`EncodedFrame`] into the RTP packets of one RTP stream
//!   (one SSRC): the payload format of the codec with its payload descriptor (VP8 RFC 7741,
//!   VP9 RFC 9628, AV1 RTP specification, H.264 RFC 6184, H.265 RFC 7798, Opus RFC 7587),
//!   sequence numbers, the RTP timestamp on the codec's clock (90 kHz video, 48 kHz Opus), the
//!   marker bit as the payload format has it, and, for scalable streams, the layer fields of
//!   the descriptor and the Dependency Descriptor header extension (AV1 RTP specification
//!   appendix A).
//! * [`FrameAssembler`] takes the RTP packets of one received stream, in any order, and gives
//!   complete frames back in decode order with what their packets said about them
//!   ([`ReceivedFrame`]): a small jitter buffer that reorders, checks each frame is complete,
//!   waits for retransmissions (NACK) for a while and, when it gives a gap up, drops what can
//!   no longer be decoded and asks for a key frame ([`KeyFrameRequest`]).
//!
//! Simulcast is one [`FramePacketizer`] per encoding (each its own SSRC; the engine stamps the
//! RID header extension of RFC 8852 from the SSRC); SVC is one packetizer whose frames carry
//! their layer ([`FrameInfo::layer`], from [`ScalabilityPattern`] or the application's own
//! encoder) after [`FramePacketizer::set_scalability_mode`].
//!
//! Nothing here reads a clock, draws randomness or does I/O: the caller passes `now`, the
//! first sequence number and the timestamp offset in. The `rtci` crate's `frame` module binds
//! both halves to an `RTCRtpSender` / `RTCRtpReceiver` of a peer connection.
//!
//! # Stability
//!
//! This is the frame-level API the 1.0 release will keep (rtci issue 119). The types that may
//! grow are `#[non_exhaustive]` and are built through constructors, so a new field or codec is
//! not a breaking change; the behaviour documented on each method is the contract. The
//! receive side is deliberately simple ("lite"): for a full video receiver (a reference
//! finder, playout timing, a decode queue, statistics) use the `rtci-video` crate's
//! `ReceivePipeline`, which this module does not replace.
//!
//! [`ScalabilityPattern`]: rtp::codec::svc::ScalabilityPattern

mod assembler;
mod packetizer;

use std::fmt;
use std::time::Duration;
use std::time::Instant;

pub use assembler::AssemblerConfig;
pub use assembler::AssemblerStats;
pub use assembler::FrameAssembler;
pub use assembler::KeyFrameReason;
pub use assembler::KeyFrameRequest;
use bytes::Bytes;
pub use packetizer::FramePacketizer;
pub use packetizer::PacketizerConfig;
use rtp::codec::dependency_descriptor::DependencyDescriptor;
use rtp::codec::svc::LayerFrame;

/// The payload formats the frame API packetizes and assembles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FrameCodec {
  /// Opus (RFC 7587): one Opus packet per RTP packet, 48 kHz clock.
  Opus,
  /// VP8 (RFC 7741).
  Vp8,
  /// VP9 (RFC 9628).
  Vp9,
  /// AV1 (the AV1 RTP payload specification): one temporal unit, or with spatial layers one
  /// layer's frame of it, in low-overhead bitstream format (OBUs with size fields).
  Av1,
  /// H.264 (RFC 6184): one access unit in Annex B format (start codes).
  H264,
  /// H.265 (RFC 7798): one access unit in Annex B format (start codes).
  H265,
}

impl FrameCodec {
  /// The codec of a MIME type (`video/VP8`, `audio/opus`, ...), case-insensitively. `None`
  /// for a format the frame API does not handle (including RTX, RED and FEC).
  pub fn from_mime_type(mime_type: &str) -> Option<Self> {
    let (kind, sub) = mime_type.split_once('/')?;
    let sub = sub.to_ascii_lowercase();
    match (kind.to_ascii_lowercase().as_str(), sub.as_str()) {
      ("audio", "opus") => Some(Self::Opus),
      ("video", "vp8") => Some(Self::Vp8),
      ("video", "vp9") => Some(Self::Vp9),
      ("video", "av1") => Some(Self::Av1),
      ("video", "h264") => Some(Self::H264),
      ("video", "h265") | ("video", "hevc") => Some(Self::H265),
      _ => None,
    }
  }

  /// The codec's MIME type, as the media engine registers it.
  pub fn mime_type(self) -> &'static str {
    match self {
      Self::Opus => "audio/opus",
      Self::Vp8 => "video/VP8",
      Self::Vp9 => "video/VP9",
      Self::Av1 => "video/AV1",
      Self::H264 => "video/H264",
      Self::H265 => "video/H265",
    }
  }

  /// The RTP clock rate: 48 000 Hz for Opus (RFC 7587 section 4.1, whatever rate the audio
  /// was sampled at), 90 000 Hz for every video format.
  pub fn clock_rate(self) -> u32 {
    match self {
      Self::Opus => 48_000,
      _ => 90_000,
    }
  }

  /// Whether this is a video format: frames predict from earlier ones, so a lost frame needs
  /// a key frame to recover from.
  pub fn is_video(self) -> bool {
    !matches!(self, Self::Opus)
  }

  /// `duration` on the codec's RTP clock, wrapping as RTP timestamps do: the value to add
  /// to [`EncodedFrame::timestamp`] from one frame to the next (3000 for a 30 fps video
  /// frame, 960 for a 20 ms Opus frame).
  pub fn ticks(self, duration: Duration) -> u32 {
    // Rounded to the nearest tick, not truncated: a frame interval such as 1 s / 30 is
    // 33_333_333 ns, which truncation turns into 2999 ticks at 90 kHz, one tick short on
    // every frame. The cast keeps the low 32 bits: RTP timestamps wrap modulo 2^32.
    let ticks = (duration.as_nanos() * u128::from(self.clock_rate())
      + 500_000_000)
      / 1_000_000_000;
    ticks as u32
  }
}

impl fmt::Display for FrameCodec {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.mime_type())
  }
}

/// What the encoder says about one frame, beyond its bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameInfo {
  /// The frame is a key frame: decodable without any earlier frame. A VP8, VP9 or AV1 key
  /// frame is also read from the bitstream where the payload format needs it; set this
  /// anyway (an end-to-end encrypted frame cannot be read).
  pub keyframe: bool,
  /// The frame's place in a scalable stream (spatial and temporal layer, what it depends
  /// on, its decode target indications): one frame of a picture of a
  /// [`ScalabilityPattern`](rtp::codec::svc::ScalabilityPattern), or the same description
  /// from the application's encoder. `None` for a single-layer stream.
  pub layer: Option<LayerFrame>,
  /// Audio: the frame is the first after a silence (Opus DTX, RFC 7587 section 3.1.3): its
  /// packet carries the marker bit (RFC 3551 section 4.1).
  pub starts_talkspurt: bool,
}

impl FrameInfo {
  /// The frame's spatial layer (0 without a layer).
  pub fn spatial_id(&self) -> u8 {
    self.layer.as_ref().map_or(0, |l| l.spatial_id)
  }

  /// The frame's temporal layer (0 without a layer).
  pub fn temporal_id(&self) -> u8 {
    self.layer.as_ref().map_or(0, |l| l.temporal_id)
  }

  /// Whether the frame is the last of its picture (always, without a layer): the RTP marker
  /// goes on its last packet (RFC 9628 section 4.1, AV1 RTP section 4.2).
  pub fn end_of_picture(&self) -> bool {
    self.layer.as_ref().is_none_or(|l| l.end_of_picture)
  }

  /// Whether the frame is a key frame, from [`keyframe`](Self::keyframe) or its layer.
  pub fn is_keyframe(&self) -> bool {
    self.keyframe || self.layer.as_ref().is_some_and(|l| l.key_frame)
  }
}

/// One encoded frame to send.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodedFrame {
  /// The bitstream: one Opus packet; one VP8 or VP9 frame; one AV1 temporal unit (or one
  /// spatial layer's frame of it) in low-overhead format; one H.264 / H.265 access unit in
  /// Annex B format.
  pub data: Bytes,
  /// The frame's media time on the codec's clock ([`FrameCodec::clock_rate`]), from any
  /// origin, wrapping: the packetizer adds its stream's random offset (RFC 3550 section 5.1).
  /// The frames of one picture (spatial layers, simulcast encodings) have the same value.
  pub timestamp: u32,
  /// What the encoder says about the frame.
  pub info: FrameInfo,
}

impl EncodedFrame {
  /// A frame of `data` at media time `timestamp`, not a key frame, single layer.
  pub fn new(data: impl Into<Bytes>, timestamp: u32) -> Self {
    Self {
      data: data.into(),
      timestamp,
      info: FrameInfo::default(),
    }
  }

  /// Marks the frame a key frame, or not.
  pub fn with_keyframe(mut self, keyframe: bool) -> Self {
    self.info.keyframe = keyframe;
    self
  }

  /// Places the frame in a scalable stream ([`FrameInfo::layer`]).
  pub fn with_layer(mut self, layer: LayerFrame) -> Self {
    self.info.layer = Some(layer);
    self
  }

  /// Marks an audio frame the first after a silence ([`FrameInfo::starts_talkspurt`]).
  pub fn with_talkspurt_start(mut self, starts_talkspurt: bool) -> Self {
    self.info.starts_talkspurt = starts_talkspurt;
    self
  }
}

/// One complete frame from [`FrameAssembler`], in decode order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceivedFrame {
  /// The codec.
  pub codec: FrameCodec,
  /// The bitstream a decoder takes: the payload descriptors removed; Annex B (4-byte start
  /// codes) for H.264 and H.265, OBUs with size fields for AV1.
  pub data: Bytes,
  /// The SSRC of its packets.
  pub ssrc: u32,
  /// The payload type of its packets.
  pub payload_type: u8,
  /// The RTP timestamp.
  pub rtp_timestamp: u32,
  /// The sequence numbers of its first and last packet.
  pub sequence_numbers: (u16, u16),
  /// How many packets it came in.
  pub packets: usize,
  /// When its last packet arrived.
  pub arrival: Instant,
  /// The payload says the frame is a key frame (or the first frame of a coded video
  /// sequence, AV1's `N` bit).
  pub keyframe: bool,
  /// The spatial layer (VP9 descriptor or Dependency Descriptor; 0 otherwise).
  pub spatial_id: u8,
  /// The temporal layer (VP8 / VP9 descriptor or Dependency Descriptor; 0 otherwise).
  pub temporal_id: u8,
  /// The marker bit of its last packet: the last frame of its picture.
  pub end_of_picture: bool,
  /// The Dependency Descriptor of its first packet, read with the stream's structure, when
  /// the assembler was given the extension's id and the packet carried one.
  pub dependency_descriptor: Option<DependencyDescriptor>,
  /// Packets were given up between the previous frame delivered and this one: an audio
  /// decoder conceals the gap (packet loss concealment); a video frame delivered after a
  /// gap is always a key frame (or the gap broke nothing a frame needs).
  pub follows_loss: bool,
}
