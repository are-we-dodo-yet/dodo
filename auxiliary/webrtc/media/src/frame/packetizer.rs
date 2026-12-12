//! Frames to RTP packets for one RTP stream.

use rtp::codec::av1::Av1Payloader;
use rtp::codec::dependency_descriptor::DependencyDescriptorWriter;
use rtp::codec::h264::H264Payloader;
use rtp::codec::h265::HevcPayloader;
use rtp::codec::opus::OpusPayloader;
use rtp::codec::svc::LayerFrame;
use rtp::codec::svc::ScalabilityMode;
use rtp::codec::svc::ScalabilityPattern;
use rtp::codec::vp8::Vp8FrameInfo;
use rtp::codec::vp8::Vp8Payloader;
use rtp::codec::vp9::Vp9FrameInfo;
use rtp::codec::vp9::Vp9Payloader;
use rtp::header::Header;
use rtp::packet::Packet;
use rtp::packetizer::MarkerRule;
use rtp::packetizer::Payloader;
use rtp::packetizer::RTP_FIXED_HEADER_SIZE;
use shared::error::Error;
use shared::error::Result;

use super::EncodedFrame;
use super::FrameCodec;

/// How one RTP stream is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PacketizerConfig {
  /// The stream's SSRC.
  pub ssrc: u32,
  /// The negotiated payload type.
  pub payload_type: u8,
  /// The largest RTP packet to make, the 12-byte header and the packetizer's own header
  /// extension (the Dependency Descriptor) included. Leave room for what the transport adds
  /// (`RTCRtpSender::max_packet_expansion`, SRTP's tag).
  pub mtu: usize,
  /// The first sequence number (RFC 3550 section 5.1: random).
  pub first_sequence_number: u16,
  /// Added to every frame's [`EncodedFrame::timestamp`] (RFC 3550 section 5.1: random).
  pub timestamp_offset: u32,
  /// The negotiated id of the Dependency Descriptor header extension
  /// (`rtp::codec::dependency_descriptor::DEPENDENCY_DESCRIPTOR_URI`), when it was
  /// negotiated: the packetizer writes it on AV1 streams and on streams with a scalability
  /// mode.
  pub dependency_descriptor_id: Option<u8>,
  /// The first Dependency Descriptor frame number ("MAY start on a random number").
  pub first_frame_number: u16,
  /// VP8: cut frames without regard to their partitions (libwebrtc's form; the default puts
  /// each partition's start at a packet start, RFC 7741 section 3).
  pub vp8_ignore_partitions: bool,
}

impl PacketizerConfig {
  /// A stream `ssrc` of payload type `payload_type`, with a 1200-byte MTU, starting at
  /// sequence number and timestamp offset 0 (set them to random values), without the
  /// Dependency Descriptor.
  pub fn new(ssrc: u32, payload_type: u8) -> Self {
    Self {
      ssrc,
      payload_type,
      mtu: 1200,
      first_sequence_number: 0,
      timestamp_offset: 0,
      dependency_descriptor_id: None,
      first_frame_number: 0,
      vp8_ignore_partitions: false,
    }
  }

  /// The MTU ([`mtu`](Self::mtu)).
  pub fn with_mtu(mut self, mtu: usize) -> Self {
    self.mtu = mtu;
    self
  }

  /// Where the sequence numbers and timestamps start.
  pub fn with_start(
    mut self,
    first_sequence_number: u16,
    timestamp_offset: u32,
  ) -> Self {
    self.first_sequence_number = first_sequence_number;
    self.timestamp_offset = timestamp_offset;
    self
  }

  /// The Dependency Descriptor's extension id and first frame number.
  pub fn with_dependency_descriptor(
    mut self,
    id: u8,
    first_frame_number: u16,
  ) -> Self {
    self.dependency_descriptor_id = Some(id);
    self.first_frame_number = first_frame_number;
    self
  }

  /// VP8 packetization without regard to partitions
  /// ([`vp8_ignore_partitions`](Self::vp8_ignore_partitions)).
  pub fn with_vp8_ignore_partitions(mut self, ignore: bool) -> Self {
    self.vp8_ignore_partitions = ignore;
    self
  }
}

/// The payloader, concrete where the frame API passes layer information to it.
enum FramePayloader {
  Vp8(Vp8Payloader),
  Vp9(Box<Vp9Payloader>),
  Av1(Av1Payloader),
  Other(Box<dyn Payloader>),
}

impl std::fmt::Debug for FramePayloader {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Vp8(_) => f.write_str("Vp8"),
      Self::Vp9(_) => f.write_str("Vp9"),
      Self::Av1(_) => f.write_str("Av1"),
      Self::Other(p) => write!(f, "{p:?}"),
    }
  }
}

/// Packetizes the frames of one RTP stream (one SSRC).
///
/// ```
/// use rtci_media::frame::{EncodedFrame, FrameCodec, FramePacketizer, PacketizerConfig};
///
/// let mut packetizer = FramePacketizer::new(
///     FrameCodec::Vp8,
///     PacketizerConfig::new(0x1234_5678, 96).with_start(4711, 90_000),
/// );
/// // A VP8 key frame (frame tag with P = 0) of 3000 bytes, the first of the stream.
/// let mut data = vec![0u8; 3000];
/// data[0] = 0x10;
/// let packets = packetizer
///     .packetize(&EncodedFrame::new(data, 0).with_keyframe(true))
///     .unwrap();
/// assert_eq!(packets.len(), 3);
/// assert!(packets.last().unwrap().header.marker);
/// assert_eq!(packets[0].header.timestamp, 90_000);
/// ```
#[derive(Debug)]
pub struct FramePacketizer {
  codec: FrameCodec,
  config: PacketizerConfig,
  payloader: FramePayloader,
  next_sequence_number: u16,
  mode: Option<ScalabilityMode>,
  /// The Dependency Descriptor writer, when the stream writes the extension.
  descriptors: Option<DependencyDescriptorWriter>,
  /// Single-layer streams that write the Dependency Descriptor: the frames' L1T1 layer.
  single_layer: Option<ScalabilityPattern>,
  frames: u64,
}

impl FramePacketizer {
  /// A packetizer for `codec` with the payloader the payload format's RFC describes (H.264
  /// in packetization mode 1, non-interleaved). For a payloader configured from the
  /// negotiation (H.264's `packetization-mode`, H.265's `sprop-max-don-diff`) use
  /// [`with_payloader`](Self::with_payloader).
  pub fn new(codec: FrameCodec, config: PacketizerConfig) -> Self {
    let payloader = match codec {
      FrameCodec::Vp8 => {
        let mut vp8 = Vp8Payloader::default();
        vp8.enable_picture_id = true;
        vp8.ignore_partitions = config.vp8_ignore_partitions;
        FramePayloader::Vp8(vp8)
      }
      FrameCodec::Vp9 => FramePayloader::Vp9(Box::default()),
      FrameCodec::Av1 => FramePayloader::Av1(Av1Payloader::default()),
      FrameCodec::H264 => FramePayloader::Other(Box::new(
        H264Payloader::try_with_packetization_mode(1).unwrap_or_default(),
      )),
      FrameCodec::H265 => {
        FramePayloader::Other(Box::<HevcPayloader>::default())
      }
      FrameCodec::Opus => FramePayloader::Other(Box::new(OpusPayloader)),
    };
    Self::with(codec, config, payloader)
  }

  /// A packetizer for `codec` with the application's (or the media engine's) payloader for
  /// H.264, H.265 and Opus. VP8, VP9 and AV1 always use the payloaders of [`new`](Self::new),
  /// which take the frames' layer information; `payloader` is ignored for them.
  pub fn with_payloader(
    codec: FrameCodec,
    payloader: Box<dyn Payloader>,
    config: PacketizerConfig,
  ) -> Self {
    match codec {
      FrameCodec::Vp8 | FrameCodec::Vp9 | FrameCodec::Av1 => {
        Self::new(codec, config)
      }
      _ => Self::with(codec, config, FramePayloader::Other(payloader)),
    }
  }

  fn with(
    codec: FrameCodec,
    config: PacketizerConfig,
    payloader: FramePayloader,
  ) -> Self {
    let mut packetizer = Self {
      codec,
      next_sequence_number: config.first_sequence_number,
      config,
      payloader,
      mode: None,
      descriptors: None,
      single_layer: None,
      frames: 0,
    };
    if packetizer.codec == FrameCodec::Av1 {
      // AV1 streams carry the descriptor whenever it is negotiated (what libwebrtc sends;
      // a single-layer one with the L1T1 structure).
      let _ = packetizer.set_scalability_mode(None, None);
    }
    packetizer
  }

  /// The codec.
  pub fn codec(&self) -> FrameCodec {
    self.codec
  }

  /// The stream's SSRC.
  pub fn ssrc(&self) -> u32 {
    self.config.ssrc
  }

  /// The configuration.
  pub fn config(&self) -> &PacketizerConfig {
    &self.config
  }

  /// The sequence number the next packet gets.
  pub fn next_sequence_number(&self) -> u16 {
    self.next_sequence_number
  }

  /// Frames packetized so far.
  pub fn frames(&self) -> u64 {
    self.frames
  }

  /// The scalability mode in force (`None`: a single layer).
  pub fn scalability_mode(&self) -> Option<ScalabilityMode> {
    self.mode
  }

  /// Sets the stream's scalability mode (W3C webrtc-svc `scalabilityMode`), or `None` for a
  /// single layer. From the next key frame on the stream describes its layers:
  ///
  /// * VP8 (temporal layers only): `TID` and `Y` in the payload descriptor (RFC 7741
  ///   section 4.2);
  /// * VP9: the layer indices and, on key pictures, the scalability structure in flexible
  ///   mode (RFC 9628 sections 4.2, 4.2.1);
  /// * every codec, when the Dependency Descriptor's id is configured: the descriptor, its
  ///   structure on the first packet of each key frame (AV1 RTP specification appendix A).
  ///
  /// `resolution` is the highest spatial layer's size, which the structures then carry. Each
  /// frame given to [`packetize`](Self::packetize) afterwards needs its
  /// [`FrameInfo::layer`](super::FrameInfo::layer) when the mode has more than one layer.
  ///
  /// # Errors
  ///
  /// A mode the codec cannot carry (webrtc-svc section 5: VP8 has no spatial layers, H.264
  /// and H.265 none here), or a resolution that does not fit the structures.
  pub fn set_scalability_mode(
    &mut self,
    mode: Option<ScalabilityMode>,
    resolution: Option<(u32, u32)>,
  ) -> Result<()> {
    if let Some(mode) = mode
      && !mode.supported_by(self.codec.mime_type())
    {
      return Err(Error::Other(format!(
        "{} cannot carry scalability mode {mode}",
        self.codec
      )));
    }
    let effective = mode.unwrap_or(ScalabilityMode::L1T1);
    if let FramePayloader::Vp9(payloader) = &mut self.payloader {
      let layered = mode.is_some_and(|m| !m.is_single_layer());
      if layered {
        payloader.flexible_mode = true;
        payloader.set_scalability_structure(Some(
          ScalabilityPattern::vp9_scalability_structure(
            effective, resolution, true,
          )?,
        ))?;
      } else {
        payloader.set_scalability_structure(None)?;
      }
    }
    let wants_descriptor = mode.is_some() || self.codec == FrameCodec::Av1;
    self.descriptors =
      match (self.config.dependency_descriptor_id, wants_descriptor) {
        (Some(_), true) => {
          let next = self
            .descriptors
            .as_ref()
            .map_or(self.config.first_frame_number, |w| w.next_frame_number());
          Some(DependencyDescriptorWriter::new(
            ScalabilityPattern::dependency_structure(effective, resolution),
            next,
          )?)
        }
        _ => None,
      };
    self.single_layer = (self.descriptors.is_some()
      && effective.is_single_layer())
    .then(|| ScalabilityPattern::new(effective));
    self.mode = mode;
    Ok(())
  }

  /// The RTP packets of `frame`, in order: payload descriptors, sequence numbers, the
  /// timestamp (`frame.timestamp` plus the stream's offset), the marker bit (video: the last
  /// packet of the picture's last frame; Opus: the first packet of a talkspurt) and the
  /// Dependency Descriptor when the stream writes it.
  ///
  /// # Errors
  ///
  /// A frame the payload format refuses (malformed for the codec, an MTU too small), a
  /// layered stream's frame without its layer, or a layer the Dependency Descriptor's
  /// structure has no template for. No sequence number is used up by a refused frame; a
  /// Dependency Descriptor frame number may be (the receiver sees a frame it never gets,
  /// which the descriptor's chains tell it it can do without, or a key frame resolves).
  pub fn packetize(&mut self, frame: &EncodedFrame) -> Result<Vec<Packet>> {
    let info = &frame.info;
    let layered = self.mode.is_some_and(|m| !m.is_single_layer());
    if layered && info.layer.is_none() {
      return Err(Error::Other(format!(
        "a frame of a {} stream needs its layer (FrameInfo::layer)",
        self.mode.map(|m| m.to_string()).unwrap_or_default()
      )));
    }
    // The frame's layer: the application's, or for a single-layer stream that writes the
    // descriptor the next frame of L1T1 (an encoder's key frame starts a sequence).
    let layer: Option<LayerFrame> = match (&info.layer, &mut self.single_layer)
    {
      (Some(layer), _) => Some(layer.clone()),
      (None, Some(pattern)) => pattern.next_picture(info.is_keyframe()).pop(),
      (None, None) => None,
    };
    let keyframe = info.is_keyframe();

    // The descriptor first: its size comes off the payload's room. A key frame's first
    // packet carries the structure, the largest element.
    let descriptor = match (&mut self.descriptors, &layer) {
      (Some(writer), Some(layer)) => {
        let starts = layer.starts_coded_video_sequence()
          || (keyframe && layer.spatial_id == 0 && !layered);
        Some(writer.next_frame(&layer.dependencies(), starts)?)
      }
      _ => None,
    };
    let extension_room = match &descriptor {
      Some(d) => {
        let largest = d.packet(true, true)?.len();
        // RFC 8285 two-byte form: 4 octets of extension header, 2 per element, padded
        // to 32 bits. The engine's own elements are in the caller's MTU budget.
        (4 + 2 + largest).div_ceil(4) * 4
      }
      None => 0,
    };
    let payload_mtu = self
      .config
      .mtu
      .checked_sub(RTP_FIXED_HEADER_SIZE + extension_room)
      .filter(|&m| m > 0)
      .ok_or_else(|| {
        Error::Other(format!(
          "an MTU of {} leaves no room for a payload",
          self.config.mtu
        ))
      })?;

    let (payloads, marker_rule) = match &mut self.payloader {
      FramePayloader::Vp8(payloader) => {
        let vp8 = match (&layer, self.mode) {
          (Some(layer), Some(mode)) => layer.vp8_info(mode),
          _ => Vp8FrameInfo::default(),
        };
        (
          payloader.payload_frame(payload_mtu, &frame.data, &vp8)?,
          MarkerRule::LastPacketOfFrame,
        )
      }
      FramePayloader::Vp9(payloader) => {
        let vp9 = match &layer {
          Some(layer) if self.mode.is_some() => layer.vp9_info(),
          _ => Vp9FrameInfo {
            key_frame: Some(keyframe),
            inter_picture_predicted: Some(!keyframe),
            reference_diffs: if keyframe { vec![] } else { vec![1] },
            ..Default::default()
          },
        };
        (
          payloader.payload_layer_frame(payload_mtu, &frame.data, &vp9)?,
          MarkerRule::LastPacketOfFrame,
        )
      }
      FramePayloader::Av1(payloader) => (
        payloader.payload(payload_mtu, &frame.data)?,
        MarkerRule::LastPacketOfFrame,
      ),
      FramePayloader::Other(payloader) => (
        payloader.payload(payload_mtu, &frame.data)?,
        payloader.marker_rule(),
      ),
    };
    let durations: Vec<Option<u32>> = match &self.payloader {
      FramePayloader::Other(p) => {
        payloads.iter().map(|b| p.payload_duration(b)).collect()
      }
      _ => vec![None; payloads.len()],
    };

    let end_of_picture = layer.as_ref().is_none_or(|l| l.end_of_picture);
    let count = payloads.len();
    let mut timestamp =
      self.config.timestamp_offset.wrapping_add(frame.timestamp);
    let mut packets = Vec::with_capacity(count);
    for (i, (payload, duration)) in
      payloads.into_iter().zip(durations).enumerate()
    {
      let marker = match marker_rule {
        MarkerRule::LastPacketOfFrame => end_of_picture && i + 1 == count,
        MarkerRule::FirstPacketOfTalkspurt => info.starts_talkspurt && i == 0,
        _ => false,
      };
      let mut header = Header {
        version: 2,
        marker,
        payload_type: self.config.payload_type,
        sequence_number: self.next_sequence_number,
        timestamp,
        ssrc: self.config.ssrc,
        ..Default::default()
      };
      if let (Some(d), Some(id)) =
        (&descriptor, self.config.dependency_descriptor_id)
      {
        header
          .set_extension_upgrading(id, d.packet(i == 0, i + 1 == count)?)?;
      }
      self.next_sequence_number = self.next_sequence_number.wrapping_add(1);
      if let Some(duration) = duration {
        timestamp = timestamp.wrapping_add(duration);
      }
      packets.push(Packet { header, payload });
    }
    self.frames += 1;
    Ok(packets)
  }

  /// Signals a new set of active decode targets (bit `i` for decode target `i`, in the
  /// order of [`ScalabilityPattern::decode_target_layers`]) in the Dependency Descriptor
  /// from the next packet on: the layers a receiver or forwarder should no longer expect,
  /// when the encoder stops producing them (AV1 RTP specification A.8.3).
  ///
  /// # Errors
  ///
  /// No descriptor is written on this stream, or the mask names decode targets the
  /// structure does not have.
  pub fn set_active_decode_targets(
    &mut self,
    active_decode_targets: u32,
  ) -> Result<()> {
    match &mut self.descriptors {
      Some(writer) => writer.set_active_decode_targets(active_decode_targets),
      None => Err(Error::Other(
        "this stream writes no Dependency Descriptor".to_owned(),
      )),
    }
  }
}
