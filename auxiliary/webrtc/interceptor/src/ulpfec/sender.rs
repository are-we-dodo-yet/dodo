//! Send-side ULPFEC: protects outgoing media, in RED or as a stream of its own.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use sansio::Protocol;
use shared::error::Error;
use shared::marshal::MarshalSize;

use super::encoder::ProtectionLevel;
use super::encoder::RTP_FIXED_HEADER;
use super::encoder::UlpfecEncoder;
use super::encoder::UlpfecStreamPacketizer;
use super::encoder::wire_image;
use super::header::LONG_MASK_BITS;
use super::red;
use crate::Attribute;
use crate::AttributedPacket;
use crate::FecSent;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::cc::fec_rate::FecRate;
use crate::cc::probe::FEC_PROBE_FILLER_ANNOUNCE_INTERVAL;
use crate::cc::probe::FEC_PROBE_MAX_REPAIR_PACKETS;
use crate::cc::probe::FEC_PROBE_SOURCE_PACKETS;
use crate::stream_info::StreamInfo;
use crate::wire_image::WireImageTap;
use crate::wire_image::WireImages;
use crate::wire_image::wire_image_tap;

/// Media packets gathered before FEC is produced for them.
pub const ULPFEC_DEFAULT_NUM_MEDIA_PACKETS: usize = 5;

/// FEC packets produced per block of media.
pub const ULPFEC_DEFAULT_NUM_FEC_PACKETS: usize = 1;

/// The most FEC packets held back for the end of a frame
/// ([`UlpfecSendBuilder::with_fec_after_frame`]). A stream that never sets the marker bit, or a
/// frame of more packets than this many FEC packets protect, gets them where the count is
/// reached.
pub const ULPFEC_MAX_HELD_FEC_PACKETS: usize = 128;

/// Where FEC data goes in a RED stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedPlacement {
  /// A RED packet of its own, whose only block has the FEC payload type. It takes the next
  /// sequence number of the media stream. What libwebrtc sends and the only form it reads
  /// (its receiver drops a RED packet with more than one block): the setting for a browser
  /// peer. RFC 5109 14.2 does not allow it: "the FEC MUST NOT be sent by itself for this
  /// stream". Such packets follow the last packet of a frame, never lie inside one
  /// ([`UlpfecSendBuilder::with_fec_after_frame`]).
  OwnPacket,
  /// A redundant block in the next media packet, ahead of its primary block: the carriage of
  /// RFC 5109 14.2 ("the FEC data ... is sent in the same packets as the protected payload")
  /// and 10.3, and the default. FEC is never sent by itself and the media stream's sequence
  /// numbers are untouched. A redundant block holds at most 1023 octets (RFC 2198 section 3),
  /// so FEC data longer than that (protection of full-size video packets) cannot be carried
  /// this way and still goes in a packet of its own.
  #[default]
  WithNextMedia,
}

/// Which streams an interceptor protects.
pub(crate) type StreamFilter = Arc<dyn Fn(&StreamInfo) -> bool + Send + Sync>;

/// The default choice: video streams, the only kind `ulpfec` is negotiated for in WebRTC.
pub(crate) fn video_streams() -> StreamFilter {
  Arc::new(|info: &StreamInfo| {
    info
      .mime_type
      .get(..6)
      .is_some_and(|kind| kind.eq_ignore_ascii_case("video/"))
  })
}

/// How the FEC travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carriage {
  Red {
    red_payload_type: u8,
    fec_payload_type: u8,
  },
  Stream,
}

/// Builder for [`UlpfecSendInterceptor`].
///
/// # Example
///
/// ```
/// use rtci_interceptor::{Registry, Slot, UlpfecSendBuilder};
///
/// // `a=rtpmap:116 red/90000`, `a=rtpmap:117 ulpfec/90000`
/// let chain = Registry::new()
///     .with(Slot::FecEncoder, UlpfecSendBuilder::red(116, 117).build())
///     .build();
/// ```
pub struct UlpfecSendBuilder {
  carriage: Carriage,
  placement: RedPlacement,
  num_media_packets: usize,
  num_fec_packets: usize,
  adaptive_rate: bool,
  level_lengths: Vec<u16>,
  one_level_only: bool,
  flush_on_marker: bool,
  fec_after_frame: bool,
  initial_fec_sequence_number: Option<u16>,
  filter: StreamFilter,
  zero_mutable_extensions: bool,
  latency_budget: Option<std::time::Duration>,
  base_layer_only: bool,
  source_rate_first: bool,
  probe_fill: bool,
}

impl UlpfecSendBuilder {
  fn new(carriage: Carriage) -> Self {
    Self {
      carriage,
      placement: RedPlacement::default(),
      num_media_packets: ULPFEC_DEFAULT_NUM_MEDIA_PACKETS,
      num_fec_packets: ULPFEC_DEFAULT_NUM_FEC_PACKETS,
      adaptive_rate: true,
      level_lengths: Vec::new(),
      one_level_only: false,
      flush_on_marker: false,
      fec_after_frame: true,
      initial_fec_sequence_number: None,
      filter: video_streams(),
      zero_mutable_extensions: false,
      latency_budget: Some(crate::FEC_DEFAULT_LATENCY_BUDGET),
      base_layer_only: true,
      source_rate_first: true,
      probe_fill: true,
    }
  }

  /// Whether bandwidth probe clusters are filled with FEC (RFC 8854 section 8: "when probing
  /// bandwidth, i.e., speculatively sending extra data to determine if additional link
  /// capacity exists, FEC data SHOULD be used as the additional data"; the default). When a
  /// cluster is asked for (the pacer's [`ProbeFill`](crate::ProbeFill) says how much the
  /// media it holds leaves to fill; without a pacer, the whole cluster), the encoder sends up
  /// to that much in FEC packets over the newest media packets that left (at most 16, within
  /// one mask; at most one FEC packet each) of the stream that sent last, and the NACK
  /// responder pads only what they leave unfilled. These FEC packets are not taken out of the
  /// target the application encodes at: a cluster is sent above it.
  ///
  /// Where the FEC can go: on a separate FEC stream of the media's RTP session
  /// ([`Self::stream`], the stream's repair flow) always; never in a FEC session of its own
  /// ([`StreamInfo::fec_session`]: another transport, whose path a cluster of the media's
  /// session does not measure); in RED with
  /// [`RedPlacement::OwnPacket`] as RED packets of their own that take the media stream's next
  /// sequence numbers, so only between frames (the last packet written had the marker bit)
  /// and when every media packet written has left (none of their FEC is still to take a
  /// number); in RED with [`RedPlacement::WithNextMedia`] never (RFC 5109 section 14.2: "the
  /// FEC MUST NOT be sent by itself for this stream", and a probe has no media to ride with).
  /// Where it cannot, the cluster is padded as before. Off, the NACK responder pads every
  /// cluster on the RTX stream, as libwebrtc does (the `Chrome` profile's
  /// `DefaultInterceptorOptions::fec_probe_fill`).
  pub fn with_probe_fill(mut self, probe_fill: bool) -> Self {
    self.probe_fill = probe_fill;
    self
  }

  /// The application's latency budget (RFC 8854 section 8): while the round trip measured to
  /// the receiver is within it, a stream that can be repaired by RTX (`nack` and an RTX stream
  /// negotiated) gets no FEC.
  /// [`FEC_DEFAULT_LATENCY_BUDGET`](crate::FEC_DEFAULT_LATENCY_BUDGET) by default; `None`
  /// sends FEC by the loss whatever the round trip (proactive FEC).
  pub fn with_latency_budget(
    mut self,
    latency_budget: Option<std::time::Duration>,
  ) -> Self {
    self.latency_budget = latency_budget;
    self
  }

  /// Whether only base-layer frames of a layered codec are protected (RFC 8854 section 8;
  /// the default): a packet of a temporal layer above the base (VP8, VP9, H.265, AV1) is
  /// left out of the blocks (it still goes in RED where the stream is carried in RED).
  pub fn with_base_layer_only(mut self, base_layer_only: bool) -> Self {
    self.base_layer_only = base_layer_only;
    self
  }

  /// Protect each media packet with the values of its transport-wide sequence number,
  /// abs-send-time and toffset extensions zeroed, as libwebrtc's sender does (`false` by
  /// default; the `Chrome` profile's `DefaultInterceptorOptions::ulpfec_zero_mutable_extensions`).
  ///
  /// libwebrtc computes its FEC before it writes those values (`RtpSenderEgress::SendPacket`
  /// at a222406d: `AddPacketAndGenerateFec` comes before the `SetExtension<TransmissionOffset>`,
  /// `<AbsoluteSendTime>` and `<TransportSequenceNumber>` calls, "these modifications of the
  /// header below are happening after the FEC protection packets are calculated"; the packet
  /// reserved them as zeros), and its receiver zeroes them in its copy of each media packet
  /// before recovering (`UlpfecReceiver::ProcessReceivedFec`, `ZeroMutableExtensions`). With
  /// this on, a packet libwebrtc rebuilds from this engine's FEC is exactly the one its own
  /// FEC would rebuild: as sent, those values zero. Off (RFC 5109 section 8), the FEC covers
  /// the packet as it left, and those octets of a packet libwebrtc rebuilds are XOR noise.
  pub fn with_mutable_extensions_zeroed(mut self, zero: bool) -> Self {
    self.zero_mutable_extensions = zero;
    self
  }

  /// FEC as a redundant encoding (RFC 5109 14.2): every packet of a protected stream leaves as
  /// a RED packet of `red_payload_type`, and FEC data has `fec_payload_type`. Both come from
  /// the negotiated `a=rtpmap` lines (`red`, `ulpfec`).
  pub fn red(red_payload_type: u8, fec_payload_type: u8) -> Self {
    Self::new(Carriage::Red {
      red_payload_type: red_payload_type & 0x7F,
      fec_payload_type: fec_payload_type & 0x7F,
    })
  }

  /// FEC as a stream of its own (RFC 5109 14.1), on the repair SSRC and payload type of
  /// [`StreamInfo::ssrc_fec`] / [`StreamInfo::payload_type_fec`]. A stream without both is not
  /// protected. See [`UlpfecStreamPacketizer`] for why this is not the media SSRC.
  pub fn stream() -> Self {
    Self::new(Carriage::Stream)
  }

  /// Where FEC data goes in a RED stream. Ignored for a separate stream.
  pub fn with_red_placement(mut self, placement: RedPlacement) -> Self {
    self.placement = placement;
    self
  }

  /// How many media packets one block of FEC protects, 1 to 48 (the long mask's reach).
  pub fn with_num_media_packets(mut self, num_media_packets: usize) -> Self {
    self.num_media_packets = num_media_packets.clamp(1, LONG_MASK_BITS);
    self
  }

  /// How many FEC packets each block produces. The block's packets are dealt to them in turn,
  /// so `n` FEC packets recover a burst of up to `n` losses. Zero sends no FEC.
  pub fn with_num_fec_packets(mut self, num_fec_packets: usize) -> Self {
    self.num_fec_packets = num_fec_packets;
    self
  }

  /// Protection lengths of the levels, level 0 first, for uneven protection: level 0 covers the
  /// first `lengths[0]` octets after the fixed RTP header, level 1 the next `lengths[1]`, and
  /// so on; what lies beyond the last level is not protected.
  ///
  /// Empty, the default, is one level as long as the block's longest packet: full protection.
  pub fn with_level_lengths(mut self, lengths: impl Into<Vec<u16>>) -> Self {
    self.level_lengths = lengths.into();
    self
  }

  /// Use one level only, whatever [`with_level_lengths`](Self::with_level_lengths) says: for a
  /// stream whose `ulpfec` format carries `onelevelonly=1` (RFC 5109 13). See
  /// [`one_level_only_from_fmtp`](super::one_level_only_from_fmtp).
  pub fn with_one_level_only(mut self, one_level_only: bool) -> Self {
    self.one_level_only = one_level_only;
    self
  }

  /// Also close a block at a packet with the marker bit (the last packet of a video frame), so
  /// FEC never waits for the next frame.
  pub fn with_flush_on_marker(mut self, flush_on_marker: bool) -> Self {
    self.flush_on_marker = flush_on_marker;
    self
  }

  /// With [`RedPlacement::OwnPacket`]: whether the FEC packets of the blocks that close
  /// inside a frame wait for the frame's last packet (the one with the marker bit) and take
  /// the sequence numbers after it (`true`, the default), or each block's FEC packets follow
  /// the block's last packet wherever in the frame that is (`false`).
  ///
  /// A FEC packet of this placement takes a sequence number of the media stream. A receiver
  /// puts a frame together from consecutive sequence numbers, so a number inside a frame
  /// that is not media leaves the frame incomplete: libwebrtc's packet buffer finds a frame
  /// only over packets it holds without a gap, and a received FEC packet closes a gap between
  /// frames only (`modules/video_coding/packet_buffer.cc:168-174`, `InsertPadding`, and
  /// `FindFrames`, at a222406d). libwebrtc's sender therefore produces FEC only at a packet
  /// that completes a frame (`modules/rtp_rtcp/source/ulpfec_generator.cc:134` and
  /// `:157-159`: `complete_frame = packet.Marker()`, `if (complete_frame && ...)`
  /// `EncodeFec`), and its FEC packets follow that packet. RFC 5109 and RFC 2198 say nothing
  /// about where in a stream a FEC packet lies: only the order on the wire changes, each FEC
  /// packet protects the same media packets either way.
  ///
  /// At most [`ULPFEC_MAX_HELD_FEC_PACKETS`] FEC packets wait; they leave when that many
  /// have gathered, so a stream that never sets the marker bit is still protected. No
  /// effect on the other placements and carriages, whose FEC takes no sequence number of
  /// the media stream.
  pub fn with_fec_after_frame(mut self, fec_after_frame: bool) -> Self {
    self.fec_after_frame = fec_after_frame;
    self
  }

  /// The first sequence number of a separate FEC stream. Random when not set, as an RTP
  /// stream's is (RFC 3550 5.1); a test pins it.
  pub fn with_initial_fec_sequence_number(
    mut self,
    sequence_number: u16,
  ) -> Self {
    self.initial_fec_sequence_number = Some(sequence_number);
    self
  }

  /// Which bound local streams are protected. The default is every `video/` stream.
  pub fn with_stream_filter(
    mut self,
    filter: impl Fn(&StreamInfo) -> bool + Send + Sync + 'static,
  ) -> Self {
    self.filter = Arc::new(filter);
    self
  }

  /// Whether the amount of FEC follows the loss the receiver reports (the default), or
  /// stays as configured. See [`FecRate`](crate::FecRate): no repair under 0.5% loss, enough
  /// for twice the loss above it, at most half the block; the FEC sent is taken out of the
  /// target the application encodes at.
  pub fn with_adaptive_rate(mut self, adaptive: bool) -> Self {
    self.adaptive_rate = adaptive;
    self
  }

  /// Whether stronger FEC waits until the source rate has been reduced (RFC 8627 section 8:
  /// "stronger FEC protection MAY be applied only after the source rate has been reduced";
  /// the default). Once a congestion controller's target went by, the amount of FEC rises
  /// only when the source sent in the last second plus the FEC the higher amount adds fit
  /// within the target, and the target for the application is lowered by the FEC asked for
  /// so the source makes the room. See [`FecRate::with_source_rate_first`](crate::FecRate::with_source_rate_first).
  pub fn with_source_rate_first(mut self, source_rate_first: bool) -> Self {
    self.source_rate_first = source_rate_first;
    self
  }

  /// Build the interceptor.
  pub fn build(self) -> UlpfecSendInterceptor {
    let mut level_lengths = self.level_lengths;
    if self.one_level_only {
      level_lengths.truncate(1);
    }
    UlpfecSendInterceptor {
      carriage: self.carriage,
      placement: self.placement,
      num_media_packets: self.num_media_packets,
      num_fec_packets: self.num_fec_packets,
      rate: FecRate::new(
        self.num_media_packets as u32,
        self.num_fec_packets as u32,
        self.adaptive_rate,
      )
      .with_latency_budget(self.latency_budget)
      .with_source_rate_first(self.source_rate_first),
      base_layer_only: self.base_layer_only,
      probe_fill: self.probe_fill,
      level_lengths,
      flush_on_marker: self.flush_on_marker,
      fec_after_frame: self.fec_after_frame,
      initial_fec_sequence_number: self.initial_fec_sequence_number,
      filter: self.filter,
      zero_mutable_extensions: self.zero_mutable_extensions,
      streams: BTreeMap::new(),
      sequence_offsets: BTreeMap::new(),
      wire: None,
      read_queue: VecDeque::new(),
      write_queue: VecDeque::new(),
    }
  }
}

/// One protected media stream.
struct ProtectedStream {
  /// How this stream's FEC travels, with the negotiated payload types
  /// ([`UlpfecSendInterceptor::negotiated_carriage`]).
  carriage: Carriage,
  /// The packets of the block being gathered, as protected: sequence number and wire image.
  block: Vec<(u16, Bytes)>,
  /// RED, [`RedPlacement::WithNextMedia`]: FEC payloads waiting for the next media packet.
  pending: VecDeque<Bytes>,
  /// FEC payloads of the blocks that closed and have not been sent: with
  /// [`UlpfecSendBuilder::with_fec_after_frame`], until the frame's last packet.
  held: VecDeque<Bytes>,
  /// With a wire tap: the FEC packets of the blocks that closed at this slot since sequence
  /// numbers were last set aside for FEC.
  promised: usize,
  /// Separate stream: the FEC stream's packetizer.
  packetizer: Option<UlpfecStreamPacketizer>,
  /// The sequence number of the last packet sent on the media SSRC, media or FEC.
  last_wire_sequence: u16,
  /// With a wire tap: media packets that passed this slot and have not been seen leaving
  /// yet, oldest first.
  in_flight: VecDeque<InFlight>,
  /// With a wire tap: media packets that passed this slot since the last block was closed.
  passing: usize,
  /// One protection level only for this stream (RFC 5109 section 13: `onelevelonly=1` on
  /// the negotiated `ulpfec` format, or the builder's setting).
  one_level_only: bool,
  /// The ids of the extensions whose values are zeroed in what is protected
  /// ([`UlpfecSendBuilder::with_mutable_extensions_zeroed`]); empty when off.
  zeroed_extensions: Vec<u8>,
  /// Whether the stream can be repaired by RTX (`nack` and an RTX stream negotiated).
  retransmission: bool,
  /// The temporal layer of its packets.
  layers: crate::fec_layer::LayerReader,
  /// The newest base-layer media packets that left, as protected (sequence number on the
  /// wire, image), within one mask's reach: what the FEC of a probe cluster protects.
  recent: VecDeque<(u16, Bytes)>,
  /// When the newest of `recent` left.
  recent_at: Option<Instant>,
  /// Whether the last media packet written ended a frame (the marker bit): FEC that takes
  /// sequence numbers of the media stream may go now.
  between_frames: bool,
  /// The RTP timestamp of the last media packet written, which a FEC packet in RED carries.
  last_timestamp: u32,
  /// When the NACK responder was last told this encoder fills the stream's probe clusters.
  announced: Option<Instant>,
  /// Its FEC goes in a FEC session of its own ([`StreamInfo::fec_session`]): another
  /// transport, which a cluster of the media's session does not measure.
  own_session: bool,
}

/// The most media packets remembered between this slot and the wire tap. The pacer between the
/// two holds at most its queue limit; anything older than this was dropped on the way.
const MAX_IN_FLIGHT: usize = 4096;

/// A media packet on its way from this slot to the wire.
struct InFlight {
  /// Its sequence number on the wire.
  sequence_number: u16,
  /// Set on the packet that closes a block: how many FEC packets the block gets, as decided
  /// when the packet passed this slot.
  closes: Option<usize>,
  /// Set on the packet behind which the FEC of the blocks closed so far is sent.
  sends: Option<BlockEnd>,
  /// A packet of a temporal layer above the base, left out of the blocks.
  enhancement: bool,
}

/// What was decided about the FEC to send when the media packet it follows passed this slot.
struct BlockEnd {
  /// RED with [`RedPlacement::OwnPacket`]: the sequence numbers of the media stream set aside
  /// for the FEC packets.
  reserved: Vec<u16>,
  /// The RTP timestamp of the media packet the FEC follows, which the FEC packets carry.
  timestamp: u32,
}

/// With a wire tap: what a media packet that left (or never did) settles, in order.
enum WireStep {
  /// A block is complete: its packets as they left, and how many FEC packets it gets.
  Block(usize, Vec<(u16, Bytes)>),
  /// The FEC gathered so far is sent.
  Send(BlockEnd),
}

/// Produces ULPFEC (RFC 5109) for outgoing media.
///
/// # RED carriage
///
/// Each media packet of a protected stream is rewritten into a RED packet: the payload gains the
/// one-octet primary block header naming the media payload type, and the RTP payload type becomes
/// RED's. FEC is computed over the packets as they would be without RED (the *virtual* packets
/// of RFC 5109 14.2) and with the sequence numbers they have on the wire.
///
/// With [`RedPlacement::OwnPacket`] a FEC packet takes a sequence number of the media stream, so
/// every later media packet of the stream is sent with its sequence number moved up by the number
/// of FEC packets sent so far. Those sequence numbers follow the last packet of a frame
/// ([`UlpfecSendBuilder::with_fec_after_frame`]): the receiver finds no FEC packet between two
/// packets of a frame. The NACK responder sits wire-ward of this interceptor and buffers
/// what is on the wire, so a NACK, which names wire sequence numbers, is answered correctly. The
/// marker bit of the media packet is kept on the RED packet, as browsers do; RFC 2198 has no
/// field for it otherwise.
///
/// # Where it belongs
///
/// [`Slot::FecEncoder`](crate::Slot::FecEncoder): application-ward of the pacer and the
/// transport-wide numbering, so FEC is paced, numbered and recorded as the bytes on the wire it
/// is.
pub struct UlpfecSendInterceptor {
  carriage: Carriage,
  placement: RedPlacement,
  num_media_packets: usize,
  num_fec_packets: usize,
  /// The loss-driven amount of FEC.
  rate: FecRate,
  /// Only base-layer frames are protected.
  base_layer_only: bool,
  /// Probe clusters are filled with FEC ([`UlpfecSendBuilder::with_probe_fill`]).
  probe_fill: bool,
  level_lengths: Vec<u16>,
  flush_on_marker: bool,
  /// See [`UlpfecSendBuilder::with_fec_after_frame`].
  fec_after_frame: bool,
  initial_fec_sequence_number: Option<u16>,
  filter: StreamFilter,
  /// See [`UlpfecSendBuilder::with_mutable_extensions_zeroed`].
  zero_mutable_extensions: bool,
  /// Keyed by the media SSRC.
  streams: BTreeMap<u32, ProtectedStream>,
  /// FEC packets inserted so far into each media stream's sequence space. Kept apart from
  /// `streams` so a stream that is unbound and bound again continues where it was: going back
  /// would reuse sequence numbers already on the wire.
  sequence_offsets: BTreeMap<u32, u16>,
  /// Where the media packets are read from once [`wire_tap`](Self::wire_tap) was called: as
  /// they left, below everything that edits them.
  wire: Option<WireImages>,
  read_queue: VecDeque<TaggedPacket>,
  write_queue: VecDeque<TaggedPacket>,
}

impl UlpfecSendInterceptor {
  /// How the FEC of `info`'s stream travels: RFC 5109 section 14, "the multiplexing
  /// configuration ... MUST be indicated out of band", and section 14.2, "An rtpmap attribute
  /// MUST be used to indicate a dynamic payload type number for the FEC packets". So the
  /// stream's negotiated formats ([`StreamInfo::section_mime_types`]) decide, not only the
  /// builder:
  ///
  /// - RED: the section's `red` and `ulpfec` formats, the builder's payload types when the
  ///   section has them under those numbers, else the section's own; without a `red` and a
  ///   `ulpfec` format the stream is not protected as RED, and goes as a separate stream when
  ///   the description gives it a ULPFEC repair flow.
  /// - A separate stream: the repair flow of [`StreamInfo::ssrc_fec`] /
  ///   [`StreamInfo::payload_type_fec`] when its format is `ulpfec`; without one, RED when the
  ///   section negotiated `red` and `ulpfec`.
  ///
  /// - A separate RTP session ([`StreamInfo::fec_session`]): a separate stream, whatever
  ///   the builder and the media section's formats say.
  ///
  /// `None`: the stream is not protected. A binder that names no formats (an empty
  /// `section_mime_types`) gets the builder's carriage as it is.
  fn negotiated_carriage(&self, info: &StreamInfo) -> Option<Carriage> {
    negotiated_carriage(self.carriage, info)
  }
  /// The media SSRCs currently being protected.
  pub fn protected_streams(&self) -> impl Iterator<Item = u32> + '_ {
    self.streams.keys().copied()
  }

  /// The FEC payloads for a full block: `fec_packets` of them (no more than the block has
  /// packets), each protecting every `count`-th packet.
  fn encode_block(
    &self,
    block: &[(u16, Bytes)],
    one_level_only: bool,
    fec_packets: usize,
  ) -> Vec<Bytes> {
    let count = fec_packets.min(block.len());
    if count == 0 {
      return Vec::new();
    }
    let images: BTreeMap<u16, Bytes> = block.iter().cloned().collect();
    let encoder = UlpfecEncoder::new();
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
      let sequences: Vec<u16> = block
        .iter()
        .enumerate()
        .filter(|(position, _)| position % count == index)
        .map(|(_, (sequence, _))| *sequence)
        .collect();
      let levels: Vec<ProtectionLevel> = if self.level_lengths.is_empty() {
        let longest = sequences
          .iter()
          .map(|sequence| images[sequence].len() - RTP_FIXED_HEADER)
          .max()
          .unwrap_or(0);
        vec![ProtectionLevel::new(longest as u16, sequences)]
      } else {
        let levels = if one_level_only {
          &self.level_lengths[..1]
        } else {
          &self.level_lengths[..]
        };
        levels
          .iter()
          .map(|length| ProtectionLevel::new(*length, sequences.clone()))
          .collect()
      };
      // A block the encoder refuses (a gap in the sequence numbers wider than a mask)
      // goes unprotected rather than half-described.
      if let Ok(fec) = encoder.encode_images(&images, &levels) {
        out.push(fec.marshal());
      }
    }
    out
  }
}

impl UlpfecSendInterceptor {
  /// The tap this encoder reads the media packets from, to register at
  /// [`Slot::FecWireImage`](crate::Slot::FecWireImage).
  ///
  /// FEC protects the packets as they are sent (RFC 5109 section 8). This interceptor sits
  /// above the pacer, where a media packet is not final: the TWCC sender below writes the
  /// transport-wide sequence number into it, adding the header extension when the packet has
  /// none, and the receiver XORs what arrived. With the tap registered the work is split in
  /// two:
  ///
  /// - **here**, as a media packet passes: it gets its sequence number on the wire and its
  ///   RED wrapping, and when it closes a block the sequence numbers the block's FEC packets
  ///   will take are set aside (RED carriage with [`RedPlacement::OwnPacket`]), so later
  ///   media is numbered past them;
  /// - **at the tap**, as the packet leaves: its image goes into the block, and when the
  ///   block's last packet has left the FEC is computed over those images and sent, in the
  ///   sequence numbers set aside for it, on the FEC stream, or with the next media packet.
  ///
  /// A FEC packet therefore leaves after the block it protects has left, a few packets
  /// later than its sequence number says when a pacer holds the media in between. Every
  /// sequence number of the media stream is still used exactly once.
  ///
  /// Without a tap (this method never called) the encoder protects the packets as they pass
  /// this slot, which is the wire image only when nothing below edits them.
  pub fn wire_tap(&mut self) -> WireImageTap {
    let (tap, images) = wire_image_tap();
    for ssrc in self.streams.keys() {
      images.watch(*ssrc);
    }
    self.wire = Some(images);
    tap
  }

  /// With a wire tap: send a protected media packet on its way, numbered and wrapped, and
  /// note what its block's FEC will need. `msg` already has its wire sequence number.
  fn pass_to_the_wire(&mut self, mut msg: TaggedPacket) {
    let Packet::Rtp(rtp_packet) = &mut msg.message.packet else {
      crate::enqueue(&mut self.write_queue, msg);
      return;
    };
    let ssrc = rtp_packet.header.ssrc;
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      crate::enqueue(&mut self.write_queue, msg);
      return;
    };
    let sequence_number = rtp_packet.header.sequence_number;
    let timestamp = rtp_packet.header.timestamp;
    let marker = rtp_packet.header.marker;
    stream.last_wire_sequence = sequence_number;
    stream.between_frames = marker;
    stream.last_timestamp = timestamp;
    // RFC 8854 section 8: a packet of a temporal layer above the base is not protected.
    let enhancement =
      self.base_layer_only && stream.layers.is_enhancement(&rtp_packet.payload);

    // RED: the media packet becomes the primary block, behind any FEC waiting for a ride.
    if let Carriage::Red {
      red_payload_type,
      fec_payload_type,
    } = stream.carriage
    {
      let pending: Vec<Bytes> = stream.pending.drain(..).collect();
      let redundant: Vec<(u8, u16, &[u8])> = pending
        .iter()
        .map(|fec| (fec_payload_type, 0u16, &fec[..]))
        .collect();
      if let Ok(payload) = red::write(
        &redundant,
        rtp_packet.header.payload_type,
        &rtp_packet.payload,
      ) {
        rtp_packet.payload = payload;
        rtp_packet.header.payload_type = red_payload_type;
        if let Some(sent) = fec_riding_along(ssrc, &pending) {
          msg.message.add(sent);
        }
      }
    }

    if !enhancement {
      stream.passing += 1;
    }
    let own_packets = matches!(stream.carriage, Carriage::Red { .. })
      && self.placement == RedPlacement::OwnPacket;
    let closes = (stream.passing >= self.num_media_packets
      || (self.flush_on_marker && marker))
      .then(|| {
        let fec_packets = self.num_fec_packets.min(stream.passing);
        stream.passing = 0;
        fec_packets
      });
    stream.promised += closes.unwrap_or(0);
    // Where the FEC goes: behind the block's last packet, or, for FEC packets that take
    // sequence numbers of the media stream, behind the frame's last packet.
    let send_now = if own_packets && self.fec_after_frame {
      stream.promised > 0
        && (marker || stream.promised >= ULPFEC_MAX_HELD_FEC_PACKETS)
    } else {
      closes.is_some()
    };
    let sends = send_now.then(|| {
      let fec_packets = std::mem::take(&mut stream.promised);
      // The FEC packets take the next sequence numbers of the media stream, now, so the
      // media that follows is numbered past them.
      let reserved = if own_packets {
        let offset = self.sequence_offsets.entry(ssrc).or_insert(0);
        (0..fec_packets)
          .map(|_| {
            *offset = offset.wrapping_add(1);
            stream.last_wire_sequence =
              stream.last_wire_sequence.wrapping_add(1);
            stream.last_wire_sequence
          })
          .collect()
      } else {
        Vec::new()
      };
      BlockEnd {
        reserved,
        timestamp,
      }
    });
    if stream.in_flight.len() == MAX_IN_FLIGHT {
      stream.in_flight.pop_front();
    }
    stream.in_flight.push_back(InFlight {
      sequence_number,
      closes,
      sends,
      enhancement,
    });
    crate::enqueue(&mut self.write_queue, msg);
  }

  /// With a wire tap: take the media packets that left since the last call into their blocks,
  /// and send the FEC of every block whose last packet has left.
  fn protect_wire_images(&mut self) {
    let Some(images) = self.wire.as_ref().map(WireImages::take) else {
      return;
    };
    for image in images {
      let Packet::Rtp(rtp_packet) = &image.message.packet else {
        continue;
      };
      self.on_wire_image(image.now, image.transport, rtp_packet);
    }
  }

  /// One packet of a protected stream, as it left.
  fn on_wire_image(
    &mut self,
    now: Instant,
    transport: shared::TransportContext,
    rtp_packet: &rtp::Packet,
  ) {
    let ssrc = rtp_packet.header.ssrc;
    let sequence_number = rtp_packet.header.sequence_number;
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return;
    };
    // Only the media this interceptor sent on its way: a retransmission, a FEC packet of
    // its own, or a packet the application built as RED itself is not waited for.
    let Some(position) = stream
      .in_flight
      .iter()
      .position(|waiting| waiting.sequence_number == sequence_number)
    else {
      return;
    };
    // Whatever was sent before it and has not been seen never reached the wire (the pacer
    // refused it, a circuit breaker stopped the flow). A block one of those closed is
    // closed with what did leave, and the FEC that was to follow one of those is sent.
    let mut steps = Vec::new();
    for _ in 0..position {
      let Some(lost) = stream.in_flight.pop_front() else {
        break;
      };
      if let Some(fec_packets) = lost.closes {
        steps.push(WireStep::Block(
          fec_packets,
          std::mem::take(&mut stream.block),
        ));
      }
      if let Some(end) = lost.sends {
        steps.push(WireStep::Send(end));
      }
    }
    let Some(arrived) = stream.in_flight.pop_front() else {
      return;
    };

    // The packet FEC protects: in RED, the virtual packet of RFC 5109 section 14.2, which is
    // the packet on the wire without its block headers and redundant data, under the
    // primary's payload type. That is what the receiver rebuilds from what arrives.
    let zeroed;
    let rtp_packet = if stream.zeroed_extensions.is_empty() {
      rtp_packet
    } else {
      zeroed =
        super::with_extensions_zeroed(rtp_packet, &stream.zeroed_extensions);
      &zeroed
    };
    let protected = match stream.carriage {
      Carriage::Stream => wire_image(rtp_packet).ok(),
      Carriage::Red { .. } => {
        red::parse(&rtp_packet.payload)
          .ok()
          .and_then(|(_, primary)| {
            let mut header = rtp_packet.header.clone();
            header.payload_type = primary.payload_type;
            wire_image(&rtp::Packet {
              header,
              payload: Bytes::copy_from_slice(primary.data),
            })
            .ok()
          })
      }
    };
    if let Some(protected) = protected
      && !arrived.enhancement
    {
      if self.probe_fill {
        remember_for_probes(stream, now, sequence_number, protected.clone());
      }
      stream.block.push((sequence_number, protected));
    }
    if let Some(packetizer) = stream.packetizer.as_mut() {
      packetizer.on_media(rtp_packet.header.timestamp, now);
    }
    if let Some(fec_packets) = arrived.closes {
      steps.push(WireStep::Block(
        fec_packets,
        std::mem::take(&mut stream.block),
      ));
    }
    if let Some(end) = arrived.sends {
      steps.push(WireStep::Send(end));
    }

    for step in steps {
      match step {
        WireStep::Block(fec_packets, block) => {
          self.encode_wire_block(now, ssrc, fec_packets, &block);
        }
        WireStep::Send(end) => self.send_held_fec(now, transport, ssrc, end),
      }
    }
  }

  /// Compute the FEC of a block whose packets have left; it waits to be sent.
  fn encode_wire_block(
    &mut self,
    now: Instant,
    ssrc: u32,
    fec_packets: usize,
    block: &[(u16, Bytes)],
  ) {
    let one_level_only = self
      .streams
      .get(&ssrc)
      .is_some_and(|stream| stream.one_level_only);
    let fec_payloads = self.encode_block(block, one_level_only, fec_packets);
    for fec in &fec_payloads {
      self.rate.on_repair_sent(now, fec.len());
    }
    if let Some(stream) = self.streams.get_mut(&ssrc) {
      stream.held.extend(fec_payloads);
    }
  }

  /// Send the FEC of the blocks whose packets have left.
  fn send_held_fec(
    &mut self,
    now: Instant,
    transport: shared::TransportContext,
    ssrc: u32,
    end: BlockEnd,
  ) {
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return;
    };
    let mut fec_payloads = std::mem::take(&mut stream.held);
    // Each packet with the FEC octets it carries (none: an empty block in a reserved slot).
    let mut packets = Vec::new();
    match stream.carriage {
      Carriage::Stream => {
        for fec in fec_payloads {
          if let Some(packetizer) = stream.packetizer.as_mut()
            && let Ok(parsed) = super::header::UlpfecPacket::parse(&fec)
          {
            packets.push((packetizer.packetize(&parsed, now), fec.len()));
          }
        }
      }
      Carriage::Red {
        red_payload_type,
        fec_payload_type,
      } => {
        if self.placement == RedPlacement::WithNextMedia {
          stream.pending.extend(
            fec_payloads
              .into_iter()
              .filter(|fec| fec.len() <= red::MAX_REDUNDANT_BLOCK),
          );
          return;
        }
        // Every sequence number set aside is used, so the stream has no hole of this
        // interceptor's making: a slot the blocks gave no FEC for (packets of one never
        // left, or the encoder refused it) carries an empty FEC block.
        for sequence_number in end.reserved {
          let fec = fec_payloads.pop_front().unwrap_or_default();
          let Ok(payload) = red::write(&[], fec_payload_type, &fec) else {
            continue;
          };
          packets.push((
            rtp::Packet {
              header: rtp::header::Header {
                version: 2,
                marker: false,
                payload_type: red_payload_type,
                sequence_number,
                timestamp: end.timestamp,
                ssrc,
                ..Default::default()
              },
              payload,
            },
            fec.len(),
          ));
        }
      }
    }
    for (packet, fec_bytes) in packets {
      let mut message = AttributedPacket::new(Packet::Rtp(packet));
      if fec_bytes > 0 {
        message.add(FecSent::one(ssrc, fec_bytes));
      }
      self.write_queue.push_back(TaggedPacket {
        now,
        transport,
        message,
      });
    }
  }
}

/// Remembers a base-layer media packet that left (`sequence_number`, its protected `image`) for
/// the FEC of a probe cluster: the newest [`FEC_PROBE_SOURCE_PACKETS`] within one long mask.
fn remember_for_probes(
  stream: &mut ProtectedStream,
  now: Instant,
  sequence_number: u16,
  image: Bytes,
) {
  while let Some((first, _)) = stream.recent.front() {
    if stream.recent.len() >= FEC_PROBE_SOURCE_PACKETS
      || usize::from(sequence_number.wrapping_sub(*first)) >= LONG_MASK_BITS
    {
      stream.recent.pop_front();
    } else {
      break;
    }
  }
  stream.recent.push_back((sequence_number, image));
  stream.recent_at = Some(now);
}

impl UlpfecSendInterceptor {
  /// Whether the FEC of `stream` can fill a probe cluster: on a separate FEC stream of the
  /// media's RTP session, or in RED packets of its own; not as a redundant block of the next
  /// media packet (RFC 5109 section 14.2: "the FEC MUST NOT be sent by itself for this
  /// stream"), and not in a FEC session of its own (RFC 5109 section 14.1,
  /// [`StreamInfo::fec_session`]): that session has its own transport, and a cluster measures
  /// the path of the session that asked for it (RFC 8836 section 2).
  fn fills_probes(placement: RedPlacement, stream: &ProtectedStream) -> bool {
    match stream.carriage {
      Carriage::Stream => !stream.own_session,
      Carriage::Red { .. } => placement == RedPlacement::OwnPacket,
    }
  }

  /// Whether some protected stream's probe clusters can be filled with this encoder's FEC.
  fn fills_any_probe(&self) -> bool {
    self
      .streams
      .values()
      .any(|stream| Self::fills_probes(self.placement, stream))
  }

  /// Marks `msg`, a media packet of a stream whose clusters this encoder fills, with
  /// [`FecProbeFiller`](crate::cc::probe::FecProbeFiller) for the NACK responder: on the
  /// stream's first packet, then once a second.
  fn announce_probe_filler(&mut self, msg: &mut TaggedPacket) {
    let Packet::Rtp(rtp_packet) = &msg.message.packet else {
      return;
    };
    let ssrc = rtp_packet.header.ssrc;
    let placement = self.placement;
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return;
    };
    if !Self::fills_probes(placement, stream)
      || stream.announced.is_some_and(|at| {
        msg.now.saturating_duration_since(at)
          < FEC_PROBE_FILLER_ANNOUNCE_INTERVAL
      })
    {
      return;
    }
    stream.announced = Some(msg.now);
    msg.message.add(Attribute::Custom(Arc::new(
      crate::cc::probe::FecProbeFiller { ssrc },
    )));
  }

  /// Fills a probe cluster with `octets` of FEC (RFC 8854 section 8): FEC packets over the
  /// newest base-layer media packets that left of the stream that sent last, as many as the
  /// octets ask for (at most one per media packet). Not counted in the FEC bit rate taken out
  /// of the media target: a cluster is sent above the target.
  ///
  /// Returns the octets of the FEC packets made: none where the carriage cannot send FEC by
  /// itself now (see [`UlpfecSendBuilder::with_probe_fill`]), fewer than asked for when the
  /// packets held are few; the NACK responder pads the rest on the stream's RTX stream. A
  /// stream without RTX has nothing the responder could pad on: the encoder makes further
  /// FEC packets over the same packets until the cluster is filled (at most
  /// [`FEC_PROBE_MAX_REPAIR_PACKETS`]).
  ///
  /// `mark`: the cluster, when no pacer sends it: the FEC packets leave as one burst, marked
  /// [`ProbePacket`](crate::ProbePacket) here.
  fn fill_probe(
    &mut self,
    now: Instant,
    transport: shared::TransportContext,
    octets: usize,
    mark: Option<u32>,
  ) -> usize {
    if octets == 0 {
      return 0;
    }
    let Some((ssrc, sources, one_level_only, rtx)) = self
      .streams
      .iter()
      .filter(|(_, stream)| {
        Self::fills_probes(self.placement, stream) && !stream.recent.is_empty()
      })
      .max_by_key(|(_, stream)| stream.recent_at)
      .filter(|(_, stream)| match stream.carriage {
        Carriage::Stream => true,
        // FEC packets that take the media stream's next sequence numbers: between
        // frames, and with no media written still on its way (its FEC would take
        // numbers before these).
        Carriage::Red { .. } => {
          stream.between_frames
            && stream.in_flight.is_empty()
            && stream.held.is_empty()
            && stream.promised == 0
        }
      })
      .map(|(ssrc, stream)| {
        (
          *ssrc,
          stream.recent.iter().cloned().collect::<Vec<_>>(),
          stream.one_level_only,
          stream.retransmission,
        )
      })
    else {
      return 0;
    };
    // A FEC packet is about as large as the largest packet it protects, with the ULPFEC
    // headers (at most 18 octets) and the RED header in front.
    let fec_size = sources
      .iter()
      .map(|(_, image)| image.len())
      .max()
      .unwrap_or(0)
      + 19;
    let mut payloads = Vec::new();
    let mut planned = 0usize;
    loop {
      let wanted = octets.saturating_sub(planned).div_ceil(fec_size.max(1));
      let count = wanted
        .clamp(1, sources.len())
        .min(FEC_PROBE_MAX_REPAIR_PACKETS - payloads.len());
      let round = self.encode_block(&sources, one_level_only, count);
      if round.is_empty() {
        break;
      }
      planned += round.len() * fec_size;
      payloads.extend(round);
      // With an RTX stream the responder pads the rest; without, the encoder goes on.
      if rtx
        || planned >= octets
        || payloads.len() >= FEC_PROBE_MAX_REPAIR_PACKETS
      {
        break;
      }
    }
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return 0;
    };
    let mut filled = 0;
    for fec in payloads {
      let fec_bytes = fec.len();
      let packet = match stream.carriage {
        Carriage::Stream => {
          let (Some(packetizer), Ok(parsed)) = (
            stream.packetizer.as_mut(),
            super::header::UlpfecPacket::parse(&fec),
          ) else {
            continue;
          };
          packetizer.packetize(&parsed, now)
        }
        Carriage::Red {
          red_payload_type,
          fec_payload_type,
        } => {
          let Ok(payload) = red::write(&[], fec_payload_type, &fec) else {
            continue;
          };
          let offset = self.sequence_offsets.entry(ssrc).or_insert(0);
          *offset = offset.wrapping_add(1);
          stream.last_wire_sequence = stream.last_wire_sequence.wrapping_add(1);
          rtp::Packet {
            header: rtp::header::Header {
              version: 2,
              marker: false,
              payload_type: red_payload_type,
              sequence_number: stream.last_wire_sequence,
              timestamp: stream.last_timestamp,
              ssrc,
              ..Default::default()
            },
            payload,
          }
        }
      };
      filled += packet.marshal_size();
      let mut message = AttributedPacket::new(Packet::Rtp(packet))
        .with(FecSent::one(ssrc, fec_bytes));
      if let Some(cluster) = mark {
        message
          .add(Attribute::Custom(Arc::new(crate::ProbePacket { cluster })));
      }
      self.write_queue.push_back(TaggedPacket {
        now,
        transport,
        message,
      });
    }
    filled
  }
}

/// The carriage of `info`'s stream given the builder's (`builder`): see
/// [`UlpfecSendInterceptor::negotiated_carriage`]. The receive side reads a stream the same way,
/// so the payload types the section negotiated are the ones it looks for.
pub(super) fn negotiated_carriage(
  builder: Carriage,
  info: &StreamInfo,
) -> Option<Carriage> {
  // A FEC session of its own was negotiated for the stream (RFC 5109 section 14.1, an
  // m= section grouped with the media's): that is where its FEC goes.
  if info.fec_session.is_some() {
    return Some(Carriage::Stream);
  }
  if info.section_mime_types.is_empty() {
    return Some(builder);
  }
  let formats = |subtype: &str| -> Vec<u8> {
    info
      .section_mime_types
      .iter()
      .filter(|(_, mime_type)| {
        mime_type
          .rsplit_once('/')
          .is_some_and(|(_, sub)| sub.eq_ignore_ascii_case(subtype))
      })
      .map(|(payload_type, _)| *payload_type)
      .collect()
  };
  let red = |wanted: Option<(u8, u8)>| -> Option<Carriage> {
    let (reds, fecs) = (formats("red"), formats("ulpfec"));
    let pick = |found: &[u8], wanted: Option<u8>| {
      wanted
        .filter(|payload_type| found.contains(payload_type))
        .or_else(|| found.first().copied())
    };
    Some(Carriage::Red {
      red_payload_type: pick(&reds, wanted.map(|(red, _)| red))?,
      fec_payload_type: pick(&fecs, wanted.map(|(_, fec)| fec))?,
    })
  };
  let separate = (info.ssrc_fec.is_some()
    && info
      .payload_type_fec
      .is_some_and(|payload_type| formats("ulpfec").contains(&payload_type)))
  .then_some(Carriage::Stream);
  match builder {
    Carriage::Red {
      red_payload_type,
      fec_payload_type,
    } => red(Some((red_payload_type, fec_payload_type))).or(separate),
    Carriage::Stream => separate.or_else(|| red(None)),
  }
}

/// The [`FecSent`] mark for a media packet in RED that FEC blocks ride with, if any do.
fn fec_riding_along(media_ssrc: u32, blocks: &[Bytes]) -> Option<Attribute> {
  (!blocks.is_empty()).then(|| {
    Attribute::Custom(Arc::new(FecSent {
      media_ssrc,
      packets: blocks.len() as u32,
      bytes: blocks.iter().map(|block| block.len() as u64).sum(),
    }))
  })
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for UlpfecSendInterceptor {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
    let streams = &self.streams;
    self
      .rate
      .on_read(&mut msg, |ssrc| streams.contains_key(&ssrc));
    // A probe cluster (RFC 8854 section 8): what its media leaves to fill (the pacer's
    // `ProbeFill`; without a pacer, the whole cluster) is filled with FEC where this
    // stream's carriage lets FEC go alone, and what it cannot fill the NACK responder pads.
    if self.probe_fill
      && self.fills_any_probe()
      && let Some(request) =
        msg.message.custom::<crate::ProbeRequest>().copied()
    {
      let paced = msg
        .message
        .custom::<crate::ProbeFill>()
        .filter(|fill| fill.cluster == request.cluster)
        .map(|fill| fill.octets.min(request.octets));
      let fill = paced.unwrap_or(request.octets);
      let mark = paced.is_none().then_some(request.cluster);
      self.protect_wire_images();
      let filled = self.fill_probe(msg.now, msg.transport, fill, mark);
      // After the FEC packets, wire-ward: the NACK responder pads what they left.
      self.write_queue.push_back(
        crate::cc::probe::FecProbeFilled {
          cluster: request.cluster,
          octets: filled,
        }
        .into_packet(msg.now, msg.transport),
      );
    }
    crate::enqueue(&mut self.read_queue, msg);
    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    self.read_queue.pop_front()
  }

  fn handle_write(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
    // The source's rate, which stronger FEC waits on (RFC 8627 section 8).
    let streams = &self.streams;
    self.rate.on_write(&msg, |ssrc| streams.contains_key(&ssrc));
    // The NACK responder learns that this encoder fills the stream's probe clusters.
    if self.probe_fill {
      self.announce_probe_filler(&mut msg);
    }
    // FEC for what has left goes ahead of what is passing now.
    self.protect_wire_images();
    let Packet::Rtp(rtp_packet) = &mut msg.message.packet else {
      crate::enqueue(&mut self.write_queue, msg);
      return Ok(());
    };
    let ssrc = rtp_packet.header.ssrc;
    let Some(retransmission) =
      self.streams.get(&ssrc).map(|stream| stream.retransmission)
    else {
      crate::enqueue(&mut self.write_queue, msg);
      return Ok(());
    };
    // The amount of FEC for the blocks of this stream that close from here on (the loss
    // reported so far; none while retransmission is preferred, RFC 8854 section 8).
    self.num_fec_packets = self.rate.fec_packets_with(retransmission) as usize;
    let now = msg.now;
    let transport = msg.transport;

    // The sequence number this packet has on the wire.
    if let Some(offset) = self.sequence_offsets.get(&ssrc) {
      rtp_packet.header.sequence_number =
        rtp_packet.header.sequence_number.wrapping_add(*offset);
    }

    // A packet the application already built as RED, or as FEC, is not ours to protect.
    let foreign = match self.streams[&ssrc].carriage {
      Carriage::Red {
        red_payload_type,
        fec_payload_type,
      } => {
        rtp_packet.header.payload_type == red_payload_type
          || rtp_packet.header.payload_type == fec_payload_type
      }
      Carriage::Stream => false,
    };
    if foreign {
      if let Some(stream) = self.streams.get_mut(&ssrc) {
        stream.last_wire_sequence = rtp_packet.header.sequence_number;
      }
      crate::enqueue(&mut self.write_queue, msg);
      return Ok(());
    }
    if self.wire.is_some() {
      self.pass_to_the_wire(msg);
      return Ok(());
    }

    // A packet that cannot be protected (it does not serialise) still leaves.
    let Ok(image) = wire_image(rtp_packet) else {
      crate::enqueue(&mut self.write_queue, msg);
      return Ok(());
    };

    let sequence_number = rtp_packet.header.sequence_number;
    let timestamp = rtp_packet.header.timestamp;
    let marker = rtp_packet.header.marker;

    let Some(stream) = self.streams.get_mut(&ssrc) else {
      crate::enqueue(&mut self.write_queue, msg);
      return Ok(());
    };
    // RFC 8854 section 8: a packet of a temporal layer above the base is not protected.
    if !(self.base_layer_only
      && stream.layers.is_enhancement(&rtp_packet.payload))
    {
      if self.probe_fill {
        remember_for_probes(stream, now, sequence_number, image.clone());
      }
      stream.block.push((sequence_number, image));
    }
    stream.last_wire_sequence = sequence_number;
    stream.between_frames = marker;
    stream.last_timestamp = timestamp;
    if let Some(packetizer) = stream.packetizer.as_mut() {
      packetizer.on_media(timestamp, now);
    }

    // RED: the media packet becomes the primary block, behind any FEC waiting for a ride.
    if let Carriage::Red {
      red_payload_type,
      fec_payload_type,
    } = stream.carriage
    {
      let pending: Vec<Bytes> = stream.pending.drain(..).collect();
      let redundant: Vec<(u8, u16, &[u8])> = pending
        .iter()
        .map(|fec| (fec_payload_type, 0u16, &fec[..]))
        .collect();
      // Pending blocks were checked against the block length limit when they were queued.
      if let Ok(payload) = red::write(
        &redundant,
        rtp_packet.header.payload_type,
        &rtp_packet.payload,
      ) {
        rtp_packet.payload = payload;
        rtp_packet.header.payload_type = red_payload_type;
        if let Some(sent) = fec_riding_along(ssrc, &pending) {
          msg.message.add(sent);
        }
      }
    }

    let block = if stream.block.len() >= self.num_media_packets
      || (self.flush_on_marker && marker)
    {
      std::mem::take(&mut stream.block)
    } else {
      Vec::new()
    };
    // FEC packets that take sequence numbers of the media stream wait for the frame's
    // last packet.
    let after_frame = self.fec_after_frame
      && self.placement == RedPlacement::OwnPacket
      && matches!(stream.carriage, Carriage::Red { .. });

    // The media packet goes first; the FEC protects what has already left.
    crate::enqueue(&mut self.write_queue, msg);

    let one_level_only = self
      .streams
      .get(&ssrc)
      .is_some_and(|stream| stream.one_level_only);
    let fec_payloads = if block.is_empty() {
      Vec::new()
    } else {
      self.encode_block(&block, one_level_only, self.num_fec_packets)
    };
    for fec in &fec_payloads {
      self.rate.on_repair_sent(now, fec.len());
    }
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return Ok(());
    };
    let fec_payloads: Vec<Bytes> = if after_frame {
      stream.held.extend(fec_payloads);
      if marker || stream.held.len() >= ULPFEC_MAX_HELD_FEC_PACKETS {
        stream.held.drain(..).collect()
      } else {
        Vec::new()
      }
    } else {
      fec_payloads
    };
    for fec in fec_payloads {
      let fec_bytes = fec.len();
      let packet = match stream.carriage {
        Carriage::Stream => {
          let Some(packetizer) = stream.packetizer.as_mut() else {
            continue;
          };
          // Already serialised; parse errors cannot happen for our own output.
          let Ok(parsed) = super::header::UlpfecPacket::parse(&fec) else {
            continue;
          };
          packetizer.packetize(&parsed, now)
        }
        Carriage::Red {
          red_payload_type,
          fec_payload_type,
        } => {
          if self.placement == RedPlacement::WithNextMedia
            && fec.len() <= red::MAX_REDUNDANT_BLOCK
          {
            stream.pending.push_back(fec);
            continue;
          }
          let Ok(payload) = red::write(&[], fec_payload_type, &fec) else {
            continue;
          };
          // The next sequence number of the media stream: one past the last packet
          // sent on it, media or FEC.
          let offset = self.sequence_offsets.entry(ssrc).or_insert(0);
          *offset = offset.wrapping_add(1);
          stream.last_wire_sequence = stream.last_wire_sequence.wrapping_add(1);
          rtp::Packet {
            header: rtp::header::Header {
              version: 2,
              marker: false,
              payload_type: red_payload_type,
              sequence_number: stream.last_wire_sequence,
              timestamp,
              ssrc,
              ..Default::default()
            },
            payload,
          }
        }
      };
      self.write_queue.push_back(TaggedPacket {
        now,
        transport,
        message: AttributedPacket::new(Packet::Rtp(packet))
          .with(FecSent::one(ssrc, fec_bytes)),
      });
    }
    Ok(())
  }

  fn poll_write(&mut self) -> Option<TaggedPacket> {
    self.protect_wire_images();
    self.write_queue.pop_front()
  }

  fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Self::Time> {
    None
  }
}

impl Interceptor for UlpfecSendInterceptor {
  /// Its output is queued by the calls into it.
  fn idle_until_called(&self) -> bool {
    true
  }

  fn bind_local_stream(&mut self, info: &StreamInfo) {
    if !(self.filter)(info) {
      return;
    }
    let Some(carriage) = self.negotiated_carriage(info) else {
      return;
    };
    // RFC 5109 section 13: "If 1 is signaled, only one level of FEC protection SHALL be
    // used in the stream": `onelevelonly=1` on the negotiated `ulpfec` format.
    // The FEC stream of a separate stream: in an RTP session of its own
    // ([`StreamInfo::fec_session`]), else the repair flow of the media's session.
    let separate = match info.fec_session {
      Some(session) => (Some(session.ssrc), Some(session.payload_type)),
      None => (info.ssrc_fec, info.payload_type_fec),
    };
    let fec_format = match carriage {
      Carriage::Red {
        fec_payload_type, ..
      } => Some(fec_payload_type),
      Carriage::Stream => separate.1,
    };
    let one_level_only = info
      .fec_session
      .is_some_and(|session| session.one_level_only)
      || fec_format.is_some_and(|payload_type| {
        info.section_fmtp_lines.iter().any(|(pt, fmtp)| {
          *pt == payload_type && super::one_level_only_from_fmtp(fmtp)
        })
      });
    let packetizer = match carriage {
      Carriage::Red { .. } => None,
      Carriage::Stream => {
        // Both halves or neither, as for FlexFEC: a repair SSRC with no payload type has
        // nothing to mark its packets with, and the reverse has nowhere to send them.
        let (Some(ssrc_fec), Some(payload_type_fec)) = separate else {
          return;
        };
        Some(UlpfecStreamPacketizer::new(
          payload_type_fec,
          ssrc_fec,
          info.clock_rate,
          self
            .initial_fec_sequence_number
            .unwrap_or_else(shared::random::random),
        ))
      }
    };
    self.streams.insert(
      info.ssrc,
      ProtectedStream {
        carriage,
        block: Vec::new(),
        pending: VecDeque::new(),
        held: VecDeque::new(),
        promised: 0,
        packetizer,
        last_wire_sequence: 0,
        in_flight: VecDeque::new(),
        passing: 0,
        one_level_only,
        zeroed_extensions: if self.zero_mutable_extensions {
          super::mutable_extension_ids(info)
        } else {
          vec![]
        },
        retransmission: crate::nack::stream_supports_rtx_repair(info),
        layers: crate::fec_layer::LayerReader::for_mime_type(&info.mime_type),
        recent: VecDeque::new(),
        recent_at: None,
        between_frames: true,
        last_timestamp: 0,
        announced: None,
        own_session: info.fec_session.is_some(),
      },
    );
    if let Some(images) = &self.wire {
      images.watch(info.ssrc);
    }
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    // A partly filled block goes with it: its packets have left, and FEC for a stream that
    // has stopped has nothing left to repair. The sequence offset stays.
    self.streams.remove(&info.ssrc);
    if let Some(images) = &self.wire {
      images.unwatch(info.ssrc);
    }
  }

  fn bind_remote_stream(&mut self, _info: &StreamInfo) {}

  fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}
