use bytes::Buf;
use bytes::BufMut;
use shared::error::Error;
use shared::error::Result;
use shared::marshal::Marshal;
use shared::marshal::MarshalSize;
use shared::marshal::Unmarshal;

/// The URI of the extension
/// (<http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00>).
pub const VIDEO_LAYERS_ALLOCATION_URI: &str =
  "http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00";
/// The most RTP streams an allocation describes (the two-bit `NS` field).
pub const VLA_MAX_RTP_STREAMS: u8 = 4;
/// The most spatial layers per RTP stream (the four-bit spatial layer bitmask).
pub const VLA_MAX_SPATIAL_IDS: u8 = 4;
/// The most temporal layers per spatial layer (the two-bit `#tl` field).
pub const VLA_MAX_TEMPORAL_IDS: usize = 4;
/// The largest target bitrate a parsed allocation takes, in kbit/s: libwebrtc discards "unreasonably
/// large values" above this.
pub const VLA_MAX_BITRATE_KBPS: u64 = 1_000_000;

/// One active spatial layer of one RTP stream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpatialLayer {
  /// The RTP stream (simulcast stream, in the order of the encodings) the layer is sent on,
  /// 0 to 3.
  pub rtp_stream_index: u8,
  /// The spatial layer within its RTP stream, 0 to 3.
  pub spatial_id: u8,
  /// The target bitrate of each temporal layer, in kbit/s, one to four of them. Each value is
  /// what receiving that layer takes in total: the lower temporal layers included, and in
  /// full SVC the lower spatial layers too.
  pub target_bitrate_kbps_per_temporal_layer: Vec<u64>,
  /// The width in pixels; meaningful when the allocation's resolution is valid.
  pub width: u16,
  /// The height in pixels; meaningful when the allocation's resolution is valid.
  pub height: u16,
  /// The highest frame rate of any of its temporal layers; meaningful when the allocation's
  /// resolution is valid.
  pub frame_rate_fps: u8,
}

/// The video layers allocation extension
/// (`http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00`, a libwebrtc
/// experiment): the sender tells a forwarding middlebox the target bitrate, and optionally the
/// resolution and frame rate, of every scalability layer it sends, on every RTP stream
/// (simulcast) and every spatial layer of a stream (SVC), so that the middlebox can choose what
/// to relay to each receiver.
///
/// ```text
///                           +-+-+-+-+-+-+-+-+
///                           |RID| NS| sl_bm |
///                           +-+-+-+-+-+-+-+-+
/// Spatial layer bitmask     |sl0_bm |sl1_bm |
///   up to 2 bytes           |---------------|
///   when sl_bm == 0         |sl2_bm |sl3_bm |
///                           +-+-+-+-+-+-+-+-+
/// Number of temporal layers |#tl|#tl|#tl|#tl|
/// per spatial layer         |   |   |   |   |
///                           +-+-+-+-+-+-+-+-+
///  Target bitrate in kpbs   |               |
///   per temporal layer      :      ...      :
///    leb128 encoded         |               |
///                           +-+-+-+-+-+-+-+-+
/// Resolution and framerate  |               |
/// 5 bytes per spatial layer + width-1 for   +
///      (optional)           | rid=0, sid=0  |
///                           +---------------+
///                           |               |
///                           + height-1 for  +
///                           | rid=0, sid=0  |
///                           +---------------+
///                           | max framerate |
///                           +-+-+-+-+-+-+-+-+
///                           :      ...      :
///                           +-+-+-+-+-+-+-+-+
/// ```
///
/// `RID` is the RTP stream this allocation is sent on, `NS` the number of RTP streams minus one,
/// `sl_bm` the active spatial layers when the same for every stream (else 0 and one four-bit
/// mask per stream follows, in one byte for up to two streams, two bytes otherwise), `#tl` the
/// number of temporal layers minus one of each active spatial layer in (stream, spatial id)
/// order, then the target bitrates in LEB128 in (stream, spatial id, temporal id) order, then
/// optionally width - 1, height - 1 (16 bits each) and the frame rate of each active spatial
/// layer: present when bytes are left. An empty allocation (nothing sent on the stream) is the
/// single byte 0. Layout and rules follow libwebrtc's
/// `docs/native-code/rtp-hdrext/video-layers-allocation00/README.md` and its reader and writer
/// (`modules/rtp_rtcp/source/rtp_video_layers_allocation_extension.cc`).
///
/// The element can exceed the 16 bytes of a one-byte header extension when it carries
/// resolutions; it is then sent in a two-byte header extension (RFC 8285 section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VideoLayersAllocation {
  /// The RTP stream this allocation is sent on (`RID`), 0 to 3.
  pub rtp_stream_index: u8,
  /// Whether the layers' width, height and frame rate are carried.
  pub resolution_and_frame_rate_is_valid: bool,
  /// The active spatial layers, in (RTP stream, spatial id) order.
  pub active_spatial_layers: Vec<SpatialLayer>,
}

impl VideoLayersAllocation {
  /// Whether the allocation can be written and is what a parse accepts (libwebrtc's
  /// `AllocationIsValid`): layers sorted by (stream, spatial id), stream and spatial ids
  /// below four, one to four temporal layers each, `rtp_stream_index` not past the last
  /// stream that has a layer, and with resolutions, every width and height above zero.
  pub fn is_valid(&self) -> bool {
    let sorted = self.active_spatial_layers.windows(2).all(|w| {
      (w[0].rtp_stream_index, w[0].spatial_id)
        < (w[1].rtp_stream_index, w[1].spatial_id)
    });
    if !sorted {
      return false;
    }
    let mut max_stream = 0;
    for layer in &self.active_spatial_layers {
      if layer.rtp_stream_index >= VLA_MAX_RTP_STREAMS
        || layer.spatial_id >= VLA_MAX_SPATIAL_IDS
        || layer.target_bitrate_kbps_per_temporal_layer.is_empty()
        || layer.target_bitrate_kbps_per_temporal_layer.len()
          > VLA_MAX_TEMPORAL_IDS
      {
        return false;
      }
      max_stream = max_stream.max(layer.rtp_stream_index);
      if self.resolution_and_frame_rate_is_valid
        && (layer.width == 0 || layer.height == 0)
      {
        return false;
      }
    }
    self.active_spatial_layers.is_empty() || self.rtp_stream_index <= max_stream
  }

  /// The layers of RTP stream `rtp_stream_index` (a simulcast stream), lowest spatial id first.
  pub fn layers_of_stream(
    &self,
    rtp_stream_index: u8,
  ) -> impl Iterator<Item = &SpatialLayer> {
    self
      .active_spatial_layers
      .iter()
      .filter(move |l| l.rtp_stream_index == rtp_stream_index)
  }

  /// The target bitrate of RTP stream `rtp_stream_index` received whole: its highest spatial
  /// layer's highest temporal layer (the values are cumulative), in kbit/s. `None` when the
  /// stream has no active layer.
  pub fn stream_bitrate_kbps(&self, rtp_stream_index: u8) -> Option<u64> {
    self
      .layers_of_stream(rtp_stream_index)
      .last()
      .and_then(|l| l.target_bitrate_kbps_per_temporal_layer.last().copied())
  }

  /// The active spatial layer bitmask of each RTP stream, and how many streams there are
  /// (the highest stream index with a layer, plus one).
  fn bitmasks(&self) -> ([u8; VLA_MAX_RTP_STREAMS as usize], u8) {
    let mut masks = [0u8; VLA_MAX_RTP_STREAMS as usize];
    let mut max_stream = 0;
    for layer in &self.active_spatial_layers {
      masks[layer.rtp_stream_index as usize] |= 1 << layer.spatial_id;
      max_stream = max_stream.max(layer.rtp_stream_index);
    }
    (masks, max_stream)
  }
}

fn leb128_size(mut value: u64) -> usize {
  let mut size = 1;
  while value >= 0x80 {
    size += 1;
    value >>= 7;
  }
  size
}

/// Reads one LEB128 value as libwebrtc's `ReadLeb128` does: at most nine bytes of seven bits,
/// and a tenth that may carry only the 64th bit.
fn read_leb128<B: Buf>(buf: &mut B) -> Option<u64> {
  let mut value = 0u64;
  let mut shift = 0;
  while buf.has_remaining() && shift < 64 - 7 {
    let byte = buf.get_u8();
    value |= u64::from(byte & 0x7f) << shift;
    shift += 7;
    if byte & 0x80 == 0 {
      return Some(value);
    }
  }
  if buf.has_remaining() && buf.chunk()[0] <= 1 {
    value |= u64::from(buf.get_u8()) << shift;
    return Some(value);
  }
  None
}

fn invalid<T>(what: &str) -> Result<T> {
  Err(Error::Other(format!("video layers allocation: {what}")))
}

impl Unmarshal for VideoLayersAllocation {
  /// # Errors
  ///
  /// An empty element, one that ends early, a bitrate above [`VLA_MAX_BITRATE_KBPS`] or a
  /// LEB128 value without its last byte, trailing bytes that are not five per layer, and an
  /// allocation that [`is_valid`](VideoLayersAllocation::is_valid) refuses (a height or width
  /// of 0, which is what a written 65535 wraps to, a `RID` past the last stream).
  fn unmarshal<B>(buf: &mut B) -> Result<Self>
  where
    Self: Sized,
    B: Buf,
  {
    if !buf.has_remaining() {
      return invalid("empty");
    }
    if buf.remaining() == 1 && buf.chunk()[0] == 0 {
      buf.advance(1);
      return Ok(Self {
        rtp_stream_index: 0,
        resolution_and_frame_rate_is_valid: true,
        active_spatial_layers: vec![],
      });
    }
    let header = buf.get_u8();
    let rtp_stream_index = header >> 6;
    let num_streams = 1 + ((header >> 4) & 0b11) as usize;
    let mut masks = [header & 0x0f; VLA_MAX_RTP_STREAMS as usize];
    if masks[0] == 0 {
      if !buf.has_remaining() {
        return invalid("ends in the spatial layer bitmasks");
      }
      let b = buf.get_u8();
      masks[0] = b >> 4;
      masks[1] = b & 0x0f;
      if num_streams > 2 {
        if !buf.has_remaining() {
          return invalid("ends in the spatial layer bitmasks");
        }
        let b = buf.get_u8();
        masks[2] = b >> 4;
        masks[3] = b & 0x0f;
      }
    }
    if !buf.has_remaining() {
      return invalid("ends before the temporal layer counts");
    }
    let mut layers = vec![];
    let mut byte = buf.get_u8();
    let mut bit_offset = 8;
    for (stream, mask) in masks.iter().enumerate().take(num_streams) {
      for sid in 0..VLA_MAX_SPATIAL_IDS {
        if mask & (1 << sid) == 0 {
          continue;
        }
        if bit_offset == 0 {
          if !buf.has_remaining() {
            return invalid("ends in the temporal layer counts");
          }
          byte = buf.get_u8();
          bit_offset = 6;
        } else {
          bit_offset -= 2;
        }
        let temporal_layers = 1 + ((byte >> bit_offset) & 0b11) as usize;
        layers.push(SpatialLayer {
          rtp_stream_index: stream as u8,
          spatial_id: sid,
          target_bitrate_kbps_per_temporal_layer: vec![0; temporal_layers],
          ..Default::default()
        });
      }
    }
    if !buf.has_remaining() {
      return invalid("ends before the target bitrates");
    }
    for layer in &mut layers {
      for rate in &mut layer.target_bitrate_kbps_per_temporal_layer {
        match read_leb128(buf) {
          Some(kbps) if kbps <= VLA_MAX_BITRATE_KBPS => *rate = kbps,
          _ => return invalid("a bitrate is malformed or too large"),
        }
      }
    }
    let mut allocation = Self {
      rtp_stream_index,
      resolution_and_frame_rate_is_valid: false,
      active_spatial_layers: layers,
    };
    if buf.has_remaining() {
      if buf.remaining() != 5 * allocation.active_spatial_layers.len() {
        return invalid("trailing bytes are not a resolution per layer");
      }
      allocation.resolution_and_frame_rate_is_valid = true;
      for layer in &mut allocation.active_spatial_layers {
        layer.width = buf.get_u16().wrapping_add(1);
        layer.height = buf.get_u16().wrapping_add(1);
        layer.frame_rate_fps = buf.get_u8();
      }
    }
    if !allocation.is_valid() {
      return invalid("not a valid allocation");
    }
    Ok(allocation)
  }
}

impl MarshalSize for VideoLayersAllocation {
  fn marshal_size(&self) -> usize {
    if self.active_spatial_layers.is_empty() {
      return 1;
    }
    let (masks, max_stream) = self.bitmasks();
    let mut size = 1;
    if masks[1..=max_stream as usize]
      .iter()
      .any(|m| *m != masks[0])
    {
      size += if max_stream >= 2 { 2 } else { 1 };
    }
    size += self.active_spatial_layers.len().div_ceil(4);
    size += self
      .active_spatial_layers
      .iter()
      .flat_map(|l| &l.target_bitrate_kbps_per_temporal_layer)
      .map(|v| leb128_size(*v))
      .sum::<usize>();
    if self.resolution_and_frame_rate_is_valid {
      size += 5 * self.active_spatial_layers.len();
    }
    size
  }
}

impl Marshal for VideoLayersAllocation {
  /// # Errors
  ///
  /// An allocation that [`is_valid`](VideoLayersAllocation::is_valid) refuses, or a buffer too
  /// small.
  fn marshal_to(&self, mut buf: &mut [u8]) -> Result<usize> {
    if !self.is_valid() {
      return invalid("not a valid allocation");
    }
    let size = self.marshal_size();
    if buf.remaining_mut() < size {
      return Err(Error::ErrBufferTooSmall);
    }
    if self.active_spatial_layers.is_empty() {
      buf.put_u8(0);
      return Ok(1);
    }
    let (masks, max_stream) = self.bitmasks();
    let same = masks[1..=max_stream as usize]
      .iter()
      .all(|m| *m == masks[0]);
    let mut header = (self.rtp_stream_index << 6) | (max_stream << 4);
    if same {
      header |= masks[0];
    }
    buf.put_u8(header);
    if !same {
      buf.put_u8((masks[0] << 4) | masks[1]);
      if max_stream >= 2 {
        buf.put_u8((masks[2] << 4) | masks[3]);
      }
    }
    // The temporal layer counts, two bits each from the high bits down.
    let mut byte = 0u8;
    let mut bit_offset = 8;
    for layer in &self.active_spatial_layers {
      if bit_offset == 0 {
        buf.put_u8(byte);
        byte = 0;
        bit_offset = 6;
      } else {
        bit_offset -= 2;
      }
      byte |= ((layer.target_bitrate_kbps_per_temporal_layer.len() - 1) as u8)
        << bit_offset;
    }
    buf.put_u8(byte);
    for layer in &self.active_spatial_layers {
      for &kbps in &layer.target_bitrate_kbps_per_temporal_layer {
        let mut value = kbps;
        while value >= 0x80 {
          buf.put_u8(0x80 | (value & 0x7f) as u8);
          value >>= 7;
        }
        buf.put_u8(value as u8);
      }
    }
    if self.resolution_and_frame_rate_is_valid {
      for layer in &self.active_spatial_layers {
        buf.put_u16(layer.width - 1);
        buf.put_u16(layer.height - 1);
        buf.put_u8(layer.frame_rate_fps);
      }
    }
    Ok(size)
  }
}
