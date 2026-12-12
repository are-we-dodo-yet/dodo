//! Video color space & HDR metadata RTP header extension.
//!
//! URI: `http://www.webrtc.org/experiments/rtp-hdrext/color-space`
//!
//! Wire format (libwebrtc `ColorSpaceExtension`):
//! - **SDR (4 bytes):**
//!   - Byte 0: `primaries` (ITU-T H.273 / ISO/IEC 23091-4 color primaries ID)
//!   - Byte 1: `transfer` (transfer characteristics ID)
//!   - Byte 2: `matrix` (matrix coefficients ID)
//!   - Byte 3: `(range & 0x03) << 4 | (chroma_siting_horizontal & 0x03) << 2 | (chroma_siting_vertical & 0x03)`
//! - **HDR (28 bytes):**
//!   - Bytes 0..4: same as SDR
//!   - Bytes 4..28: 12 big-endian `u16` values (SMPTE ST 2086 mastering display primaries
//!     R/G/B/white `(x, y)` in units of `0.00002`, luminance max in `1 cd/m^2`, luminance min
//!     in `0.0001 cd/m^2`, `max_content_light_level`, `max_frame_average_light_level`).
//!
//! Note: the 28-byte HDR form exceeds the 16-byte limit of RFC 8285 one-byte header
//! extensions (`0xBEDE`) and therefore requires RFC 8285 two-byte header extensions
//! (`0x1000`).

use bytes::BufMut;
use shared::error::Error;
use shared::error::Result;
use shared::marshal::Marshal;
use shared::marshal::MarshalSize;
use shared::marshal::Unmarshal;

/// Encoded size of an SDR [`ColorSpaceExtension`] without HDR metadata (4 bytes).
pub const COLOR_SPACE_SDR_SIZE: usize = 4;
/// Encoded size of an HDR [`ColorSpaceExtension`] with HDR metadata (28 bytes).
pub const COLOR_SPACE_HDR_SIZE: usize = 28;

/// Canonical RTP header extension URI for video color space.
pub const COLOR_SPACE_URI: &str =
  "http://www.webrtc.org/experiments/rtp-hdrext/color-space";

/// SMPTE ST 2086 mastering display and CTA-861.3 content light level HDR metadata.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HdrMetadata {
  /// Red primary X chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub primary_r_x: u16,
  /// Red primary Y chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub primary_r_y: u16,
  /// Green primary X chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub primary_g_x: u16,
  /// Green primary Y chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub primary_g_y: u16,
  /// Blue primary X chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub primary_b_x: u16,
  /// Blue primary Y chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub primary_b_y: u16,
  /// White point X chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub white_point_x: u16,
  /// White point Y chromaticity coordinate (units of `0.00002`, range `0..=50000`).
  pub white_point_y: u16,
  /// Maximum mastering display luminance (`cd/m^2`).
  pub luminance_max: u16,
  /// Minimum mastering display luminance (units of `0.0001 cd/m^2`).
  pub luminance_min: u16,
  /// Maximum Content Light Level (MaxCLL, `cd/m^2`).
  pub max_content_light_level: u16,
  /// Maximum Frame-Average Light Level (MaxFALL, `cd/m^2`).
  pub max_frame_average_light_level: u16,
}

/// Video color space RTP header extension (`color-space`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ColorSpaceExtension {
  /// Color primaries ID (e.g. `1` = BT.709, `9` = BT.2020).
  pub primaries: u8,
  /// Transfer characteristics ID (e.g. `1` = BT.709, `16` = SMPTE ST 2084 PQ, `18` = HLG).
  pub transfer: u8,
  /// Matrix coefficients ID (e.g. `1` = BT.709, `9` = BT.2020 NCL).
  pub matrix: u8,
  /// Color range (`0` = invalid, `1` = limited, `2` = full, `3` = derived; 2-bit field).
  pub range: u8,
  /// Horizontal chroma siting (`0..=3`, 2-bit field).
  pub chroma_siting_horizontal: u8,
  /// Vertical chroma siting (`0..=3`, 2-bit field).
  pub chroma_siting_vertical: u8,
  /// Optional 24-byte HDR static metadata (turns the extension into the 28-byte HDR form).
  pub hdr_metadata: Option<HdrMetadata>,
}

impl MarshalSize for ColorSpaceExtension {
  fn marshal_size(&self) -> usize {
    if self.hdr_metadata.is_some() {
      COLOR_SPACE_HDR_SIZE
    } else {
      COLOR_SPACE_SDR_SIZE
    }
  }
}

impl Marshal for ColorSpaceExtension {
  fn marshal_to(&self, mut buf: &mut [u8]) -> Result<usize> {
    let size = self.marshal_size();
    if buf.remaining_mut() < size {
      return Err(Error::ErrBufferTooSmall);
    }
    buf.put_u8(self.primaries);
    buf.put_u8(self.transfer);
    buf.put_u8(self.matrix);
    let packed = ((self.range & 0x03) << 4)
      | ((self.chroma_siting_horizontal & 0x03) << 2)
      | (self.chroma_siting_vertical & 0x03);
    buf.put_u8(packed);
    if let Some(hdr) = self.hdr_metadata {
      buf.put_u16(hdr.primary_r_x);
      buf.put_u16(hdr.primary_r_y);
      buf.put_u16(hdr.primary_g_x);
      buf.put_u16(hdr.primary_g_y);
      buf.put_u16(hdr.primary_b_x);
      buf.put_u16(hdr.primary_b_y);
      buf.put_u16(hdr.white_point_x);
      buf.put_u16(hdr.white_point_y);
      buf.put_u16(hdr.luminance_max);
      buf.put_u16(hdr.luminance_min);
      buf.put_u16(hdr.max_content_light_level);
      buf.put_u16(hdr.max_frame_average_light_level);
    }
    Ok(size)
  }
}

impl Unmarshal for ColorSpaceExtension {
  fn unmarshal<B: bytes::Buf>(buf: &mut B) -> Result<Self> {
    let rem = buf.remaining();
    if rem != COLOR_SPACE_SDR_SIZE && rem != COLOR_SPACE_HDR_SIZE {
      return Err(Error::ErrBufferTooSmall);
    }
    let primaries = buf.get_u8();
    let transfer = buf.get_u8();
    let matrix = buf.get_u8();
    let packed = buf.get_u8();
    let range = (packed >> 4) & 0x03;
    let chroma_siting_horizontal = (packed >> 2) & 0x03;
    let chroma_siting_vertical = packed & 0x03;

    let hdr_metadata = if rem == COLOR_SPACE_HDR_SIZE {
      Some(HdrMetadata {
        primary_r_x: buf.get_u16(),
        primary_r_y: buf.get_u16(),
        primary_g_x: buf.get_u16(),
        primary_g_y: buf.get_u16(),
        primary_b_x: buf.get_u16(),
        primary_b_y: buf.get_u16(),
        white_point_x: buf.get_u16(),
        white_point_y: buf.get_u16(),
        luminance_max: buf.get_u16(),
        luminance_min: buf.get_u16(),
        max_content_light_level: buf.get_u16(),
        max_frame_average_light_level: buf.get_u16(),
      })
    } else {
      None
    };

    Ok(Self {
      primaries,
      transfer,
      matrix,
      range,
      chroma_siting_horizontal,
      chroma_siting_vertical,
      hdr_metadata,
    })
  }
}

#[cfg(test)]
mod tests {
  use bytes::Bytes;

  use super::*;
  use crate::header::Header;

  #[test]
  fn color_space_sdr_round_trip() {
    let ext = ColorSpaceExtension {
      primaries: 1, // BT.709
      transfer: 1,
      matrix: 1,
      range: 1, // limited
      chroma_siting_horizontal: 2,
      chroma_siting_vertical: 1,
      hdr_metadata: None,
    };
    assert_eq!(ext.marshal_size(), COLOR_SPACE_SDR_SIZE);
    let mut buf = [0u8; COLOR_SPACE_SDR_SIZE];
    assert_eq!(ext.marshal_to(&mut buf).unwrap(), COLOR_SPACE_SDR_SIZE);
    let mut slice = &buf[..];
    assert_eq!(ColorSpaceExtension::unmarshal(&mut slice).unwrap(), ext);
  }

  #[test]
  fn color_space_hdr_28_byte_two_byte_rfc8285_packet_round_trip() {
    let ext = ColorSpaceExtension {
      primaries: 9, // BT.2020
      transfer: 16, // PQ
      matrix: 9,
      range: 1,
      chroma_siting_horizontal: 1,
      chroma_siting_vertical: 1,
      hdr_metadata: Some(HdrMetadata {
        primary_r_x: 34000,
        primary_r_y: 16000,
        primary_g_x: 13250,
        primary_g_y: 34500,
        primary_b_x: 7500,
        primary_b_y: 3000,
        white_point_x: 15635,
        white_point_y: 16450,
        luminance_max: 1000,
        luminance_min: 50,
        max_content_light_level: 1000,
        max_frame_average_light_level: 400,
      }),
    };
    assert_eq!(ext.marshal_size(), COLOR_SPACE_HDR_SIZE);
    let mut raw = vec![0u8; COLOR_SPACE_HDR_SIZE];
    ext.marshal_to(&mut raw).unwrap();

    // Embed in an RTP Header using RFC 8285 two-byte extension profile (0x1000) because
    // 28 bytes exceeds the 16-byte limit of one-byte extensions (0xBEDE).
    let mut header = Header {
      version: 2,
      payload_type: 96,
      sequence_number: 42,
      timestamp: 90000,
      ssrc: 0x1234_5678,
      extension: true,
      extension_profile: 0x1000,
      ..Default::default()
    };
    header.set_extension(7, Bytes::from(raw)).unwrap();

    let mut wire = vec![0u8; header.marshal_size()];
    let n = header.marshal_to(&mut wire).unwrap();
    let mut wire_slice = &wire[..n];
    let parsed = Header::unmarshal(&mut wire_slice).unwrap();
    assert_eq!(parsed.extension_profile, 0x1000);
    let payload = parsed.get_extension(7).expect("extension id 7 present");
    let mut ext_slice = &payload[..];
    assert_eq!(ColorSpaceExtension::unmarshal(&mut ext_slice).unwrap(), ext);
  }
}
