//! Video content type RTP header extension.
//!
//! URI: `http://www.webrtc.org/experiments/rtp-hdrext/video-content-type`
//!
//! Wire format (1 byte):
//! - Bit 0 (`0x01`): `0` = unspecified/camera video, `1` = screenshare.
//! - Bits 1..=7: optional experiment/simulcast metadata bits preserved verbatim.

use bytes::BufMut;
use shared::error::Error;
use shared::error::Result;
use shared::marshal::Marshal;
use shared::marshal::MarshalSize;
use shared::marshal::Unmarshal;

/// Encoded size of [`VideoContentTypeExtension`] in bytes.
pub const VIDEO_CONTENT_TYPE_EXTENSION_SIZE: usize = 1;

/// Canonical RTP header extension URI for video content type.
pub const VIDEO_CONTENT_TYPE_URI: &str =
  "http://www.webrtc.org/experiments/rtp-hdrext/video-content-type";

/// Video content type RTP header extension (`video-content-type`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VideoContentTypeExtension {
  /// Raw 1-byte wire value (bit 0 indicates screenshare; bits 1..=7 carry optional flags).
  pub raw: u8,
}

impl VideoContentTypeExtension {
  /// Unspecified / camera video content (`0x00`).
  pub const UNSPECIFIED: Self = Self { raw: 0x00 };
  /// Screenshare video content (`0x01`).
  pub const SCREENSHARE: Self = Self { raw: 0x01 };

  /// Creates a new extension from `is_screenshare` (setting bit 0, clearing bits 1..=7).
  pub const fn new(is_screenshare: bool) -> Self {
    Self {
      raw: if is_screenshare { 0x01 } else { 0x00 },
    }
  }

  /// Creates a new extension from its raw 1-byte wire representation.
  pub const fn from_raw(raw: u8) -> Self {
    Self { raw }
  }

  /// Returns `true` if the content type marks screenshare (bit 0 set).
  pub const fn is_screenshare(self) -> bool {
    (self.raw & 0x01) != 0
  }
}

impl MarshalSize for VideoContentTypeExtension {
  fn marshal_size(&self) -> usize {
    VIDEO_CONTENT_TYPE_EXTENSION_SIZE
  }
}

impl Marshal for VideoContentTypeExtension {
  fn marshal_to(&self, mut buf: &mut [u8]) -> Result<usize> {
    if buf.remaining_mut() < VIDEO_CONTENT_TYPE_EXTENSION_SIZE {
      return Err(Error::ErrBufferTooSmall);
    }
    buf.put_u8(self.raw);
    Ok(VIDEO_CONTENT_TYPE_EXTENSION_SIZE)
  }
}

impl Unmarshal for VideoContentTypeExtension {
  fn unmarshal<B: bytes::Buf>(buf: &mut B) -> Result<Self> {
    if buf.remaining() < VIDEO_CONTENT_TYPE_EXTENSION_SIZE {
      return Err(Error::ErrBufferTooSmall);
    }
    Ok(Self { raw: buf.get_u8() })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn video_content_type_round_trip() {
    for raw in [0x00u8, 0x01, 0x05, 0xFF] {
      let ext = VideoContentTypeExtension::from_raw(raw);
      assert_eq!(ext.is_screenshare(), raw & 1 == 1);
      let mut buf = [0u8; 1];
      assert_eq!(ext.marshal_to(&mut buf).unwrap(), 1);
      let mut slice = &buf[..];
      assert_eq!(
        VideoContentTypeExtension::unmarshal(&mut slice).unwrap(),
        ext
      );
    }
    let mut empty: &[u8] = &[];
    assert!(VideoContentTypeExtension::unmarshal(&mut empty).is_err());
  }
}
