//! Video timing RTP header extension.
//!
//! URI: `http://www.webrtc.org/experiments/rtp-hdrext/video-timing`
//!
//! Wire format (13 bytes, big-endian):
//! - Byte 0: `flags` (`0x01` = triggered by timer, `0x02` = triggered by frame size)
//! - Bytes 1..=2: `encode_start_delta_ms` (`u16`)
//! - Bytes 3..=4: `encode_finish_delta_ms` (`u16`)
//! - Bytes 5..=6: `packetization_complete_delta_ms` (`u16`)
//! - Bytes 7..=8: `pacer_exit_delta_ms` (`u16`)
//! - Bytes 9..=10: `network_timestamp_delta_ms` (`u16`)
//! - Bytes 11..=12: `network2_timestamp_delta_ms` (`u16`)

use bytes::BufMut;
use shared::error::Error;
use shared::error::Result;
use shared::marshal::Marshal;
use shared::marshal::MarshalSize;
use shared::marshal::Unmarshal;

/// Encoded size of [`VideoTimingExtension`] in bytes.
pub const VIDEO_TIMING_EXTENSION_SIZE: usize = 13;

/// Canonical RTP header extension URI for video frame timing.
pub const VIDEO_TIMING_URI: &str =
  "http://www.webrtc.org/experiments/rtp-hdrext/video-timing";

/// Video timing RTP header extension (`video-timing`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VideoTimingExtension {
  /// Timing trigger flags (bit 0 = timer, bit 1 = frame size).
  pub flags: u8,
  /// Delta from capture to encode start, in milliseconds.
  pub encode_start_delta_ms: u16,
  /// Delta from capture to encode finish, in milliseconds.
  pub encode_finish_delta_ms: u16,
  /// Delta from capture to packetization completion, in milliseconds.
  pub packetization_complete_delta_ms: u16,
  /// Delta from capture to pacer exit, in milliseconds.
  pub pacer_exit_delta_ms: u16,
  /// Reserved network timestamp delta 1 (stamped by middlebox/SFU), in milliseconds.
  pub network_timestamp_delta_ms: u16,
  /// Reserved network timestamp delta 2 (stamped by middlebox/SFU), in milliseconds.
  pub network2_timestamp_delta_ms: u16,
}

impl MarshalSize for VideoTimingExtension {
  fn marshal_size(&self) -> usize {
    VIDEO_TIMING_EXTENSION_SIZE
  }
}

impl Marshal for VideoTimingExtension {
  fn marshal_to(&self, mut buf: &mut [u8]) -> Result<usize> {
    if buf.remaining_mut() < VIDEO_TIMING_EXTENSION_SIZE {
      return Err(Error::ErrBufferTooSmall);
    }
    buf.put_u8(self.flags);
    buf.put_u16(self.encode_start_delta_ms);
    buf.put_u16(self.encode_finish_delta_ms);
    buf.put_u16(self.packetization_complete_delta_ms);
    buf.put_u16(self.pacer_exit_delta_ms);
    buf.put_u16(self.network_timestamp_delta_ms);
    buf.put_u16(self.network2_timestamp_delta_ms);
    Ok(VIDEO_TIMING_EXTENSION_SIZE)
  }
}

impl Unmarshal for VideoTimingExtension {
  fn unmarshal<B: bytes::Buf>(buf: &mut B) -> Result<Self> {
    if buf.remaining() < VIDEO_TIMING_EXTENSION_SIZE {
      return Err(Error::ErrBufferTooSmall);
    }
    Ok(Self {
      flags: buf.get_u8(),
      encode_start_delta_ms: buf.get_u16(),
      encode_finish_delta_ms: buf.get_u16(),
      packetization_complete_delta_ms: buf.get_u16(),
      pacer_exit_delta_ms: buf.get_u16(),
      network_timestamp_delta_ms: buf.get_u16(),
      network2_timestamp_delta_ms: buf.get_u16(),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn video_timing_round_trip() {
    let ext = VideoTimingExtension {
      flags: 0x03,
      encode_start_delta_ms: 2,
      encode_finish_delta_ms: 14,
      packetization_complete_delta_ms: 15,
      pacer_exit_delta_ms: 18,
      network_timestamp_delta_ms: 25,
      network2_timestamp_delta_ms: 31,
    };
    let mut buf = [0u8; VIDEO_TIMING_EXTENSION_SIZE];
    assert_eq!(
      ext.marshal_to(&mut buf).unwrap(),
      VIDEO_TIMING_EXTENSION_SIZE
    );
    let mut slice = &buf[..];
    assert_eq!(VideoTimingExtension::unmarshal(&mut slice).unwrap(), ext);

    let mut short = &buf[..12];
    assert!(VideoTimingExtension::unmarshal(&mut short).is_err());
  }
}
