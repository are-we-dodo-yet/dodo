//! Splitting a TURN-over-TCP (or TLS) byte stream into messages (RFC 8656 section 12.5).

use stun::server::StreamError;
use stun::server::stream_message_len;

const CHANNEL_DATA_HEADER: usize = 4;

/// The length of the TURN message at the start of `buffer`, read off a TCP or TLS stream
/// where STUN messages and ChannelData messages follow each other: `Ok(None)` while the
/// header has not arrived, `Ok(Some(n))` once it has (the message is `buffer[..n]` once
/// `buffer.len() >= n`).
///
/// A STUN message (first two bits `00`) is framed by its length field; a ChannelData message
/// (first two bits `01`) by its length field rounded up to a multiple of four, the padding RFC
/// 8656 section 12.5 requires over streams. Anything else ends the stream.
///
/// # Errors
///
/// [`StreamError::NotStun`] when the next bytes are neither, [`StreamError::TooLong`] when the
/// message is longer than `max_len`. Either way the connection cannot be read on: TURN over a
/// stream has no resynchronisation.
pub fn stream_frame_len(
  buffer: &[u8],
  max_len: usize,
) -> std::result::Result<Option<usize>, StreamError> {
  let Some(&first) = buffer.first() else {
    return Ok(None);
  };
  match first >> 6 {
    0b00 => stream_message_len(buffer, max_len),
    0b01 => {
      if buffer.len() < CHANNEL_DATA_HEADER {
        return Ok(None);
      }
      let length = usize::from(u16::from_be_bytes([buffer[2], buffer[3]]));
      let total = CHANNEL_DATA_HEADER + length.div_ceil(4) * 4;
      if total > max_len {
        return Err(StreamError::TooLong);
      }
      Ok(Some(total))
    }
    _ => Err(StreamError::NotStun),
  }
}
