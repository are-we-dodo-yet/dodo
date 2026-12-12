//! Zero-allocation RTCP compound packet wire inspection and classification.
//!
//! Used by the `DefaultMediaChain` fast path and `RTCStatsAccumulator` to process regular
//! compound RTCP datagrams (`SR | RR | SDES | XR(RRTR|DLRR)`) directly from the decrypted
//! wire slice without allocating `Vec<Box<dyn rtcp::Packet>>` or walking no-op stages.
//! Any compound packet carrying other types (e.g. `BYE`, `RTPFB`, `PSFB`, `APP`, `XR` with
//! `EcnSummary` or unknown blocks) or malformed framing falls back seamlessly to
//! `rtcp::packet::unmarshal_lenient`.

use rtcp::reception_report::ReceptionReport;
use shared::error::Error;
use shared::error::Result;

/// RTCP packet type constants (RFC 3550 / RFC 3611).
pub const PT_SR: u8 = 200;
/// Receiver Report.
pub const PT_RR: u8 = 201;
/// Source Description.
pub const PT_SDES: u8 = 202;
/// Transport-layer feedback (RFC 4585 / RFC 8888).
pub const PT_RTPFB: u8 = 205;
/// Extended Reports (RFC 3611).
pub const PT_XR: u8 = 207;

/// RTPFB FMT: Congestion Control Feedback (RFC 8888 §3.1).
pub const FMT_CCFB: u8 = 11;

/// XR Block Type: Receiver Reference Time Report (RFC 3611 §4.4).
pub const XR_BT_RRTR: u8 = 4;
/// XR Block Type: DLRR Report Block (RFC 3611 §4.5).
pub const XR_BT_DLRR: u8 = 5;

/// SDES item types.
pub const SDES_END: u8 = 0;
/// Canonical End-Point Identifier (RFC 3550 §6.5.1).
pub const SDES_CNAME: u8 = 1;
/// Media Identification (RFC 9143 §15.1).
pub const SDES_MID: u8 = 15;
/// RtpStreamId (RFC 8852 §3.1).
pub const SDES_RID: u8 = 12;
/// RepairedRtpStreamId (RFC 8852 §3.2).
pub const SDES_RRID: u8 = 13;

/// Parsed view of a single RTCP sub-packet inside a compound datagram.
#[derive(Debug, Clone, Copy)]
pub struct SubPacket<'a> {
  /// RTCP packet type (`PT_SR`, `PT_RR`, `PT_SDES`, `PT_XR`, ...).
  pub pt: u8,
  /// 5-bit count / FMT field from byte 0 (`& 0x1F`).
  pub count: u8,
  /// Sub-packet payload after the 4-byte common header, with any valid RTCP padding stripped.
  pub body: &'a [u8],
}

/// Validates basic RTCP compound framing (non-empty, V=2, exact length-word summation),
/// matching `rtcp::packet::unmarshal_lenient`'s framing check with zero heap allocations.
#[inline]
pub fn validate_rtcp_framing(wire: &[u8]) -> Result<()> {
  if wire.is_empty() {
    return Err(Error::Other("empty rtcp_packets".to_string()));
  }
  let mut off = 0;
  while off < wire.len() {
    if wire.len() - off < 4 {
      return Err(Error::PacketTooShort);
    }
    let b0 = wire[off];
    if (b0 >> 6) != 2 {
      return Err(Error::BadVersion);
    }
    let words = u16::from_be_bytes([wire[off + 2], wire[off + 3]]) as usize;
    let pkt_len = (words + 1) * 4;
    if pkt_len > wire.len() - off {
      return Err(Error::PacketTooShort);
    }
    off += pkt_len;
  }
  Ok(())
}

/// Returns `true` iff every sub-packet in `wire` is well-formed and belongs to the
/// regular reporting fast-path set: `SR (200)`, `RR (201)`, `SDES (202)`, or
/// `XR (207)` containing only `RRTR (BT=4)` and/or `DLRR (BT=5)` blocks.
///
/// Any other packet type, unknown XR block, invalid padding, or truncated sub-packet
/// returns `false` so the caller falls back to full `rtcp::packet::unmarshal_lenient`.
pub fn is_fast_path_rtcp(wire: &[u8]) -> bool {
  if wire.is_empty() {
    return false;
  }
  let mut off = 0;
  while off < wire.len() {
    if wire.len() - off < 4 {
      return false;
    }
    let b0 = wire[off];
    if (b0 >> 6) != 2 {
      return false;
    }
    let padded = (b0 & 0x20) != 0;
    let count = b0 & 0x1F;
    let pt = wire[off + 1];
    let words = u16::from_be_bytes([wire[off + 2], wire[off + 3]]) as usize;
    let pkt_len = (words + 1) * 4;
    if pkt_len > wire.len() - off {
      return false;
    }
    let raw_body = &wire[off + 4..off + pkt_len];
    let body = if padded {
      let Some(&pad_len) = raw_body.last() else {
        return false;
      };
      let pad = pad_len as usize;
      if pad == 0 || pad > raw_body.len() {
        return false;
      }
      &raw_body[..raw_body.len() - pad]
    } else {
      raw_body
    };

    match pt {
      PT_SR => {
        // 4 (SSRC) + 20 (sender info) + count * 24 (report blocks)
        let min_len = 24 + (count as usize) * 24;
        if body.len() < min_len {
          return false;
        }
      }
      PT_RR => {
        // 4 (SSRC) + count * 24 (report blocks)
        let min_len = 4 + (count as usize) * 24;
        if body.len() < min_len {
          return false;
        }
      }
      PT_SDES => {
        if !validate_sdes_body(count, body) {
          return false;
        }
      }
      PT_XR => {
        if !validate_xr_fast_body(body) {
          return false;
        }
      }
      PT_RTPFB if count == FMT_CCFB => {
        if !validate_ccfb_body(body) {
          return false;
        }
      }
      _ => return false,
    }

    off += pkt_len;
  }
  true
}

/// Validates an RFC 8888 Congestion Control Feedback sub-packet body (after the 4-byte RTCP header).
fn validate_ccfb_body(body: &[u8]) -> bool {
  // 4-byte sender SSRC + 0..N report blocks + 4-byte report timestamp.
  if body.len() < 8 || !body.len().is_multiple_of(4) {
    return false;
  }
  let blocks_end = body.len() - 4;
  let mut pos = 4;
  while pos < blocks_end {
    if blocks_end - pos < 8 {
      return false;
    }
    let num_reports =
      u16::from_be_bytes([body[pos + 6], body[pos + 7]]) as usize;
    if num_reports > 16384 {
      return false;
    }
    let padded = num_reports + (num_reports & 1);
    let consumed = 8 + 2 * padded;
    if consumed > blocks_end - pos {
      return false;
    }
    pos += consumed;
  }
  pos == blocks_end
}

/// Parses `(sender_ssrc, report_timestamp)` from a validated RFC 8888 CCFB sub-packet body.
#[inline]
pub fn parse_ccfb_header(body: &[u8]) -> Option<(u32, u32)> {
  if body.len() < 8 {
    return None;
  }
  let sender_ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
  let ts_off = body.len() - 4;
  let report_timestamp = u32::from_be_bytes([
    body[ts_off],
    body[ts_off + 1],
    body[ts_off + 2],
    body[ts_off + 3],
  ]);
  Some((sender_ssrc, report_timestamp))
}

/// Iterates over report blocks of a validated RFC 8888 CCFB sub-packet body, invoking
/// `f(media_ssrc, begin_sequence, num_reports, metric_words_bytes)` for each block.
#[inline]
pub fn for_each_ccfb_block<'a>(
  body: &'a [u8],
  mut f: impl FnMut(u32, u16, usize, &'a [u8]),
) {
  if body.len() < 8 {
    return;
  }
  let blocks_end = body.len() - 4;
  let mut pos = 4;
  while pos + 8 <= blocks_end {
    let media_ssrc = u32::from_be_bytes([
      body[pos],
      body[pos + 1],
      body[pos + 2],
      body[pos + 3],
    ]);
    let begin_seq = u16::from_be_bytes([body[pos + 4], body[pos + 5]]);
    let num_reports =
      u16::from_be_bytes([body[pos + 6], body[pos + 7]]) as usize;
    let padded = num_reports + (num_reports & 1);
    let consumed = 8 + 2 * padded;
    if consumed > blocks_end - pos {
      return;
    }
    let metrics = &body[pos + 8..pos + 8 + 2 * num_reports];
    f(media_ssrc, begin_seq, num_reports, metrics);
    pos += consumed;
  }
}

fn validate_sdes_body(chunk_count: u8, body: &[u8]) -> bool {
  let mut pos = 0;
  for _ in 0..chunk_count {
    if body.len() - pos < 4 {
      return false;
    }
    pos += 4; // SSRC
    let mut ended = false;
    while pos < body.len() {
      let item_type = body[pos];
      pos += 1;
      if item_type == SDES_END {
        // Align to 4-byte boundary from start of chunk (which is 4-byte aligned in body)
        let rem = pos & 3;
        if rem != 0 {
          let pad = 4 - rem;
          if body.len() - pos < pad {
            return false;
          }
          pos += pad;
        }
        ended = true;
        break;
      }
      if pos >= body.len() {
        return false;
      }
      let item_len = body[pos] as usize;
      pos += 1;
      if body.len() - pos < item_len {
        return false;
      }
      pos += item_len;
    }
    if !ended {
      return false;
    }
  }
  true
}

fn validate_xr_fast_body(body: &[u8]) -> bool {
  if body.len() < 4 {
    return false;
  }
  let mut pos = 4; // sender SSRC
  while pos < body.len() {
    if body.len() - pos < 4 {
      return false;
    }
    let bt = body[pos];
    let block_words =
      u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
    let block_bytes = 4 + block_words * 4;
    if block_bytes > body.len() - pos {
      return false;
    }
    match bt {
      XR_BT_RRTR => {
        // RFC 3611 §4.4: block_length == 2 (8 bytes NTP timestamp)
        if block_words != 2 {
          return false;
        }
      }
      XR_BT_DLRR => {
        // RFC 3611 §4.5: block_length is a multiple of 3 (12 bytes per sub-block)
        if !block_words.is_multiple_of(3) {
          return false;
        }
      }
      _ => return false,
    }
    pos += block_bytes;
  }
  true
}

/// Calls `f` for each sub-packet in a validated fast-path compound RTCP datagram.
#[inline]
pub fn for_each_subpacket<'a>(
  wire: &'a [u8],
  mut f: impl FnMut(SubPacket<'a>),
) {
  let mut off = 0;
  while off + 4 <= wire.len() {
    let b0 = wire[off];
    let padded = (b0 & 0x20) != 0;
    let count = b0 & 0x1F;
    let pt = wire[off + 1];
    let words = u16::from_be_bytes([wire[off + 2], wire[off + 3]]) as usize;
    let pkt_len = (words + 1) * 4;
    if pkt_len > wire.len() - off {
      break;
    }
    let raw_body = &wire[off + 4..off + pkt_len];
    let body = if padded {
      let pad = raw_body.last().copied().unwrap_or(0) as usize;
      if pad == 0 || pad > raw_body.len() {
        break;
      }
      &raw_body[..raw_body.len() - pad]
    } else {
      raw_body
    };
    f(SubPacket { pt, count, body });
    off += pkt_len;
  }
}

/// Parsed fields of a Sender Report (excluding report blocks).
#[derive(Debug, Clone, Copy)]
pub struct SrHeader {
  /// Sender SSRC.
  pub ssrc: u32,
  /// 64-bit NTP timestamp.
  pub ntp_time: u64,
  /// 32-bit RTP timestamp.
  pub rtp_time: u32,
  /// Sender's packet count.
  pub packet_count: u32,
  /// Sender's octet count.
  pub octet_count: u32,
}

/// Parses an SR header from `sub.body` (when `sub.pt == PT_SR`).
#[inline]
pub fn parse_sr_header(body: &[u8]) -> Option<SrHeader> {
  if body.len() < 24 {
    return None;
  }
  Some(SrHeader {
    ssrc: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
    ntp_time: u64::from_be_bytes([
      body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
    ]),
    rtp_time: u32::from_be_bytes([body[12], body[13], body[14], body[15]]),
    packet_count: u32::from_be_bytes([body[16], body[17], body[18], body[19]]),
    octet_count: u32::from_be_bytes([body[20], body[21], body[22], body[23]]),
  })
}

/// Parses the 4-byte sender/reporter SSRC from an SR, RR, or XR body.
#[inline]
pub fn parse_ssrc(body: &[u8]) -> Option<u32> {
  if body.len() < 4 {
    return None;
  }
  Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

/// Decodes a single 24-byte RFC 3550 §6.4.1 Reception Report block on the stack.
#[inline]
pub fn decode_report_block(b: &[u8]) -> ReceptionReport {
  let ssrc = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
  let fraction_lost = b[4];
  let total_lost = ((b[5] as u32) << 16) | ((b[6] as u32) << 8) | (b[7] as u32);
  let last_sequence_number = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
  let jitter = u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
  let last_sender_report = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
  let delay = u32::from_be_bytes([b[20], b[21], b[22], b[23]]);
  ReceptionReport {
    ssrc,
    fraction_lost,
    total_lost,
    last_sequence_number,
    jitter,
    last_sender_report,
    delay,
  }
}

/// Iterates over reception report blocks of an SR (`offset = 24`) or RR (`offset = 4`).
#[inline]
pub fn for_each_report_block(
  sub: SubPacket<'_>,
  mut f: impl FnMut(ReceptionReport),
) {
  let start = match sub.pt {
    PT_SR => 24,
    PT_RR => 4,
    _ => return,
  };
  let mut pos = start;
  for _ in 0..sub.count {
    if pos + 24 > sub.body.len() {
      break;
    }
    f(decode_report_block(&sub.body[pos..pos + 24]));
    pos += 24;
  }
}

/// Iterates over SDES items `(chunk_ssrc, item_type, item_bytes)` in an SDES sub-packet.
#[inline]
pub fn for_each_sdes_item<'a>(
  sub: SubPacket<'a>,
  mut f: impl FnMut(u32, u8, &'a [u8]),
) {
  if sub.pt != PT_SDES {
    return;
  }
  let body = sub.body;
  let mut pos = 0;
  for _ in 0..sub.count {
    if body.len() - pos < 4 {
      break;
    }
    let ssrc = u32::from_be_bytes([
      body[pos],
      body[pos + 1],
      body[pos + 2],
      body[pos + 3],
    ]);
    pos += 4;
    while pos < body.len() {
      let item_type = body[pos];
      pos += 1;
      if item_type == SDES_END {
        let rem = pos & 3;
        if rem != 0 {
          pos = (pos + (4 - rem)).min(body.len());
        }
        break;
      }
      if pos >= body.len() {
        return;
      }
      let item_len = body[pos] as usize;
      pos += 1;
      if body.len() - pos < item_len {
        return;
      }
      f(ssrc, item_type, &body[pos..pos + item_len]);
      pos += item_len;
    }
  }
}

/// Iterates over XR blocks in an XR sub-packet, yielding RRTR NTP timestamps and DLRR sub-blocks.
#[inline]
pub fn for_each_xr_block(
  sub: SubPacket<'_>,
  mut on_rrtr: impl FnMut(u32, u64),
  mut on_dlrr: impl FnMut(u32, u32, u32, u32),
) {
  if sub.pt != PT_XR || sub.body.len() < 4 {
    return;
  }
  let sender_ssrc =
    u32::from_be_bytes([sub.body[0], sub.body[1], sub.body[2], sub.body[3]]);
  let mut pos = 4;
  while pos + 4 <= sub.body.len() {
    let bt = sub.body[pos];
    let block_words =
      u16::from_be_bytes([sub.body[pos + 2], sub.body[pos + 3]]) as usize;
    let block_bytes = 4 + block_words * 4;
    if block_bytes > sub.body.len() - pos {
      break;
    }
    let payload = &sub.body[pos + 4..pos + block_bytes];
    match bt {
      XR_BT_RRTR if payload.len() >= 8 => {
        let ntp = u64::from_be_bytes([
          payload[0], payload[1], payload[2], payload[3], payload[4],
          payload[5], payload[6], payload[7],
        ]);
        on_rrtr(sender_ssrc, ntp);
      }
      XR_BT_DLRR => {
        let mut i = 0;
        while i + 12 <= payload.len() {
          let ssrc = u32::from_be_bytes([
            payload[i],
            payload[i + 1],
            payload[i + 2],
            payload[i + 3],
          ]);
          let last_rr = u32::from_be_bytes([
            payload[i + 4],
            payload[i + 5],
            payload[i + 6],
            payload[i + 7],
          ]);
          let dlrr = u32::from_be_bytes([
            payload[i + 8],
            payload[i + 9],
            payload[i + 10],
            payload[i + 11],
          ]);
          on_dlrr(sender_ssrc, ssrc, last_rr, dlrr);
          i += 12;
        }
      }
      _ => {}
    }
    pos += block_bytes;
  }
}
