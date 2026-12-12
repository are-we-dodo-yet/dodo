//! NACK interceptors (internal module).
//!
//! `NackGeneratorInterceptor` and `NackResponderInterceptor` are re-exported from the crate
//! root, where the user-facing documentation and examples live so that rustdoc renders them.
//!
//! # References
//!
//! - [RFC 4585](https://datatracker.ietf.org/doc/html/rfc4585) - RTP/AVPF (NACK feedback)
//! - [RFC 4588](https://datatracker.ietf.org/doc/html/rfc4588) - RTP Retransmission (RTX)
pub(crate) mod generator;
pub(crate) mod receive_log;
pub(crate) mod responder;
pub(crate) mod send_buffer;

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use shared::TransportContext;

use crate::Attribute;
use crate::AttributedPacket;
use crate::Packet;
use crate::TaggedPacket;
use crate::stream_info::StreamInfo;

/// What a session description negotiated for retransmission (RFC 4588), told to the NACK
/// interceptors while they run.
///
/// It travels as an [`Attribute::Custom`] on an empty RTCP packet written into the chain
/// ([`NackControl::into_packet`]). Each NACK interceptor reads what is its own and hands the
/// packet on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NackControl {
  /// The `rtx-time` (RFC 4588 8.1) this endpoint announced for its retransmission format
  /// `payload_type_rtx`: how long the [`NackResponderInterceptor`](crate::NackResponderInterceptor)
  /// keeps a sent packet of a stream repaired under that payload type available. It replaces
  /// the builder's `with_max_packet_age` for those streams; `None` returns them to it.
  LocalRtxTime {
    /// The payload type of the retransmission format.
    payload_type_rtx: u8,
    /// The announced `rtx-time`.
    rtx_time: Option<Duration>,
  },
  /// The `rtx-time` the remote endpoint announced for its retransmission format
  /// `payload_type_rtx`: past it the remote sender no longer has the packet, so the
  /// [`NackGeneratorInterceptor`](crate::NackGeneratorInterceptor) stops asking for a packet
  /// of a stream repaired under that payload type that has been missing for longer, or for
  /// longer than the builder's `with_max_packet_age`, whichever is shorter. `None` leaves
  /// the builder's value alone.
  RemoteRtxTime {
    /// The payload type of the retransmission format.
    payload_type_rtx: u8,
    /// The announced `rtx-time`.
    rtx_time: Option<Duration>,
  },
  /// The oldest sequence number of the remote stream `media_ssrc` that the receiving
  /// application can still use (RFC 4588 6.3: "the receiver should generally assess whether
  /// the retransmitted packet would still be useful at the time it is received"): its video
  /// pipeline released or gave up every frame before it. The
  /// [`NackGeneratorInterceptor`](crate::NackGeneratorInterceptor) asks for no missing packet
  /// older than `oldest_useful` from then on, and forgets the requests it had for them. A
  /// request for them that the [`RtcpSessionInterceptor`](crate::RtcpSessionInterceptor)
  /// still holds for its next packet (RFC 4585 3.5.2: early feedback is rate-limited, and
  /// what is stored is sent only if it is still useful) is dropped there as well, so no
  /// NACK that leaves after the horizon was given names a packet behind it.
  /// `None` removes the horizon. Sequence numbers compare with wrap-around (RFC 3550 A.1):
  /// a packet up to 32767 behind the horizon is older; the application moves the horizon
  /// on as it plays out, so it never lags that far.
  Horizon {
    /// The SSRC of the remote stream.
    media_ssrc: u32,
    /// The oldest sequence number still useful.
    oldest_useful: Option<u16>,
  },
}

impl NackControl {
  /// The packet that carries this to the NACK interceptors when written into the chain at
  /// `now`.
  pub fn into_packet(self, now: Instant) -> TaggedPacket {
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![]))
        .with(Attribute::Custom(Arc::new(self))),
    }
  }
}

/// Whether `sequence_number` comes before `horizon` (RFC 3550 A.1 wrap-around: up to 32767
/// behind it).
pub(crate) fn older_than(sequence_number: u16, horizon: u16) -> bool {
  (1..0x8000).contains(&horizon.wrapping_sub(sequence_number))
}

/// Check if a stream supports NACK feedback.
///
/// Returns `true` if the stream has an RTCPFeedback entry with `type: "nack"`
/// and empty `parameter`.
pub(crate) fn stream_supports_nack(info: &StreamInfo) -> bool {
  info
    .rtcp_feedback
    .iter()
    .any(|fb| fb.typ == "nack" && fb.parameter.is_empty())
}

/// Whether a lost packet of the stream can be repaired by RTX (RFC 4588): `nack` was
/// negotiated and the stream has an RTX stream. RFC 8854 section 8 prefers "RTX [RFC4588] or
/// Flexible FEC's retransmission mode" to FEC; a retransmission on the media SSRC is neither.
pub(crate) fn stream_supports_rtx_repair(info: &StreamInfo) -> bool {
  stream_supports_nack(info) && info.ssrc_rtx.is_some()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::stream_info::RTCPFeedback;

  #[test]
  fn test_stream_supports_nack() {
    // Stream with nack support
    let info_with_nack = StreamInfo {
      ssrc: 12345,
      rtcp_feedback: vec![RTCPFeedback {
        typ: "nack".to_string(),
        parameter: "".to_string(),
      }],
      ..Default::default()
    };
    assert!(stream_supports_nack(&info_with_nack));

    // Stream with nack-pli (not generic nack)
    let info_with_nack_pli = StreamInfo {
      ssrc: 12345,
      rtcp_feedback: vec![RTCPFeedback {
        typ: "nack".to_string(),
        parameter: "pli".to_string(),
      }],
      ..Default::default()
    };
    assert!(!stream_supports_nack(&info_with_nack_pli));

    // Stream without nack
    let info_without_nack = StreamInfo {
      ssrc: 12345,
      rtcp_feedback: vec![RTCPFeedback {
        typ: "goog-remb".to_string(),
        parameter: "".to_string(),
      }],
      ..Default::default()
    };
    assert!(!stream_supports_nack(&info_without_nack));

    // Stream with no feedback
    let info_no_feedback = StreamInfo {
      ssrc: 12345,
      rtcp_feedback: vec![],
      ..Default::default()
    };
    assert!(!stream_supports_nack(&info_no_feedback));
  }
}
