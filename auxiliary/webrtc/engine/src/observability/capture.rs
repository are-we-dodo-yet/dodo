//! Decrypted packet capture: the plaintext of a call, for debugging.
//!
//! **This exposes plaintext.** With capture on, the connection hands the application every RTP
//! and RTCP packet after SRTP has decrypted it (inbound) or before SRTP encrypts it (outbound),
//! and every SCTP packet (data channel messages, DCEP) as DTLS carries it, decrypted or about
//! to be encrypted. It is off by default, it is turned on only by
//! [`RTCPeerConnection::enable_plaintext_capture`], and no behaviour profile, setting or
//! feature turns it on. Whatever the application writes the packets to (a pcapng file:
//! `rtci_stream_driver::pcapng`) holds the call's media and messages in the clear.
//!
//! [`RTCPeerConnection::enable_plaintext_capture`]: crate::peer_connection::RTCPeerConnection::enable_plaintext_capture

use std::collections::VecDeque;
use std::time::Instant;

use bytes::Bytes;
use shared::TransportContext;

/// Which way a captured packet went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RTCCaptureDirection {
  /// Received from the peer (after decryption).
  Inbound,
  /// Sent to the peer (before encryption).
  Outbound,
}

/// What a captured packet is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RTCCapturedKind {
  /// An RTP packet: header, extensions and payload as SRTP protects them (an inbound packet
  /// is serialized again from the packet the engine parsed; its bytes are the same but for
  /// the padding of header extensions).
  Rtp,
  /// An RTCP compound packet (inbound: serialized again from the packets the engine parsed).
  Rtcp,
  /// An SCTP packet, the plaintext of a DTLS record (RFC 8261).
  Sctp,
}

/// A plaintext packet of the connection ([`RTCPeerConnection::poll_plaintext_capture`]).
///
/// [`RTCPeerConnection::poll_plaintext_capture`]: crate::peer_connection::RTCPeerConnection::poll_plaintext_capture
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RTCCapturedPacket {
  /// The instant the application passed with the datagram (inbound) or with the call that
  /// sent it (outbound).
  pub now: Instant,
  /// Received or sent.
  pub direction: RTCCaptureDirection,
  /// RTP, RTCP or SCTP.
  pub kind: RTCCapturedKind,
  /// The 5-tuple: for an inbound packet the datagram's own; for an outbound one the
  /// transport's selected candidate pair (`local_addr` this side's candidate, `peer_addr`
  /// the remote's), or unspecified addresses while none is selected. An inbound packet the
  /// engine held and released outside a datagram's read (on a timer or an event) has
  /// unspecified addresses.
  pub transport: TransportContext,
  /// The plaintext.
  pub data: Bytes,
}

/// The captured packets a connection holds until the application drains them.
#[derive(Debug)]
pub(crate) struct CaptureQueue {
  capacity: usize,
  packets: VecDeque<RTCCapturedPacket>,
  dropped: u64,
}

impl CaptureQueue {
  pub(crate) fn new(capacity: usize) -> Self {
    Self {
      capacity: capacity.max(1),
      packets: VecDeque::new(),
      dropped: 0,
    }
  }

  /// Queues `packet`, or counts it dropped when the queue is full.
  pub(crate) fn push(&mut self, packet: RTCCapturedPacket) {
    if self.packets.len() >= self.capacity {
      self.dropped += 1;
    } else {
      self.packets.push_back(packet);
    }
  }

  pub(crate) fn pop(&mut self) -> Option<RTCCapturedPacket> {
    self.packets.pop_front()
  }

  pub(crate) fn dropped(&self) -> u64 {
    self.dropped
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_full_capture_queue_drops_the_newest_and_counts_it() {
    let now = Instant::now();
    let packet = |byte: u8| RTCCapturedPacket {
      now,
      direction: RTCCaptureDirection::Inbound,
      kind: RTCCapturedKind::Sctp,
      transport: TransportContext::default(),
      data: Bytes::from(vec![byte]),
    };
    let mut queue = CaptureQueue::new(2);
    for byte in 0..5 {
      queue.push(packet(byte));
    }
    assert_eq!(queue.dropped(), 3);
    assert_eq!(queue.pop(), Some(packet(0)));
    queue.push(packet(9));
    assert_eq!(queue.pop(), Some(packet(1)));
    assert_eq!(queue.pop(), Some(packet(9)));
    assert_eq!(queue.pop(), None);
    // A capacity of 0 holds one packet.
    let mut queue = CaptureQueue::new(0);
    queue.push(packet(1));
    queue.push(packet(2));
    assert_eq!((queue.pop(), queue.dropped()), (Some(packet(1)), 1));
  }
}
