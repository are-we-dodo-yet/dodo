use std::time::Instant;

use bytes::Bytes;
use bytes::BytesMut;
use datachannel::data_channel::DataChannelMessage;
use interceptor::Packet;
use shared::TransportContext;
use shared::marshal::MarshalSize;

use crate::data_channel::RTCDataChannelId;
use crate::data_channel::message::RTCDataChannelMessage;
use crate::media_stream::track::MediaStreamTrackId;

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum DataChannelEvent {
  /// The peer opened the channel in-band (W3C 6.2.3 "announce the data channel instance"):
  /// the application's `datachannel` event, right before `Open`.
  Announced,
  Open,
  Message(RTCDataChannelMessage),
  Close,
}

#[derive(Debug, Clone)]
pub(crate) struct ApplicationMessage {
  pub(crate) data_channel_id: RTCDataChannelId,
  pub(crate) data_channel_event: DataChannelEvent,
}

#[derive(Debug, Clone)]
pub(crate) struct TrackPacket {
  pub(crate) track_id: MediaStreamTrackId,
  pub(crate) packet: Packet,
}

#[derive(Debug, Clone)]
pub(crate) enum STUNMessage {
  Raw(BytesMut),
}

#[derive(Debug, Clone)]
pub(crate) enum DTLSMessage {
  Raw(BytesMut),
  /// Outbound SCTP packet carried as immutable [`Bytes`] directly into DTLS encryption,
  /// avoiding a `BytesMut::from` copy per packet.
  RawBytes(Bytes),
  /// A DTLS datagram of the association a new one replaced (RFC 8842 section 5.5: "each
  /// endpoint needs to be prepared to receive data on both the new and old DTLS associations
  /// as long as both are alive"). Read: it arrived on a local transport address of the
  /// replaced association, which the new one cannot use (section 5.1: "the only way to
  /// demultiplex packets ... is on the basis of the 5-tuple"); written: the replaced
  /// association's `close_notify`, sent on its path. Only the ICE and DTLS handlers see it.
  PreviousAssociation(BytesMut),
  /// A protected DTLS datagram that arrived on a UDP 5-tuple both the replaced association
  /// and the new one may use (`handler::previous_association_path`): read by the replaced
  /// association if it takes it, else by the current one. Read only.
  PreviousPath(BytesMut),
  Sctp(DataChannelMessage),
  DataChannel(ApplicationMessage),
}

#[derive(Debug, Clone)]
pub(crate) enum RTPMessage {
  Raw(BytesMut),
  /// Decrypted, framing-validated compound RTCP bytes flowing between `SrtpHandler` and
  /// `InterceptorHandler` without intermediate `Vec<Box<dyn rtcp::Packet>>` boxing.
  RawRtcp(BytesMut),
  Packet(Packet),
  TrackPacket(TrackPacket),
  /// RTCP an interceptor instance of RTP session (transport) `.0` wrote, on its way from the
  /// interceptor chain to the transport it goes down; the transport's handlers only ever
  /// see it as [`Self::Packet`].
  SessionRtcp(usize, Vec<Box<dyn rtcp::Packet>>),
}

#[derive(Debug, Clone)]
pub(crate) enum RTCMessageInternal {
  Raw(BytesMut),
  Stun(STUNMessage),
  Dtls(DTLSMessage),
  Rtp(RTPMessage),
}

impl RTCMessageInternal {
  /// Returns the size in bytes of the message payload.
  pub(crate) fn len(&self) -> usize {
    match self {
      RTCMessageInternal::Raw(bytes) => bytes.len(),
      RTCMessageInternal::Stun(STUNMessage::Raw(bytes)) => bytes.len(),
      RTCMessageInternal::Dtls(msg) => match msg {
        DTLSMessage::Raw(bytes)
        | DTLSMessage::PreviousAssociation(bytes)
        | DTLSMessage::PreviousPath(bytes) => bytes.len(),
        DTLSMessage::RawBytes(bytes) => bytes.len(),
        DTLSMessage::Sctp(dcm) => dcm.payload.len(),
        DTLSMessage::DataChannel(app_msg) => {
          match &app_msg.data_channel_event {
            DataChannelEvent::Announced
            | DataChannelEvent::Open
            | DataChannelEvent::Close => 0,
            DataChannelEvent::Message(rtc_dcm) => rtc_dcm.data.len(),
          }
        }
      },
      RTCMessageInternal::Rtp(msg) => match msg {
        RTPMessage::Raw(bytes) | RTPMessage::RawRtcp(bytes) => bytes.len(),
        RTPMessage::Packet(packet) => match packet {
          // RTP header is typically 12 bytes + CSRC + extensions
          Packet::Rtp(rtp) => rtp.marshal_size(),
          // For RTCP, estimate based on packet count (typically 24-32 bytes per packet)
          Packet::Rtcp(rtcp_packets) => {
            let mut rtcp_packet_size = 0;
            for rtcp_packet in rtcp_packets {
              rtcp_packet_size += rtcp_packet.marshal_size();
            }
            rtcp_packet_size
          }
          _ => 0, // Future Packet variants: size unknown; treat as 0 for accounting.
        },
        RTPMessage::SessionRtcp(_, rtcp_packets) => rtcp_packets
          .iter()
          .map(|rtcp_packet| rtcp_packet.marshal_size())
          .sum(),
        RTPMessage::TrackPacket(tp) => match &tp.packet {
          Packet::Rtp(rtp) => rtp.marshal_size(),
          Packet::Rtcp(rtcp_packets) => {
            let mut rtcp_packet_size = 0;
            for rtcp_packet in rtcp_packets {
              rtcp_packet_size += rtcp_packet.marshal_size();
            }
            rtcp_packet_size
          }
          _ => 0,
        },
      },
    }
  }
}

pub(crate) struct TaggedRTCMessageInternal {
  pub(crate) now: Instant,
  pub(crate) transport: TransportContext,
  pub(crate) message: RTCMessageInternal,
}
