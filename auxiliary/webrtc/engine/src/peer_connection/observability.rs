//! The connection's side of [`crate::observability`]: the event log and plaintext capture
//! switches, and the points of the pipeline that feed them.

use std::collections::VecDeque;
use std::time::Instant;

use ::interceptor::Packet;
use bytes::Bytes;
use shared::TransportContext;
use shared::TransportProtocol;
use shared::error::Result;
use shared::marshal::Marshal;

use super::RTCPeerConnection;
use crate::observability::RTCCaptureDirection;
use crate::observability::RTCCapturedKind;
use crate::observability::RTCCapturedPacket;
use crate::observability::RTCEventLogEvent;
use crate::observability::RTCEventLogRecord;
use crate::observability::capture::CaptureQueue;
use crate::observability::event_log::EventLogQueue;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::handler::transport_set::TransportId;
use crate::peer_connection::message::internal::DTLSMessage;
use crate::peer_connection::message::internal::RTCMessageInternal;
use crate::peer_connection::message::internal::RTPMessage;
use crate::peer_connection::message::internal::TaggedRTCMessageInternal;
use crate::peer_connection::sdp::RTCSdpType;

/// Where in the pipeline a capture point sits: what it takes from the messages passing it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturePoint {
  /// Between SRTP and the interceptors: RTP and RTCP in the clear.
  Srtp,
  /// Between DTLS and SCTP: the plaintext of DTLS records, SCTP packets.
  Dtls,
}

impl RTCPeerConnection {
  /// Turns the event log on (or starts it over): from now on the connection keeps a record of
  /// what happens to it, at most `capacity` records until the application drains them
  /// ([`Self::poll_event_log`]); past that it counts what it drops and says so in the log
  /// (`RecordsDropped`). Record times are measured from `start`, an instant of the
  /// application's clock (the engine reads none); for a log written to a file, give the
  /// wall-clock time of `start` to
  /// [`encode_event_log_header`](crate::observability::encode_event_log_header).
  ///
  /// The log holds state changes, candidate pair changes (types and address families, no
  /// addresses), descriptions applied or refused, key frame requests and congestion
  /// decisions; no payload, address or key. `docs/observability.md` lists the records.
  /// Off by default; while off nothing is built and the cost is a branch per event.
  pub fn enable_event_log(&mut self, start: Instant, capacity: usize) {
    self.pipeline_context.observability.event_log =
      Some(Box::new(EventLogQueue::new(start, capacity)));
  }

  /// Turns the event log off and discards what it held.
  pub fn disable_event_log(&mut self) {
    self.pipeline_context.observability.event_log = None;
  }

  /// The next record of the event log, oldest first; `None` when there is none (or the log
  /// is off). Drain it after each `poll_event` loop, like the connection's other queues.
  pub fn poll_event_log(&mut self) -> Option<RTCEventLogRecord> {
    self
      .pipeline_context
      .observability
      .event_log
      .as_mut()?
      .pop()
  }

  /// Turns plaintext capture on: from now on the connection keeps a copy of every RTP and
  /// RTCP packet it decrypts or is about to encrypt, and of every SCTP packet DTLS carries
  /// for it, at most `capacity` of them until the application drains them
  /// ([`Self::poll_plaintext_capture`]); past that it drops the newest and counts them
  /// ([`Self::plaintext_capture_dropped`]).
  ///
  /// **This hands the application the call's plaintext**: media, data channel messages,
  /// RTCP. Whatever it is written to is as sensitive as the call. It is for debugging (a
  /// pcapng file for Wireshark: `rtci_stream_driver::pcapng`); it is off by default, and no
  /// behaviour profile, setting or feature turns it on. While off the cost is a branch per
  /// batch of packets.
  pub fn enable_plaintext_capture(&mut self, capacity: usize) {
    self.pipeline_context.observability.capture =
      Some(Box::new(CaptureQueue::new(capacity)));
  }

  /// Turns plaintext capture off and discards the packets it held.
  pub fn disable_plaintext_capture(&mut self) {
    self.pipeline_context.observability.capture = None;
  }

  /// The next captured plaintext packet, oldest first; `None` when there is none (or capture
  /// is off).
  pub fn poll_plaintext_capture(&mut self) -> Option<RTCCapturedPacket> {
    self.pipeline_context.observability.capture.as_mut()?.pop()
  }

  /// How many packets plaintext capture dropped for want of room since it was turned on.
  pub fn plaintext_capture_dropped(&self) -> u64 {
    self
      .pipeline_context
      .observability
      .capture
      .as_deref()
      .map_or(0, CaptureQueue::dropped)
  }

  /// An event leaves for the application: the log keeps what it records of it.
  pub(crate) fn observe_event(&mut self, event: &RTCPeerConnectionEvent) {
    if !self.pipeline_context.observability.wants_events() {
      return;
    }
    if let Some(record) = RTCEventLogEvent::of_event(event) {
      let now = self.pipeline_context.now;
      self.pipeline_context.observability.record(now, record);
    }
  }

  /// The application set a description, at `now`, of the type it gave.
  pub(crate) fn observe_description(
    &mut self,
    now: Instant,
    local: bool,
    sdp_type: RTCSdpType,
    result: &Result<()>,
  ) {
    if !self.pipeline_context.observability.wants_events() {
      return;
    }
    self.pipeline_context.observability.record(
      now,
      RTCEventLogEvent::Description {
        local,
        sdp_type,
        error: result.as_ref().err().map(ToString::to_string),
      },
    );
  }

  /// Copies the plaintext among `messages`, which just came up the pipeline past `point`,
  /// addressed with `arrival`, the 5-tuple of the datagram whose read is being pumped.
  ///
  /// The messages' own contexts cannot say: the ICE handler hands DTLS, and what DTLS
  /// carries, an unspecified context (the association is tunneled, bound to the ICE transport
  /// and not to a 5-tuple), and SRTP keeps the one it was given. Outside a datagram's read
  /// (packets held and released on a timer or an event) the messages' own, unspecified,
  /// context stays.
  pub(crate) fn capture_inbound(
    &mut self,
    point: CapturePoint,
    arrival: Option<TransportContext>,
    messages: &VecDeque<TaggedRTCMessageInternal>,
  ) {
    let Some(capture) = self.pipeline_context.observability.capture.as_mut()
    else {
      return;
    };
    for message in messages {
      if let Some((kind, data)) = plaintext_of(point, &message.message) {
        capture.push(RTCCapturedPacket {
          now: message.now,
          direction: RTCCaptureDirection::Inbound,
          kind,
          transport: arrival.unwrap_or(message.transport),
          data,
        });
      }
    }
  }

  /// Copies the plaintext among `messages`, which are about to go down transport `id`'s
  /// pipeline past `point`, addressed with the transport's selected candidate pair.
  pub(crate) fn capture_outbound(
    &mut self,
    id: TransportId,
    point: CapturePoint,
    messages: &VecDeque<TaggedRTCMessageInternal>,
  ) {
    if self.pipeline_context.observability.capture.is_none()
      || messages.is_empty()
    {
      return;
    }
    let transport = self.selected_path_of(id);
    let Some(capture) = self.pipeline_context.observability.capture.as_mut()
    else {
      return;
    };
    for message in messages {
      if let Some((kind, data)) = plaintext_of(point, &message.message) {
        capture.push(RTCCapturedPacket {
          now: message.now,
          direction: RTCCaptureDirection::Outbound,
          kind,
          transport,
          data,
        });
      }
    }
  }

  /// Transport `id`'s selected candidate pair as a 5-tuple; unspecified while there is none.
  fn selected_path_of(&self, id: TransportId) -> TransportContext {
    let agent = &self.ice_transport_of(id).agent;
    match agent.get_selected_candidate_pair() {
      Some((local, remote)) => TransportContext {
        local_addr: local.addr(),
        peer_addr: remote.addr(),
        transport_protocol: if local.network_type().is_tcp() {
          TransportProtocol::TCP
        } else {
          TransportProtocol::UDP
        },
        ecn: None,
      },
      None => TransportContext::default(),
    }
  }
}

/// The plaintext a message passing `point` carries, if it is one that point captures.
fn plaintext_of(
  point: CapturePoint,
  message: &RTCMessageInternal,
) -> Option<(RTCCapturedKind, Bytes)> {
  match (point, message) {
    (
      CapturePoint::Srtp,
      RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(packet))),
    ) => Some((RTCCapturedKind::Rtp, packet.marshal().ok()?.freeze())),
    (
      CapturePoint::Srtp,
      RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(packets))),
    ) if !packets.is_empty() => Some((
      RTCCapturedKind::Rtcp,
      rtcp::packet::marshal(packets).ok()?.freeze(),
    )),
    (CapturePoint::Srtp, RTCMessageInternal::Rtp(RTPMessage::RawRtcp(raw)))
      if !raw.is_empty() =>
    {
      Some((RTCCapturedKind::Rtcp, Bytes::copy_from_slice(raw)))
    }
    (
      CapturePoint::Dtls,
      RTCMessageInternal::Dtls(DTLSMessage::Raw(packet)),
    ) => Some((RTCCapturedKind::Sctp, Bytes::copy_from_slice(packet))),
    (
      CapturePoint::Dtls,
      RTCMessageInternal::Dtls(DTLSMessage::RawBytes(packet)),
    ) => Some((RTCCapturedKind::Sctp, packet.clone())),
    _ => None,
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use bytes::BytesMut;

  use super::*;
  use crate::observability::RTCEventLogReader;
  use crate::observability::encode_event_log_header;
  use crate::peer_connection::RTCPeerConnectionBuilder;
  use crate::peer_connection::state::RTCSignalingState;

  fn drain(pc: &mut RTCPeerConnection) -> Vec<RTCEventLogRecord> {
    use sansio::Protocol;
    while pc.poll_event().is_some() {}
    std::iter::from_fn(|| pc.poll_event_log()).collect()
  }

  /// An offer set locally: the description, the signaling state it moved to and the
  /// negotiation-needed event the data channel caused are in the log, at the instants the
  /// application gave, and they survive the encoding.
  #[test]
  fn a_local_offer_is_logged_at_the_given_instants() -> Result<()> {
    let start = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new().build(start)?;
    pc.enable_event_log(start, 64);
    pc.create_data_channel("log", None)?;
    let records = drain(&mut pc);
    assert!(
      records
        .iter()
        .any(|r| r.event == RTCEventLogEvent::NegotiationNeeded),
      "{records:?}"
    );

    let offer = pc.create_offer(None)?;
    let later = start + Duration::from_millis(250);
    pc.set_local_description(later, offer)?;
    let records = drain(&mut pc);
    let description = records
      .iter()
      .find(|r| matches!(r.event, RTCEventLogEvent::Description { .. }))
      .expect("the description is logged");
    assert_eq!(description.at, Duration::from_millis(250));
    assert_eq!(
      description.event,
      RTCEventLogEvent::Description {
        local: true,
        sdp_type: RTCSdpType::Offer,
        error: None,
      }
    );
    assert!(
      records.iter().any(|r| r.event
        == RTCEventLogEvent::SignalingState(RTCSignalingState::HaveLocalOffer)),
      "{records:?}"
    );

    let mut log = encode_event_log_header(None);
    for record in &records {
      record.encode(&mut log);
    }
    let decoded: Vec<_> = RTCEventLogReader::new(&log)
      .unwrap()
      .map(|r| r.unwrap())
      .collect();
    assert_eq!(decoded, records);
    Ok(())
  }

  /// A refused description is logged with the reason; with the log off nothing is kept, and
  /// turning it off discards what it held.
  #[test]
  fn a_refused_description_is_logged_and_an_off_log_keeps_nothing() -> Result<()>
  {
    let start = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new().build(start)?;
    // A well-formed answer while the connection is stable, with no offer out: refused.
    let mut other = RTCPeerConnectionBuilder::new().build(start)?;
    other.create_data_channel("x", None)?;
    let answer = crate::peer_connection::sdp::RTCSessionDescription::answer(
      other.create_offer(None)?.sdp,
    )?;
    assert!(pc.set_remote_description(start, answer.clone()).is_err());
    assert_eq!(pc.poll_event_log(), None, "off: nothing kept");

    pc.enable_event_log(start, 8);
    assert!(pc.set_remote_description(start, answer).is_err());
    let record = pc.poll_event_log().expect("the refusal is logged");
    match record.event {
      RTCEventLogEvent::Description {
        local: false,
        sdp_type: RTCSdpType::Answer,
        error: Some(error),
      } => assert!(!error.is_empty()),
      other => panic!("unexpected record {other:?}"),
    }

    pc.create_data_channel("x", None)?;
    use sansio::Protocol;
    while pc.poll_event().is_some() {}
    pc.disable_event_log();
    assert_eq!(pc.poll_event_log(), None);
    Ok(())
  }

  /// Capture takes RTP and RTCP at the SRTP point and SCTP at the DTLS point, nothing else,
  /// and only while it is on.
  #[test]
  fn capture_points_take_their_own_plaintext() -> Result<()> {
    let now = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new().build(now)?;
    let message = |message| TaggedRTCMessageInternal {
      now,
      transport: TransportContext::default(),
      message,
    };
    let rtp = ::rtp::Packet {
      header: ::rtp::header::Header {
        version: 2,
        payload_type: 96,
        sequence_number: 7,
        ssrc: 0x1234,
        ..Default::default()
      },
      payload: Bytes::from_static(b"media"),
    };
    let rtp_bytes = rtp.marshal()?.freeze();
    let rtcp: Vec<Box<dyn ::rtcp::Packet>> = vec![Box::new(
            ::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication {
                sender_ssrc: 1,
                media_ssrc: 0x1234,
            },
        )];
    let rtcp_bytes = ::rtcp::packet::marshal(&rtcp)?.freeze();
    let messages: VecDeque<_> = [
      message(RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
        rtp,
      )))),
      message(RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(
        rtcp,
      )))),
      // The attribute carrier is no packet.
      message(RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(
        vec![],
      )))),
      message(RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(
        &b"sctp"[..],
      )))),
      message(RTCMessageInternal::Rtp(RTPMessage::Raw(BytesMut::from(
        &b"srtp"[..],
      )))),
    ]
    .into_iter()
    .collect();

    pc.capture_inbound(CapturePoint::Srtp, None, &messages);
    assert_eq!(pc.poll_plaintext_capture(), None, "off: nothing kept");

    pc.enable_plaintext_capture(16);
    pc.capture_inbound(CapturePoint::Srtp, None, &messages);
    pc.capture_inbound(CapturePoint::Dtls, None, &messages);
    let default = pc.pipeline_context.transports.default_id();
    pc.capture_outbound(default, CapturePoint::Dtls, &messages);
    let captured: Vec<_> = std::iter::from_fn(|| pc.poll_plaintext_capture())
      .map(|p| (p.direction, p.kind, p.data))
      .collect();
    assert_eq!(
      captured,
      vec![
        (
          RTCCaptureDirection::Inbound,
          RTCCapturedKind::Rtp,
          rtp_bytes
        ),
        (
          RTCCaptureDirection::Inbound,
          RTCCapturedKind::Rtcp,
          rtcp_bytes
        ),
        (
          RTCCaptureDirection::Inbound,
          RTCCapturedKind::Sctp,
          Bytes::from_static(b"sctp")
        ),
        (
          RTCCaptureDirection::Outbound,
          RTCCapturedKind::Sctp,
          Bytes::from_static(b"sctp")
        ),
      ]
    );
    assert_eq!(pc.plaintext_capture_dropped(), 0);
    pc.disable_plaintext_capture();
    pc.capture_inbound(CapturePoint::Dtls, None, &messages);
    assert_eq!(pc.poll_plaintext_capture(), None);
    Ok(())
  }

  /// An inbound packet is addressed with the datagram it came in (the messages past ICE
  /// carry an unspecified context); without one, with the message's own.
  #[test]
  fn inbound_capture_takes_the_datagrams_five_tuple() -> Result<()> {
    let now = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new().build(now)?;
    pc.enable_plaintext_capture(16);
    let messages: VecDeque<_> = [TaggedRTCMessageInternal {
      now,
      transport: TransportContext::default(),
      message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(
        &b"sctp"[..],
      ))),
    }]
    .into_iter()
    .collect();
    let arrival = TransportContext {
      local_addr: "10.0.0.2:5000".parse()?,
      peer_addr: "10.0.0.1:5000".parse()?,
      ecn: None,
      transport_protocol: TransportProtocol::UDP,
    };
    pc.capture_inbound(CapturePoint::Dtls, Some(arrival), &messages);
    pc.capture_inbound(CapturePoint::Dtls, None, &messages);
    let transports: Vec<_> = std::iter::from_fn(|| pc.poll_plaintext_capture())
      .map(|p| p.transport)
      .collect();
    assert_eq!(transports, vec![arrival, TransportContext::default()]);
    Ok(())
  }

  /// No behaviour profile turns capture or the log on: a connection built with each of them
  /// captures nothing and logs nothing until the application asks.
  #[test]
  fn no_profile_turns_capture_or_the_log_on() -> Result<()> {
    use crate::peer_connection::configuration::BehaviourProfile;
    use crate::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    for profile in [
      BehaviourProfile::Rfc,
      BehaviourProfile::StrictRfc,
      BehaviourProfile::Chrome,
      BehaviourProfile::Performance,
    ] {
      let now = Instant::now();
      let mut builder =
        SettingEngineBuilder::default().with_behaviour_profile(profile);
      #[cfg(not(feature = "ecdsa-rfc6979"))]
      {
        builder = builder.with_deterministic_ecdsa(false);
      }
      let pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(builder.build())
        .build(now)?;
      assert!(
        pc.pipeline_context.observability.capture.is_none()
          && pc.pipeline_context.observability.event_log.is_none(),
        "{profile:?}"
      );
    }
    Ok(())
  }
}
