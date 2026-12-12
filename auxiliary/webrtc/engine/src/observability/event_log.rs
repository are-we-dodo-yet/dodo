//! The event log: a typed, versioned record stream of what happened to one peer connection, in
//! the spirit of libwebrtc's `RtcEventLog`.
//!
//! The engine fills it with the instants the application passed in (it reads no clock); the
//! application drains it ([`RTCPeerConnection::poll_event_log`]) and writes the records
//! wherever it likes, encoded ([`RTCEventLogRecord::encode`], after an
//! [`encode_event_log_header`]) or not. [`RTCEventLogReader`] decodes a written log. The format
//! is described in `docs/observability.md` and below.
//!
//! # Format, version 1
//!
//! All integers are big-endian unless they are a *varint* (unsigned LEB128, at most ten bytes).
//!
//! ```text
//! header  = magic "RTCIELOG" (8 bytes) | version u16 | start u64 (Unix time in microseconds
//!           the application gave for the log's start instant, 0 when none)
//! record  = kind u8 | length varint | body (length bytes)
//! body    = at varint (microseconds since the log's start instant) | fields of the kind
//! string  = length varint | UTF-8 bytes
//! option  = 0u8 | 1u8 value
//! ```
//!
//! A reader skips a record whose kind it does not know (its length says how far), and ignores
//! the bytes of a body after the fields it knows: a later version adds kinds and appends
//! fields, and never changes the meaning of one that exists. The kinds and their fields are
//! the variants of [`RTCEventLogEvent`], numbered as [`RTCEventLogEvent::kind`] says.
//!
//! The log carries no addresses, ports, ICE credentials, fingerprints or payloads: a candidate
//! is its type, protocol and address family. It does carry error texts the peer may have
//! influenced (a DTLS alert, a TURN error reason).
//!
//! [`RTCPeerConnection::poll_event_log`]: crate::peer_connection::RTCPeerConnection::poll_event_log

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;
use std::time::Instant;

use crate::peer_connection::event::RTCKeyFrameRequestOrigin;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::event::RTCTransportEventKind;
use crate::peer_connection::sdp::RTCSdpType;
use crate::peer_connection::state::RTCIceConnectionState;
use crate::peer_connection::state::RTCIceGatheringState;
use crate::peer_connection::state::RTCPeerConnectionState;
use crate::peer_connection::state::RTCSignalingState;
use crate::peer_connection::transport::RTCDtlsTransportState;
use crate::peer_connection::transport::RTCIceCandidate;
use crate::peer_connection::transport::RTCIceCandidatePair;
use crate::peer_connection::transport::RTCIceCandidateType;
use crate::peer_connection::transport::RTCIceProtocol;
use crate::peer_connection::transport::RTCIceTransportState;
use crate::peer_connection::transport::RTCSctpTransportState;
use crate::rtp_transceiver::RTCRtpSenderId;

/// The first eight bytes of an encoded event log.
pub const EVENT_LOG_MAGIC: [u8; 8] = *b"RTCIELOG";

/// The version of the event log format this crate writes and reads.
pub const EVENT_LOG_VERSION: u16 = 1;

/// The length of an encoded header ([`encode_event_log_header`]).
pub const EVENT_LOG_HEADER_LEN: usize = 18;

/// The header of an encoded event log: magic, [`EVENT_LOG_VERSION`] and the Unix time, in
/// microseconds, of the log's start instant (`None` writes 0: unknown). The engine reads no
/// wall clock, so the application gives it: the instant it passed to
/// [`RTCPeerConnection::enable_event_log`](crate::peer_connection::RTCPeerConnection::enable_event_log),
/// as wall-clock time.
pub fn encode_event_log_header(start_unix_micros: Option<u64>) -> Vec<u8> {
  let mut out = Vec::with_capacity(EVENT_LOG_HEADER_LEN);
  out.extend_from_slice(&EVENT_LOG_MAGIC);
  out.extend_from_slice(&EVENT_LOG_VERSION.to_be_bytes());
  out.extend_from_slice(&start_unix_micros.unwrap_or(0).to_be_bytes());
  out
}

/// A decoded event log header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RTCEventLogHeader {
  /// The format version the log was written in.
  pub version: u16,
  /// The Unix time, in microseconds, of the log's start instant; `None` when the writer did
  /// not know it.
  pub start_unix_micros: Option<u64>,
}

/// One record of the event log: when, and what.
#[derive(Debug, Clone, PartialEq)]
pub struct RTCEventLogRecord {
  /// When it happened, after the log's start instant: the instant the application last
  /// passed to the connection (`handle_read`, `handle_write`, `handle_timeout`, or the `now`
  /// of the call that caused it), which is when the engine learnt of it.
  pub at: Duration,
  /// What happened.
  pub event: RTCEventLogEvent,
}

/// How an ICE candidate pair changed ([`RTCEventLogEvent::CandidatePair`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCEventLogPairChange {
  /// The transport's agent selected this pair (`selectedcandidatepairchange`).
  Selected,
  /// A pair was formed (webrtc-extensions `icecandidatepairadd`).
  Added,
  /// The pair was nominated (`icecandidatepairnominate`).
  Nominated,
  /// The pair was removed (`icecandidatepairremove`).
  Removed,
}

impl RTCEventLogPairChange {
  fn code(self) -> u8 {
    match self {
      Self::Selected => 0,
      Self::Added => 1,
      Self::Nominated => 2,
      Self::Removed => 3,
    }
  }

  fn from_code(code: u8) -> Option<Self> {
    Some(match code {
      0 => Self::Selected,
      1 => Self::Added,
      2 => Self::Nominated,
      3 => Self::Removed,
      _ => return None,
    })
  }

  fn name(self) -> &'static str {
    match self {
      Self::Selected => "selected",
      Self::Added => "added",
      Self::Nominated => "nominated",
      Self::Removed => "removed",
    }
  }
}

/// One side of a candidate pair as the log keeps it: no address, no port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RTCEventLogCandidate {
  /// `host`, `srflx`, `prflx` or `relay`.
  pub typ: RTCIceCandidateType,
  /// UDP or TCP.
  pub protocol: RTCIceProtocol,
  /// The address family: `Some(true)` IPv6, `Some(false)` IPv4, `None` a hostname (an mDNS
  /// name the remote gave).
  pub ipv6: Option<bool>,
}

impl RTCEventLogCandidate {
  fn of(candidate: &RTCIceCandidate) -> Self {
    Self {
      typ: candidate.typ,
      protocol: candidate.protocol,
      ipv6: candidate
        .address
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.is_ipv6()),
    }
  }
}

impl fmt::Display for RTCEventLogCandidate {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let family = match self.ipv6 {
      Some(true) => "ipv6",
      Some(false) => "ipv4",
      None => "name",
    };
    write!(f, "{}/{}/{}", self.typ, self.protocol, family)
  }
}

/// A candidate pair as the log keeps it ([`RTCEventLogCandidate`] for each side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RTCEventLogCandidatePair {
  /// The local candidate.
  pub local: RTCEventLogCandidate,
  /// The remote candidate.
  pub remote: RTCEventLogCandidate,
}

impl RTCEventLogCandidatePair {
  fn of(pair: &RTCIceCandidatePair) -> Self {
    Self {
      local: RTCEventLogCandidate::of(pair.local()),
      remote: RTCEventLogCandidate::of(pair.remote()),
    }
  }
}

/// Who asked for a key frame ([`RTCEventLogEvent::KeyFrameRequest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCEventLogKeyFrameOrigin {
  /// The remote peer, with a Picture Loss Indication.
  RemotePictureLossIndication,
  /// The remote peer, with a Full Intra Request.
  RemoteFullIntraRequest,
  /// The engine itself (the pacer or the NACK responder).
  Local,
}

/// What happened, in a record of the event log.
///
/// `transport` fields are the transport's ICE transport id (`RTCTransportId`, the value its
/// `Display` prints in hex): opaque, and only good for telling the transports of one log
/// apart.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RTCEventLogEvent {
  /// Kind 1. The signaling state changed (`signalingstatechange`).
  SignalingState(RTCSignalingState),
  /// Kind 2. The connection's ICE gathering state changed (`icegatheringstatechange`).
  IceGatheringState(RTCIceGatheringState),
  /// Kind 3. The connection's ICE connection state changed (`iceconnectionstatechange`).
  IceConnectionState(RTCIceConnectionState),
  /// Kind 4. The connection state changed (`connectionstatechange`).
  PeerConnectionState(RTCPeerConnectionState),
  /// Kind 5. A transport's ICE transport state changed.
  IceTransportState {
    /// The transport.
    transport: u64,
    /// Its new state.
    state: RTCIceTransportState,
  },
  /// Kind 6. A transport's ICE gatherer state changed.
  IceGathererState {
    /// The transport.
    transport: u64,
    /// Its new state.
    state: RTCIceGatheringState,
  },
  /// Kind 7. A transport's DTLS transport state changed.
  DtlsTransportState {
    /// The transport.
    transport: u64,
    /// Its new state.
    state: RTCDtlsTransportState,
  },
  /// Kind 8. A transport's DTLS transport failed, with this error.
  DtlsTransportError {
    /// The transport.
    transport: u64,
    /// The error, as its `Display` prints it.
    message: String,
  },
  /// Kind 9. The SCTP transport's state changed.
  SctpTransportState(RTCSctpTransportState),
  /// Kind 10. A transport's ICE agent selected, formed, nominated or removed a candidate
  /// pair.
  CandidatePair {
    /// The transport.
    transport: u64,
    /// What happened to the pair.
    change: RTCEventLogPairChange,
    /// The pair.
    pair: RTCEventLogCandidatePair,
  },
  /// Kind 11. Negotiation is needed (`negotiationneeded`, as handed to the application).
  NegotiationNeeded,
  /// Kind 12. The application set a description: `local` or remote, its type as given
  /// (`unspecified` for an implicit `setLocalDescription`), and the error when it was
  /// refused.
  Description {
    /// A local description (`set_local_description`), else a remote one.
    local: bool,
    /// The description's type.
    sdp_type: RTCSdpType,
    /// Why it was refused; `None` when it was applied.
    error: Option<String>,
  },
  /// Kind 13. A key frame was requested of a sender (RTCP feedback: PLI or FIR, or the
  /// engine's own request).
  KeyFrameRequest {
    /// The sender.
    sender: RTCRtpSenderId,
    /// The RID of the layer, `None` when the sender's encoding has none.
    rid: Option<String>,
    /// Who asked.
    origin: RTCEventLogKeyFrameOrigin,
  },
  /// Kind 14. The RTP circuit breaker (RFC 8083) ceased a flow (`ceased` names the breaker,
  /// as the reason's `Debug` prints it) or it was restarted (`None`).
  CircuitBreaker {
    /// The flow's SSRC.
    ssrc: u32,
    /// The breaker that tripped; `None` for a restart.
    ceased: Option<String>,
  },
  /// Kind 15. The pacer discarded media for want of room in the congestion controller's
  /// target: a bandwidth decision the application has to follow.
  PacerDiscard {
    /// Frames discarded.
    frames: u32,
    /// Packets discarded.
    packets: u64,
    /// Their octets.
    octets: u64,
    /// The pacer's target at the discard, bits per second.
    target_bitrate: f64,
  },
  /// Kind 16. Gathering from a STUN or TURN server failed (`icecandidateerror`).
  IceCandidateError {
    /// The STUN error code, or 701 (no answer).
    error_code: u16,
    /// The reason phrase.
    error_text: String,
  },
  /// Kind 17. The log was full and this many records were dropped before the next one.
  RecordsDropped {
    /// How many.
    count: u64,
  },
  /// A record of a kind this version does not know: its kind and its body after `at`.
  Unknown {
    /// The record kind.
    kind: u8,
    /// The body's bytes after the `at` field.
    body: Vec<u8>,
  },
}

impl RTCEventLogEvent {
  /// The record kind this event is written with.
  pub fn kind(&self) -> u8 {
    match self {
      Self::SignalingState(_) => 1,
      Self::IceGatheringState(_) => 2,
      Self::IceConnectionState(_) => 3,
      Self::PeerConnectionState(_) => 4,
      Self::IceTransportState { .. } => 5,
      Self::IceGathererState { .. } => 6,
      Self::DtlsTransportState { .. } => 7,
      Self::DtlsTransportError { .. } => 8,
      Self::SctpTransportState(_) => 9,
      Self::CandidatePair { .. } => 10,
      Self::NegotiationNeeded => 11,
      Self::Description { .. } => 12,
      Self::KeyFrameRequest { .. } => 13,
      Self::CircuitBreaker { .. } => 14,
      Self::PacerDiscard { .. } => 15,
      Self::IceCandidateError { .. } => 16,
      Self::RecordsDropped { .. } => 17,
      Self::Unknown { kind, .. } => *kind,
    }
  }

  /// A short name of the kind, as the dumper and the `tracing` events print it.
  pub fn name(&self) -> &'static str {
    match self {
      Self::SignalingState(_) => "signaling-state",
      Self::IceGatheringState(_) => "ice-gathering-state",
      Self::IceConnectionState(_) => "ice-connection-state",
      Self::PeerConnectionState(_) => "connection-state",
      Self::IceTransportState { .. } => "ice-transport-state",
      Self::IceGathererState { .. } => "ice-gatherer-state",
      Self::DtlsTransportState { .. } => "dtls-transport-state",
      Self::DtlsTransportError { .. } => "dtls-transport-error",
      Self::SctpTransportState(_) => "sctp-transport-state",
      Self::CandidatePair { .. } => "candidate-pair",
      Self::NegotiationNeeded => "negotiation-needed",
      Self::Description { .. } => "description",
      Self::KeyFrameRequest { .. } => "key-frame-request",
      Self::CircuitBreaker { .. } => "circuit-breaker",
      Self::PacerDiscard { .. } => "pacer-discard",
      Self::IceCandidateError { .. } => "ice-candidate-error",
      Self::RecordsDropped { .. } => "records-dropped",
      Self::Unknown { .. } => "unknown",
    }
  }

  /// What an event handed to the application records, if anything. The per-transport events
  /// are taken from `OnTransportEvent`, which the engine fires for every transport, the
  /// default one included; the single-transport variants that duplicate them are not
  /// recorded twice.
  pub(crate) fn of_event(event: &RTCPeerConnectionEvent) -> Option<Self> {
    use RTCPeerConnectionEvent as E;
    Some(match event {
      E::OnSignalingStateChangeEvent(state) => Self::SignalingState(*state),
      E::OnIceGatheringStateChangeEvent(state) => {
        Self::IceGatheringState(*state)
      }
      E::OnIceConnectionStateChangeEvent(state) => {
        Self::IceConnectionState(*state)
      }
      E::OnConnectionStateChangeEvent(state) => {
        Self::PeerConnectionState(*state)
      }
      E::OnSctpTransportStateChange(state) => Self::SctpTransportState(*state),
      E::OnNegotiationNeededEvent => Self::NegotiationNeeded,
      E::OnTransportEvent(event) => {
        let transport = event.ice_transport.value();
        match &event.event {
          RTCTransportEventKind::IceStateChange(state) => {
            Self::IceTransportState {
              transport,
              state: *state,
            }
          }
          RTCTransportEventKind::GatheringStateChange(state) => {
            Self::IceGathererState {
              transport,
              state: *state,
            }
          }
          RTCTransportEventKind::SelectedCandidatePairChange(pair) => {
            Self::pair(transport, RTCEventLogPairChange::Selected, pair)
          }
          RTCTransportEventKind::CandidatePairAdd(pair) => {
            Self::pair(transport, RTCEventLogPairChange::Added, pair)
          }
          RTCTransportEventKind::CandidatePairNominate(pair) => {
            Self::pair(transport, RTCEventLogPairChange::Nominated, pair)
          }
          RTCTransportEventKind::CandidatePairRemove(pair) => {
            Self::pair(transport, RTCEventLogPairChange::Removed, pair)
          }
          RTCTransportEventKind::DtlsStateChange(state) => {
            Self::DtlsTransportState {
              transport,
              state: *state,
            }
          }
          RTCTransportEventKind::DtlsError(error) => Self::DtlsTransportError {
            transport,
            message: error.to_string(),
          },
          _ => return None,
        }
      }
      E::OnKeyFrameRequestOrigin(request) => Self::KeyFrameRequest {
        sender: request.sender,
        rid: request.rid.clone(),
        origin: match request.origin {
          RTCKeyFrameRequestOrigin::RemotePictureLossIndication => {
            RTCEventLogKeyFrameOrigin::RemotePictureLossIndication
          }
          RTCKeyFrameRequestOrigin::RemoteFullIntraRequest => {
            RTCEventLogKeyFrameOrigin::RemoteFullIntraRequest
          }
          _ => RTCEventLogKeyFrameOrigin::Local,
        },
      },
      E::OnCircuitBreaker { ssrc, ceased, .. } => Self::CircuitBreaker {
        ssrc: *ssrc,
        ceased: ceased.as_ref().map(|reason| format!("{reason:?}")),
      },
      E::OnPacerDiscard {
        frames,
        packets,
        octets,
        target_bitrate,
        ..
      } => Self::PacerDiscard {
        frames: *frames,
        packets: *packets as u64,
        octets: *octets as u64,
        target_bitrate: *target_bitrate,
      },
      E::OnIceCandidateErrorEvent(error) => Self::IceCandidateError {
        error_code: error.error_code,
        error_text: error.error_text.clone(),
      },
      _ => return None,
    })
  }

  fn pair(
    transport: u64,
    change: RTCEventLogPairChange,
    pair: &RTCIceCandidatePair,
  ) -> Self {
    Self::CandidatePair {
      transport,
      change,
      pair: RTCEventLogCandidatePair::of(pair),
    }
  }

  fn encode_fields(&self, out: &mut Vec<u8>) {
    match self {
      Self::SignalingState(state) => put_str(out, &state.to_string()),
      Self::IceGatheringState(state) => put_str(out, &state.to_string()),
      Self::IceConnectionState(state) => put_str(out, &state.to_string()),
      Self::PeerConnectionState(state) => put_str(out, &state.to_string()),
      Self::IceTransportState { transport, state } => {
        out.extend_from_slice(&transport.to_be_bytes());
        put_str(out, &state.to_string());
      }
      Self::IceGathererState { transport, state } => {
        out.extend_from_slice(&transport.to_be_bytes());
        put_str(out, &state.to_string());
      }
      Self::DtlsTransportState { transport, state } => {
        out.extend_from_slice(&transport.to_be_bytes());
        put_str(out, &state.to_string());
      }
      Self::DtlsTransportError { transport, message } => {
        out.extend_from_slice(&transport.to_be_bytes());
        put_str(out, message);
      }
      Self::SctpTransportState(state) => put_str(out, &state.to_string()),
      Self::CandidatePair {
        transport,
        change,
        pair,
      } => {
        out.extend_from_slice(&transport.to_be_bytes());
        out.push(change.code());
        for candidate in [pair.local, pair.remote] {
          put_str(out, &candidate.typ.to_string());
          put_str(out, &candidate.protocol.to_string());
          out.push(match candidate.ipv6 {
            None => 0,
            Some(false) => 4,
            Some(true) => 6,
          });
        }
      }
      Self::NegotiationNeeded => {}
      Self::Description {
        local,
        sdp_type,
        error,
      } => {
        out.push(u8::from(*local));
        put_str(out, &sdp_type.to_string());
        put_opt_str(out, error.as_deref());
      }
      Self::KeyFrameRequest {
        sender,
        rid,
        origin,
      } => {
        put_varint(out, sender.0 as u64);
        put_opt_str(out, rid.as_deref());
        out.push(match origin {
          RTCEventLogKeyFrameOrigin::RemotePictureLossIndication => 0,
          RTCEventLogKeyFrameOrigin::RemoteFullIntraRequest => 1,
          RTCEventLogKeyFrameOrigin::Local => 2,
        });
      }
      Self::CircuitBreaker { ssrc, ceased } => {
        out.extend_from_slice(&ssrc.to_be_bytes());
        put_opt_str(out, ceased.as_deref());
      }
      Self::PacerDiscard {
        frames,
        packets,
        octets,
        target_bitrate,
      } => {
        put_varint(out, u64::from(*frames));
        put_varint(out, *packets);
        put_varint(out, *octets);
        out.extend_from_slice(&target_bitrate.to_bits().to_be_bytes());
      }
      Self::IceCandidateError {
        error_code,
        error_text,
      } => {
        out.extend_from_slice(&error_code.to_be_bytes());
        put_str(out, error_text);
      }
      Self::RecordsDropped { count } => put_varint(out, *count),
      Self::Unknown { body, .. } => out.extend_from_slice(body),
    }
  }

  fn decode_fields(
    kind: u8,
    body: &mut &[u8],
  ) -> Result<Self, RTCEventLogError> {
    Ok(match kind {
      1 => Self::SignalingState(get_str(body)?.as_str().into()),
      2 => Self::IceGatheringState(get_str(body)?.as_str().into()),
      3 => Self::IceConnectionState(get_str(body)?.as_str().into()),
      4 => Self::PeerConnectionState(get_str(body)?.as_str().into()),
      5 => Self::IceTransportState {
        transport: get_u64(body)?,
        state: get_str(body)?.as_str().into(),
      },
      6 => Self::IceGathererState {
        transport: get_u64(body)?,
        state: get_str(body)?.as_str().into(),
      },
      7 => Self::DtlsTransportState {
        transport: get_u64(body)?,
        state: get_str(body)?.as_str().into(),
      },
      8 => Self::DtlsTransportError {
        transport: get_u64(body)?,
        message: get_str(body)?,
      },
      9 => Self::SctpTransportState(get_str(body)?.as_str().into()),
      10 => {
        let transport = get_u64(body)?;
        let change = RTCEventLogPairChange::from_code(get_u8(body)?)
          .ok_or(RTCEventLogError::Malformed("candidate pair change"))?;
        let mut side = || -> Result<RTCEventLogCandidate, RTCEventLogError> {
          Ok(RTCEventLogCandidate {
            typ: get_str(body)?.as_str().into(),
            protocol: get_str(body)?.as_str().into(),
            ipv6: match get_u8(body)? {
              4 => Some(false),
              6 => Some(true),
              _ => None,
            },
          })
        };
        let local = side()?;
        let remote = side()?;
        Self::CandidatePair {
          transport,
          change,
          pair: RTCEventLogCandidatePair { local, remote },
        }
      }
      11 => Self::NegotiationNeeded,
      12 => Self::Description {
        local: get_u8(body)? != 0,
        sdp_type: get_str(body)?.as_str().into(),
        error: get_opt_str(body)?,
      },
      13 => Self::KeyFrameRequest {
        sender: RTCRtpSenderId::from(get_varint(body)? as usize),
        rid: get_opt_str(body)?,
        origin: match get_u8(body)? {
          0 => RTCEventLogKeyFrameOrigin::RemotePictureLossIndication,
          1 => RTCEventLogKeyFrameOrigin::RemoteFullIntraRequest,
          _ => RTCEventLogKeyFrameOrigin::Local,
        },
      },
      14 => Self::CircuitBreaker {
        ssrc: get_u32(body)?,
        ceased: get_opt_str(body)?,
      },
      15 => Self::PacerDiscard {
        frames: u32::try_from(get_varint(body)?)
          .map_err(|_| RTCEventLogError::Malformed("frame count"))?,
        packets: get_varint(body)?,
        octets: get_varint(body)?,
        target_bitrate: f64::from_bits(get_u64(body)?),
      },
      16 => Self::IceCandidateError {
        error_code: get_u16(body)?,
        error_text: get_str(body)?,
      },
      17 => Self::RecordsDropped {
        count: get_varint(body)?,
      },
      kind => Self::Unknown {
        kind,
        body: std::mem::take(body).to_vec(),
      },
    })
  }
}

impl fmt::Display for RTCEventLogEvent {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", self.name())?;
    match self {
      Self::SignalingState(state) => write!(f, " {state}"),
      Self::IceGatheringState(state) => write!(f, " {state}"),
      Self::IceConnectionState(state) => write!(f, " {state}"),
      Self::PeerConnectionState(state) => write!(f, " {state}"),
      Self::IceTransportState { transport, state } => {
        write!(f, " transport={transport:016x} {state}")
      }
      Self::IceGathererState { transport, state } => {
        write!(f, " transport={transport:016x} {state}")
      }
      Self::DtlsTransportState { transport, state } => {
        write!(f, " transport={transport:016x} {state}")
      }
      Self::DtlsTransportError { transport, message } => {
        write!(f, " transport={transport:016x} {message:?}")
      }
      Self::SctpTransportState(state) => write!(f, " {state}"),
      Self::CandidatePair {
        transport,
        change,
        pair,
      } => write!(
        f,
        " transport={transport:016x} {} local={} remote={}",
        change.name(),
        pair.local,
        pair.remote
      ),
      Self::NegotiationNeeded => Ok(()),
      Self::Description {
        local,
        sdp_type,
        error,
      } => {
        write!(f, " {} {sdp_type}", if *local { "local" } else { "remote" })?;
        match error {
          Some(error) => write!(f, " refused {error:?}"),
          None => write!(f, " applied"),
        }
      }
      Self::KeyFrameRequest {
        sender,
        rid,
        origin,
      } => write!(f, " sender={} rid={rid:?} origin={origin:?}", sender.0),
      Self::CircuitBreaker { ssrc, ceased } => match ceased {
        Some(reason) => write!(f, " ssrc={ssrc} ceased={reason}"),
        None => write!(f, " ssrc={ssrc} restarted"),
      },
      Self::PacerDiscard {
        frames,
        packets,
        octets,
        target_bitrate,
      } => write!(
        f,
        " frames={frames} packets={packets} octets={octets} target_bps={target_bitrate}"
      ),
      Self::IceCandidateError {
        error_code,
        error_text,
      } => write!(f, " {error_code} {error_text:?}"),
      Self::RecordsDropped { count } => write!(f, " {count}"),
      Self::Unknown { kind, body } => {
        write!(f, " kind={kind} {} bytes", body.len())
      }
    }
  }
}

impl fmt::Display for RTCEventLogRecord {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "{:>6}.{:06} {}",
      self.at.as_secs(),
      self.at.subsec_micros(),
      self.event
    )
  }
}

impl RTCEventLogRecord {
  /// Appends the record's encoding (`kind | length | body`, the module's format) to `out`.
  pub fn encode(&self, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    put_varint(
      &mut body,
      u64::try_from(self.at.as_micros()).unwrap_or(u64::MAX),
    );
    self.event.encode_fields(&mut body);
    out.push(self.event.kind());
    put_varint(out, body.len() as u64);
    out.extend_from_slice(&body);
  }

  /// Decodes one record from the front of `input` and advances it past the record.
  pub fn decode(input: &mut &[u8]) -> Result<Self, RTCEventLogError> {
    let kind = get_u8(input)?;
    let length = usize::try_from(get_varint(input)?)
      .map_err(|_| RTCEventLogError::Malformed("record length"))?;
    if input.len() < length {
      return Err(RTCEventLogError::Truncated);
    }
    let (mut body, rest) = input.split_at(length);
    *input = rest;
    let at = Duration::from_micros(get_varint(&mut body)?);
    let event = RTCEventLogEvent::decode_fields(kind, &mut body)?;
    Ok(Self { at, event })
  }
}

/// Why an encoded event log could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCEventLogError {
  /// The input does not start with [`EVENT_LOG_MAGIC`].
  NotAnEventLog,
  /// The log is of a format version this crate does not read.
  UnsupportedVersion(u16),
  /// The input ends inside a header or a record.
  Truncated,
  /// A field holds a value the format does not allow.
  Malformed(&'static str),
}

impl fmt::Display for RTCEventLogError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NotAnEventLog => {
        write!(f, "not an rtci event log (no RTCIELOG magic)")
      }
      Self::UnsupportedVersion(version) => {
        write!(f, "event log format version {version} is not supported")
      }
      Self::Truncated => write!(f, "the event log ends inside a record"),
      Self::Malformed(what) => write!(f, "malformed event log field: {what}"),
    }
  }
}

impl std::error::Error for RTCEventLogError {}

/// Reads an encoded event log: the header, then the records in order.
///
/// ```
/// use rtci::observability::{RTCEventLogReader, encode_event_log_header};
///
/// let log = encode_event_log_header(None);
/// let reader = RTCEventLogReader::new(&log).unwrap();
/// assert_eq!(reader.header().start_unix_micros, None);
/// assert_eq!(reader.count(), 0);
/// ```
#[derive(Debug, Clone)]
pub struct RTCEventLogReader<'a> {
  header: RTCEventLogHeader,
  rest: &'a [u8],
  failed: bool,
}

impl<'a> RTCEventLogReader<'a> {
  /// Reads the header of `log`; the records follow by iteration.
  pub fn new(log: &'a [u8]) -> Result<Self, RTCEventLogError> {
    if log.len() < EVENT_LOG_MAGIC.len()
      || log[..EVENT_LOG_MAGIC.len()] != EVENT_LOG_MAGIC
    {
      return Err(RTCEventLogError::NotAnEventLog);
    }
    if log.len() < EVENT_LOG_HEADER_LEN {
      return Err(RTCEventLogError::Truncated);
    }
    let version = u16::from_be_bytes([log[8], log[9]]);
    if version != EVENT_LOG_VERSION {
      return Err(RTCEventLogError::UnsupportedVersion(version));
    }
    let mut start = [0u8; 8];
    start.copy_from_slice(&log[10..18]);
    let start = u64::from_be_bytes(start);
    Ok(Self {
      header: RTCEventLogHeader {
        version,
        start_unix_micros: (start != 0).then_some(start),
      },
      rest: &log[EVENT_LOG_HEADER_LEN..],
      failed: false,
    })
  }

  /// The log's header.
  pub fn header(&self) -> RTCEventLogHeader {
    self.header
  }
}

impl Iterator for RTCEventLogReader<'_> {
  type Item = Result<RTCEventLogRecord, RTCEventLogError>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.rest.is_empty() || self.failed {
      return None;
    }
    let record = RTCEventLogRecord::decode(&mut self.rest);
    self.failed = record.is_err();
    Some(record)
  }
}

/// The records a connection holds until the application drains them.
#[derive(Debug)]
pub(crate) struct EventLogQueue {
  start: Instant,
  capacity: usize,
  records: VecDeque<RTCEventLogRecord>,
  dropped: u64,
}

impl EventLogQueue {
  /// The smallest capacity: a record and the `RecordsDropped` before it.
  pub(crate) const MIN_CAPACITY: usize = 2;

  pub(crate) fn new(start: Instant, capacity: usize) -> Self {
    Self {
      start,
      capacity: capacity.max(Self::MIN_CAPACITY),
      records: VecDeque::new(),
      dropped: 0,
    }
  }

  /// Queues `event` at `now`; when the queue is full the record is dropped and counted, and
  /// the count goes in a [`RTCEventLogEvent::RecordsDropped`] ahead of the next record that
  /// fits.
  pub(crate) fn push(&mut self, now: Instant, event: RTCEventLogEvent) {
    let at = now.saturating_duration_since(self.start);
    let needed = if self.dropped > 0 { 2 } else { 1 };
    if self.records.len() + needed > self.capacity {
      self.dropped += 1;
      return;
    }
    if self.dropped > 0 {
      self.records.push_back(RTCEventLogRecord {
        at,
        event: RTCEventLogEvent::RecordsDropped {
          count: self.dropped,
        },
      });
      self.dropped = 0;
    }
    self.records.push_back(RTCEventLogRecord { at, event });
  }

  pub(crate) fn pop(&mut self) -> Option<RTCEventLogRecord> {
    self.records.pop_front()
  }

  pub(crate) fn len(&self) -> usize {
    self.records.len()
  }
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
  loop {
    let byte = (value & 0x7f) as u8;
    value >>= 7;
    if value == 0 {
      out.push(byte);
      return;
    }
    out.push(byte | 0x80);
  }
}

fn put_str(out: &mut Vec<u8>, value: &str) {
  put_varint(out, value.len() as u64);
  out.extend_from_slice(value.as_bytes());
}

fn put_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
  match value {
    None => out.push(0),
    Some(value) => {
      out.push(1);
      put_str(out, value);
    }
  }
}

fn get_bytes<'a>(
  input: &mut &'a [u8],
  n: usize,
) -> Result<&'a [u8], RTCEventLogError> {
  if input.len() < n {
    return Err(RTCEventLogError::Truncated);
  }
  let (bytes, rest) = input.split_at(n);
  *input = rest;
  Ok(bytes)
}

fn get_u8(input: &mut &[u8]) -> Result<u8, RTCEventLogError> {
  Ok(get_bytes(input, 1)?[0])
}

fn get_u16(input: &mut &[u8]) -> Result<u16, RTCEventLogError> {
  let bytes = get_bytes(input, 2)?;
  Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn get_u32(input: &mut &[u8]) -> Result<u32, RTCEventLogError> {
  let mut value = [0u8; 4];
  value.copy_from_slice(get_bytes(input, 4)?);
  Ok(u32::from_be_bytes(value))
}

fn get_u64(input: &mut &[u8]) -> Result<u64, RTCEventLogError> {
  let mut value = [0u8; 8];
  value.copy_from_slice(get_bytes(input, 8)?);
  Ok(u64::from_be_bytes(value))
}

fn get_varint(input: &mut &[u8]) -> Result<u64, RTCEventLogError> {
  let mut value = 0u64;
  for shift in (0..64).step_by(7) {
    let byte = get_u8(input)?;
    let bits = u64::from(byte & 0x7f);
    if shift == 63 && bits > 1 {
      return Err(RTCEventLogError::Malformed("varint overflows 64 bits"));
    }
    value |= bits << shift;
    if byte & 0x80 == 0 {
      return Ok(value);
    }
  }
  Err(RTCEventLogError::Malformed("varint longer than ten bytes"))
}

fn get_str(input: &mut &[u8]) -> Result<String, RTCEventLogError> {
  let length = usize::try_from(get_varint(input)?)
    .map_err(|_| RTCEventLogError::Malformed("string length"))?;
  let bytes = get_bytes(input, length)?;
  String::from_utf8(bytes.to_vec())
    .map_err(|_| RTCEventLogError::Malformed("string not UTF-8"))
}

fn get_opt_str(input: &mut &[u8]) -> Result<Option<String>, RTCEventLogError> {
  match get_u8(input)? {
    0 => Ok(None),
    1 => Ok(Some(get_str(input)?)),
    _ => Err(RTCEventLogError::Malformed("option tag")),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn candidate(
    typ: RTCIceCandidateType,
    ipv6: Option<bool>,
  ) -> RTCEventLogCandidate {
    RTCEventLogCandidate {
      typ,
      protocol: RTCIceProtocol::Udp,
      ipv6,
    }
  }

  /// One event of every kind this version writes.
  fn every_kind() -> Vec<RTCEventLogEvent> {
    vec![
      RTCEventLogEvent::SignalingState(RTCSignalingState::HaveLocalOffer),
      RTCEventLogEvent::IceGatheringState(RTCIceGatheringState::Gathering),
      RTCEventLogEvent::IceConnectionState(RTCIceConnectionState::Checking),
      RTCEventLogEvent::PeerConnectionState(RTCPeerConnectionState::Connected),
      RTCEventLogEvent::IceTransportState {
        transport: 0x0123_4567_89ab_cdef,
        state: RTCIceTransportState::Connected,
      },
      RTCEventLogEvent::IceGathererState {
        transport: 4,
        state: RTCIceGatheringState::Complete,
      },
      RTCEventLogEvent::DtlsTransportState {
        transport: 4,
        state: RTCDtlsTransportState::Connected,
      },
      RTCEventLogEvent::DtlsTransportError {
        transport: 4,
        message: "fingerprint-failure: no match".to_owned(),
      },
      RTCEventLogEvent::SctpTransportState(RTCSctpTransportState::Connected),
      RTCEventLogEvent::CandidatePair {
        transport: 8,
        change: RTCEventLogPairChange::Selected,
        pair: RTCEventLogCandidatePair {
          local: candidate(RTCIceCandidateType::Host, Some(false)),
          remote: candidate(RTCIceCandidateType::Srflx, Some(true)),
        },
      },
      RTCEventLogEvent::CandidatePair {
        transport: 8,
        change: RTCEventLogPairChange::Removed,
        pair: RTCEventLogCandidatePair {
          local: candidate(RTCIceCandidateType::Relay, None),
          remote: candidate(RTCIceCandidateType::Prflx, Some(false)),
        },
      },
      RTCEventLogEvent::NegotiationNeeded,
      RTCEventLogEvent::Description {
        local: true,
        sdp_type: RTCSdpType::Offer,
        error: None,
      },
      RTCEventLogEvent::Description {
        local: false,
        sdp_type: RTCSdpType::Answer,
        error: Some("no fingerprint".to_owned()),
      },
      RTCEventLogEvent::KeyFrameRequest {
        sender: RTCRtpSenderId::from(3),
        rid: Some("h".to_owned()),
        origin: RTCEventLogKeyFrameOrigin::RemoteFullIntraRequest,
      },
      RTCEventLogEvent::CircuitBreaker {
        ssrc: 0xdead_beef,
        ceased: Some("Congestion".to_owned()),
      },
      RTCEventLogEvent::CircuitBreaker {
        ssrc: 1,
        ceased: None,
      },
      RTCEventLogEvent::PacerDiscard {
        frames: 2,
        packets: 300,
        octets: 360_000,
        target_bitrate: 1_234_567.5,
      },
      RTCEventLogEvent::IceCandidateError {
        error_code: 701,
        error_text: "no answer".to_owned(),
      },
      RTCEventLogEvent::RecordsDropped { count: 1 << 40 },
    ]
  }

  #[test]
  fn every_kind_round_trips_through_the_encoding() {
    let mut log = encode_event_log_header(Some(1_700_000_000_000_000));
    let records: Vec<RTCEventLogRecord> = every_kind()
      .into_iter()
      .enumerate()
      .map(|(i, event)| RTCEventLogRecord {
        at: Duration::from_micros(i as u64 * 1_000_003),
        event,
      })
      .collect();
    for record in &records {
      record.encode(&mut log);
    }
    let reader = RTCEventLogReader::new(&log).unwrap();
    assert_eq!(
      reader.header(),
      RTCEventLogHeader {
        version: EVENT_LOG_VERSION,
        start_unix_micros: Some(1_700_000_000_000_000),
      }
    );
    let decoded: Vec<RTCEventLogRecord> = reader.map(Result::unwrap).collect();
    assert_eq!(decoded, records);
    let kinds: Vec<u8> = records.iter().map(|r| r.event.kind()).collect();
    let mut unique = kinds.clone();
    unique.dedup();
    assert_eq!(unique, (1..=17).collect::<Vec<u8>>(), "every kind once");
  }

  /// The encoding is the documented one, byte for byte (docs/observability.md): a reader in
  /// another language is written against these bytes.
  #[test]
  fn the_encoding_is_the_documented_one() {
    assert_eq!(
      encode_event_log_header(Some(0x0102)),
      [
        b'R', b'T', b'C', b'I', b'E', b'L', b'O', b'G', 0, 1, 0, 0, 0, 0, 0, 0,
        1, 2
      ]
    );
    let mut out = Vec::new();
    RTCEventLogRecord {
      at: Duration::from_micros(300),
      event: RTCEventLogEvent::PeerConnectionState(
        RTCPeerConnectionState::Connected,
      ),
    }
    .encode(&mut out);
    // kind 4, length 12, at = 300 (0xac 0x02), "connected".
    let mut expected = vec![4, 12, 0xac, 0x02, 9];
    expected.extend_from_slice(b"connected");
    assert_eq!(out, expected);
  }

  /// A later version's kinds are skipped by their length, and fields appended to a known kind
  /// are ignored: the format grows without breaking this reader.
  #[test]
  fn unknown_kinds_and_appended_fields_are_skipped() {
    let mut log = encode_event_log_header(None);
    // Kind 200, at = 5, three bytes of fields.
    log.extend_from_slice(&[200, 4, 5, 0xaa, 0xbb, 0xcc]);
    // Kind 11 (negotiation-needed) with two appended bytes.
    log.extend_from_slice(&[11, 3, 7, 0xee, 0xff]);
    let records: Vec<_> = RTCEventLogReader::new(&log)
      .unwrap()
      .map(Result::unwrap)
      .collect();
    assert_eq!(
      records,
      vec![
        RTCEventLogRecord {
          at: Duration::from_micros(5),
          event: RTCEventLogEvent::Unknown {
            kind: 200,
            body: vec![0xaa, 0xbb, 0xcc],
          },
        },
        RTCEventLogRecord {
          at: Duration::from_micros(7),
          event: RTCEventLogEvent::NegotiationNeeded,
        },
      ]
    );
  }

  #[test]
  fn a_damaged_log_is_refused_not_misread() {
    assert_eq!(
      RTCEventLogReader::new(b"RTCIELOX\0\x01").unwrap_err(),
      RTCEventLogError::NotAnEventLog
    );
    assert_eq!(
      RTCEventLogReader::new(b"RTCIELOG\0\x01").unwrap_err(),
      RTCEventLogError::Truncated
    );
    let mut log = encode_event_log_header(None);
    log[9] = 9;
    assert_eq!(
      RTCEventLogReader::new(&log).unwrap_err(),
      RTCEventLogError::UnsupportedVersion(9)
    );
    // A record cut short: one error, then the iteration ends.
    let mut log = encode_event_log_header(None);
    log.extend_from_slice(&[4, 12, 0xac, 0x02, 9, b'c']);
    let mut reader = RTCEventLogReader::new(&log).unwrap();
    assert_eq!(reader.next(), Some(Err(RTCEventLogError::Truncated)));
    assert_eq!(reader.next(), None);
    // A string field longer than its record.
    let mut log = encode_event_log_header(None);
    log.extend_from_slice(&[1, 3, 0, 9, b's']);
    let mut reader = RTCEventLogReader::new(&log).unwrap();
    assert_eq!(reader.next(), Some(Err(RTCEventLogError::Truncated)));
    // A varint of eleven bytes.
    let mut input: &[u8] = &[0xff; 11];
    assert!(get_varint(&mut input).is_err());
    let mut input: &[u8] =
      &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    assert_eq!(get_varint(&mut input), Ok(u64::MAX));
  }

  /// A full queue drops what comes and says how much it dropped, ahead of the next record
  /// that fits, at that record's time.
  #[test]
  fn a_full_queue_counts_what_it_drops() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let mut queue = EventLogQueue::new(start, 3);
    for ms in 0..6 {
      queue.push(at(ms), RTCEventLogEvent::NegotiationNeeded);
    }
    assert_eq!(queue.len(), 3);
    assert_eq!(queue.pop().unwrap().at, Duration::from_millis(0));
    assert_eq!(queue.pop().unwrap().at, Duration::from_millis(1));
    queue.push(
      at(10),
      RTCEventLogEvent::IceGatheringState(RTCIceGatheringState::Complete),
    );
    let drained: Vec<_> = std::iter::from_fn(|| queue.pop()).collect();
    assert_eq!(
      drained,
      vec![
        RTCEventLogRecord {
          at: Duration::from_millis(2),
          event: RTCEventLogEvent::NegotiationNeeded,
        },
        RTCEventLogRecord {
          at: Duration::from_millis(10),
          event: RTCEventLogEvent::RecordsDropped { count: 3 },
        },
        RTCEventLogRecord {
          at: Duration::from_millis(10),
          event: RTCEventLogEvent::IceGatheringState(
            RTCIceGatheringState::Complete
          ),
        },
      ]
    );
    // An instant before the start (the application's clock went backwards) is the start.
    let mut queue = EventLogQueue::new(at(5), 0);
    queue.push(start, RTCEventLogEvent::NegotiationNeeded);
    assert_eq!(queue.pop().unwrap().at, Duration::ZERO);
  }

  #[test]
  fn records_print_one_line_each() {
    let record = RTCEventLogRecord {
      at: Duration::from_micros(12_345_678),
      event: RTCEventLogEvent::CandidatePair {
        transport: 0xab,
        change: RTCEventLogPairChange::Selected,
        pair: RTCEventLogCandidatePair {
          local: candidate(RTCIceCandidateType::Host, Some(false)),
          remote: candidate(RTCIceCandidateType::Relay, Some(true)),
        },
      },
    };
    assert_eq!(
      record.to_string(),
      "    12.345678 candidate-pair transport=00000000000000ab selected \
             local=host/udp/ipv4 remote=relay/udp/ipv6"
    );
  }
}
