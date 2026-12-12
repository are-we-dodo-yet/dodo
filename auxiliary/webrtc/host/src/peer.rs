// Copyright 2026 Brainwires. MIT OR Apache-2.0.

//! One `RTCPeerConnection`: webrtc-rs's sans-I/O `rtci` engine plus the I/O
//! that engine leaves to its host, owned here.
//!
//! `rtci` runs ICE, DTLS, SCTP and the data channels as state machines: it
//! never opens a socket, arms a timer or reads the clock. This module gives
//! each peer connection
//!
//! - one UDP socket per address family. With interface enumeration and a
//!   listen grant for the wildcard address it is bound to `0.0.0.0` (and
//!   `[::]` when the machine has a usable IPv6 address), and every interface
//!   address becomes a host candidate on that port; otherwise it is bound to
//!   `127.0.0.1` alone. The engine matches a datagram to a local candidate by
//!   its exact local address, which a wildcard socket doesn't report, so the
//!   local address of a datagram from a peer is the address the OS routes to
//!   that peer from (a connected probe socket, cached per peer: bounded, and
//!   only for a peer ICE or the permission gate vouched for);
//! - one sans-I/O STUN/TURN client per ICE server URL: over the UDP socket,
//!   or over its own TCP or TLS connection for `?transport=tcp` and `turns:`
//!   (RFC 6544 framing: STUN messages and padded ChannelData on the stream);
//! - on a `tcpPort` network (net.rs), ICE over TCP (RFC 6544): passive host
//!   candidates on the network's listeners and an active one (port 9) per
//!   host address; a check to a remote passive candidate dials it, and each
//!   connection, accepted or dialled, carries RFC 4571 frames;
//! - mDNS (`.local` host candidates): one multicast socket on port 5353,
//!   opened when a remote `.local` candidate needs resolving or, on an
//!   `mdns: true` network, when the connection publishes its own;
//! - a driver task that moves datagrams between the sockets, those clients
//!   and the engine, fires the timers and queues the engine's events for
//!   JavaScript.
//!
//! Guards the engine doesn't provide:
//!
//! - **Net permission gate** ([`NetGate`]): every datagram is sent only to
//!   an allowed address (checked once per address); a refused one is never
//!   sent to and is reported as an `icecandidateerror`.
//! - **Selected-pair filter**: the engine doesn't check where a non-STUN
//!   packet (DTLS, SCTP inside it, RTP) comes from, so only those from the
//!   selected candidate pair reach it (see [`Core::is_from_selected_pair`]); STUN is
//!   authenticated by ICE itself.
//! - **DTLS watchdog**: the engine logs and drops handshake errors, so a
//!   connection whose ICE is up but whose DTLS hasn't connected within
//!   [`DTLS_TIMEOUT`] is reported as `failed`.
//! - **Panic boundary**: a panic in the engine poisons the connection (it
//!   reports `failed` and closes) instead of unwinding into the runtime. In a
//!   `panic = "abort"` build (Deno's release profile) a panic still aborts.
//!
//! Everything runs on the isolate's thread: ops and the driver share the
//! [`Core`] through a `RefCell` and never hold it across an `.await`.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::rc::Rc;
use std::rc::Weak;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use bytes::BytesMut;
use rtci::data_channel::RTCDataChannelId;
use rtci::data_channel::RTCDataChannelInit;
use rtci::data_channel::RTCDataChannelState;
use rtci::ice::mdns::MulticastDnsMode;
use rtci::ice::tcp_type::TcpType;
use rtci::ice::url::ProtoType;
use rtci::ice::url::SchemeType;
use rtci::ice::url::Url as IceUrl;
use rtci::mdns::MDNS_DEST_ADDR;
use rtci::mdns::MDNS_PORT;
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::certificate::RTCCertificate;
use rtci::peer_connection::configuration::RTCBundlePolicy;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::SctpMaxMessageSize;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCDataChannelEvent;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::event::RTCTrackEvent;
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::CandidateConfig;
use rtci::peer_connection::transport::CandidateHostConfig;
use rtci::peer_connection::transport::CandidateRelayConfig;
use rtci::peer_connection::transport::CandidateServerReflexiveConfig;
use rtci::peer_connection::transport::RTCIceCandidate;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::peer_connection::transport::RTCIceCandidateType;
use rtci::peer_connection::transport::RTCSctpTransportState;
use rtci::sansio::Protocol;
use rtci::shared::EcnCodepoint;
use rtci::shared::TaggedBytesMut;
use rtci::shared::TransportContext;
use rtci::shared::TransportProtocol;
use rtci::shared::error::Error as RtcError;
use rtci::shared::marshal::Marshal;
use rtci::shared::tcp_framing::TcpFrameDecoder;
use rtci::shared::tcp_framing::try_frame_packet;
use rtci::statistics::StatsSelector;
use rtci::statistics::report::RTCStatsReportEntry;
use rtci::stun::message::TransactionId;
use rtci::turn::client::Client as TurnClient;
use rtci::turn::client::ClientConfig as TurnClientConfig;
use rtci::turn::client::Event as TurnEvent;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tokio::sync::mpsc;

use crate::ecn::EcnUdpSocket;
use crate::error::Error;
use crate::error::ErrorKind;
use crate::gate::GateToken;
use crate::gate::LocalBoxFuture;
use crate::gate::NetGate;
use crate::gate::Proto;
use crate::gate::Reach;
use crate::gate::ReachKind;
use crate::gate_cache::GateCache;
use crate::media::MediaState;
use crate::net::MdnsMode;
use crate::net::Network;
use crate::net::NetworkOptions;
use crate::net_io::NetIo;
use crate::net_io::UdpOpts;
use crate::rt::Cancel;
use crate::rt::OrCancel;

/// The largest UDP payload read from a socket. ICE, DTLS and SCTP packets
/// stay under the path MTU; this leaves room for jumbo frames.
const RECV_BUFFER_SIZE: usize = 9216;
/// Datagrams queued between the socket readers and the driver. A full queue
/// drops new datagrams, as a full socket buffer would.
const RECV_QUEUE: usize = 4096;
/// How many times one driver pass loops over writes, server clients and
/// events before it waits again (each loop can produce more work, e.g. a
/// relayed datagram the engine answers).
const MAX_PUMP_ROUNDS: usize = 32;
/// `icecandidateerror` code for "no server response / not reachable", the
/// code browsers use for gathering failures without a STUN error code.
const ERROR_CODE_UNREACHABLE: u16 = 701;
/// How long DTLS may take once ICE is connected before the connection is
/// reported as failed (the handshake retransmits for up to ~60 s in the
/// engine, but a peer that connects ICE and never finishes DTLS is broken:
/// a wrong fingerprint, a certificate the engine refused).
pub const DTLS_TIMEOUT: Duration = Duration::from_secs(15);
/// How long ICE may stay `checking` without a connection while the remote
/// side hasn't signalled end-of-candidates before it is reported
/// `disconnected` (W3C webrtc-pc 4.3.3: checked the pairs it has and found no
/// connection, still waiting for remote candidates). The engine's own
/// disconnected timeout.
const CHECKING_STALL: Duration = Duration::from_secs(5);
/// Remote addresses remembered as having sent STUN.
const MAX_STUN_PEERS: usize = 256;
/// Peer IPs whose local route is cached (wildcard sockets).
pub(crate) const MAX_ROUTES: usize = 1024;
/// The largest frame read from a TCP/TLS TURN connection (a STUN message or
/// a ChannelData frame: 4 + 65535 bytes, padded).
const MAX_STREAM_FRAME: usize = 4 + 65536;
/// The port an active ICE-TCP candidate is signalled with (RFC 6544 §4.5):
/// it connects out and never listens.
const ACTIVE_TCP_PORT: u16 = 9;
/// ICE-TCP connections (accepted and dialled) one peer connection keeps.
const MAX_TCP_LINKS: usize = 32;
/// Frames queued for one ICE-TCP connection's writer; a full queue drops
/// new ones, as a full UDP socket buffer would (ICE and DTLS retransmit).
const TCP_WRITE_QUEUE: usize = 256;
/// Frames held for a remote passive candidate while it is being dialled.
const MAX_DIAL_QUEUE: usize = 8;
/// How long dialling a remote passive candidate may take.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an mDNS query for a remote `.local` candidate is retried.
const MDNS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest TURN username STUN carries (RFC 8489 section 14.3).
const MAX_TURN_USERNAME_BYTES: usize = 509;

/// How a STUN/TURN client reaches its server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerTransport {
  Udp,
  Tcp,
  Tls,
}

/// A STUN or TURN server URL from `RTCConfiguration.iceServers`, parsed and
/// permission-checked by the constructor.
#[derive(Clone, Debug)]
pub struct IceServerSpec {
  pub url: String,
  pub turn: bool,
  pub host: String,
  pub port: u16,
  pub username: String,
  pub credential: String,
  pub transport: ServerTransport,
}

impl IceServerSpec {
  /// Parses one URL of an `RTCIceServer`. `Err` is the W3C `SyntaxError`
  /// (bad URL) or `InvalidAccessError` (TURN without usable credentials)
  /// message.
  pub fn parse(
    url: &str,
    username: Option<&str>,
    credential: Option<&str>,
  ) -> Result<Self, Error> {
    let parsed = IceUrl::parse_url(url).map_err(|e| {
      Error::new(
        ErrorKind::Syntax,
        format!("Invalid ICE server URL '{url}': {e}"),
      )
    })?;
    // RFC 7064 / 7065: `scheme ":" host [":" port]` and, for TURN, a
    // `?transport=` query; no userinfo, authority or path.
    let address = url
      .split_once(':')
      .map_or("", |(_, rest)| rest.split('?').next().unwrap_or_default());
    if address.contains(['@', '/', '\\']) {
      return Err(Error::new(
        ErrorKind::Syntax,
        format!(
          "Invalid ICE server URL '{url}': only a host and a port may follow the scheme"
        ),
      ));
    }
    let turn = matches!(parsed.scheme, SchemeType::Turn | SchemeType::Turns);
    if turn {
      match (username, credential) {
        (Some(username), Some(credential))
          if !credential.is_empty()
            && username.len() <= MAX_TURN_USERNAME_BYTES => {}
        (Some(username), Some(_))
          if username.len() > MAX_TURN_USERNAME_BYTES =>
        {
          return Err(Error::new(
            ErrorKind::InvalidAccess,
            format!(
              "TURN server '{url}': the username is longer than {MAX_TURN_USERNAME_BYTES} bytes"
            ),
          ));
        }
        _ => {
          return Err(Error::new(
            ErrorKind::InvalidAccess,
            format!(
              "TURN server '{url}' needs a username and a non-empty credential"
            ),
          ));
        }
      }
      // W3C webrtc-pc 4.4.1.5: a username or credential that fails RFC 8489
      // section 14.3 / RFC 8265 section 4.1 (the OpaqueString profile: no
      // control, default-ignorable or unassigned code point) is an
      // InvalidAccessError now, not a TURN key that can't be derived later.
      // rtci 0.3 checks its own configuration so; this host gathers from
      // the servers itself, so it checks them here. An empty username stays
      // as it was taken.
      let opaque = |value: &str| {
        value.is_empty() || rtci::stun::opaque::opaque_string(value).is_ok()
      };
      if !opaque(username.unwrap_or_default())
        || !opaque(credential.unwrap_or_default())
      {
        return Err(Error::new(
          ErrorKind::InvalidAccess,
          format!(
            "TURN server '{url}': the username or credential is not an RFC 8265 OpaqueString"
          ),
        ));
      }
    }
    let transport = match (parsed.scheme, parsed.proto) {
      (SchemeType::Turns | SchemeType::Stuns, _) => ServerTransport::Tls,
      (_, ProtoType::Tcp) => ServerTransport::Tcp,
      _ => ServerTransport::Udp,
    };
    Ok(Self {
      url: url.to_string(),
      turn,
      host: parsed.host.trim_matches(['[', ']']).to_string(),
      port: parsed.port,
      username: username.unwrap_or_default().to_string(),
      credential: credential.unwrap_or_default().to_string(),
      transport,
    })
  }
}

/// The stats fields the engine writes from a `SystemInstant`, as
/// milliseconds since the epoch (`rtci_shared::serde::instant_to_epoch`).
const STATS_EPOCH_FIELDS: [&str; 5] = [
  "timestamp",
  "lastPacketSentTimestamp",
  "lastPacketReceivedTimestamp",
  "remoteTimestamp",
  "estimatedPlayoutTimestamp",
];

/// Adds the packets the pacer's full queue refused
/// ([`crate::media::FactorPacer`]) to the selected candidate pair's
/// `packetsDiscardedOnSend` / `bytesDiscardedOnSend`, beside the
/// `availableOutgoingBitrate` that pacer follows: like a packet the socket
/// refused, it never left. The count is the connection's (one pacer).
pub(crate) fn add_pacer_refusals(
  stats: &mut [serde_json::Value],
  (packets, bytes): (u64, u64),
) {
  let selected = stats
    .iter()
    .find(|s| s["type"] == "transport")
    .and_then(|s| s["selectedCandidatePairId"].as_str())
    .map(str::to_owned);
  for s in stats.iter_mut() {
    if s["type"] != "candidate-pair" {
      continue;
    }
    // The sockets are the driver's, so every pair has the members (rtci 0.2
    // leaves them out until the application reports a discard): 0 until
    // something is discarded.
    let refused = selected.as_deref() == s["id"].as_str();
    for (key, n) in [
      ("packetsDiscardedOnSend", packets),
      ("bytesDiscardedOnSend", bytes),
    ] {
      let before = s[key].as_u64().unwrap_or(0);
      s[key] = (before + if refused { n } else { 0 }).into();
    }
  }
}

/// One stats dictionary with its epoch fields made relative to `wall_ms`, the
/// wall clock (milliseconds since the epoch) when the report was asked for:
/// JavaScript adds the Performance time of that moment, so the timestamps are
/// `DOMHighResTimeStamp`s on `performance.timeOrigin`'s timeline (W3C
/// webrtc-stats, hr-time) whatever the wall clock does.
pub fn epoch_fields_relative(
  mut stats: serde_json::Value,
  wall_ms: f64,
) -> serde_json::Value {
  if let Some(map) = stats.as_object_mut() {
    for key in STATS_EPOCH_FIELDS {
      if let Some(ms) = map.get(key).and_then(serde_json::Value::as_f64) {
        map.insert(key.to_string(), serde_json::json!(ms - wall_ms));
      }
    }
  }
  stats
}

/// Options for [`Peer::new`], from `RTCConfiguration`.
#[derive(Default)]
pub struct PeerOptions {
  pub ice_servers: Vec<IceServerSpec>,
  /// `iceTransportPolicy: "relay"`: only relay candidates are signalled.
  pub relay_only: bool,
  /// For `turns:` servers: the runtime's TLS client configuration (its root
  /// store, `--unsafely-ignore-certificate-errors`).
  pub tls: Option<Arc<rustls::ClientConfig>>,
  /// `RTCConfiguration.certificates` (one is generated when empty).
  pub certificates: Vec<RTCCertificate>,
  /// `RTCConfiguration.bundlePolicy`.
  pub bundle_policy: RTCBundlePolicy,
  /// `RTCConfiguration.denoNetwork` (net.rs).
  pub network: Option<Rc<Network>>,
}

/// An event for JavaScript, delivered in batches by [`Peer::next_events`].
/// Data channels are named by their engine handle (`channel`), which
/// exists before the SCTP stream id does.
///
/// `P` is how a received payload is held: [`Payload`] from the engine; a
/// front end that hands buffers to its JavaScript without a copy swaps it
/// for its own buffer type with [`JsEvent::map_payload`].
#[derive(Serialize, Debug)]
#[serde(tag = "type")]
pub enum JsEvent<P = Payload> {
  #[serde(rename = "icecandidate", rename_all = "camelCase")]
  IceCandidate {
    candidate: String,
    sdp_mid: Option<String>,
    #[serde(rename = "sdpMLineIndex")]
    sdp_m_line_index: Option<u16>,
    username_fragment: Option<String>,
    url: Option<String>,
  },
  #[serde(rename = "icecandidateerror", rename_all = "camelCase")]
  IceCandidateError {
    address: Option<String>,
    port: Option<u16>,
    url: String,
    error_code: u16,
    error_text: String,
  },
  #[serde(rename = "signalingstatechange")]
  SignalingState { state: String },
  #[serde(rename = "icegatheringstatechange")]
  IceGatheringState { state: String },
  #[serde(rename = "iceconnectionstatechange")]
  IceConnectionState { state: String },
  #[serde(rename = "connectionstatechange")]
  ConnectionState { state: String },
  #[serde(rename = "negotiationneeded")]
  NegotiationNeeded,
  /// `RTCSctpTransport.state`, from the SCTP association.
  #[serde(rename = "sctpstatechange")]
  SctpState { state: &'static str },
  /// The DTLS transport's own state, as the engine has it (the peer's
  /// close_notify closes it while the connection stays `connected`).
  #[serde(rename = "dtlsstatechange")]
  DtlsState { state: String },
  #[serde(rename = "dcopen", rename_all = "camelCase")]
  DataChannelOpen {
    channel: u32,
    id: Option<u16>,
    label: String,
    protocol: String,
    ordered: bool,
    max_packet_life_time: Option<u16>,
    max_retransmits: Option<u16>,
    negotiated: bool,
    /// The DCEP priority (RFC 8832 5.1): the peer's, for a channel it opened.
    priority: u16,
  },
  #[serde(rename = "dcclosing")]
  DataChannelClosing { channel: u32 },
  #[serde(rename = "dcclose")]
  DataChannelClose { channel: u32 },
  /// A data channel failed (W3C: an `error` event with an `RTCError`, then
  /// the channel closes): the engine's `RTCError` for it
  /// (`RTCPeerConnection::data_channel_error`), and what names the channel.
  #[serde(rename = "dcerror", rename_all = "camelCase")]
  DataChannelError {
    channel: u32,
    error_detail: String,
    message: String,
    sctp_cause_code: Option<u16>,
    label: Option<String>,
    id: Option<u16>,
  },
  /// SCTP took `bytes` more of the channel's application data from its send
  /// queue (W3C: "when the underlying data transport sends data from its
  /// queue ... reduce [[BufferedAmount]]").
  #[serde(rename = "dcsent")]
  DataChannelSent { channel: u32, bytes: f64 },
  #[serde(rename = "dcmessage")]
  DataChannelMessage { channel: u32, text: bool, data: P },
  /// A receiver's first RTP packet since JavaScript last muted its track:
  /// the track unmutes, unless JavaScript muted it again (or started
  /// receiving again) since, which `generation` tells.
  #[serde(rename = "trackunmute")]
  TrackUnmute { transceiver: u32, generation: u32 },
  /// An RTP packet for a `Deno.webrtc.readRtp()` reader (header included).
  #[serde(rename = "rtp")]
  Rtp { transceiver: u32, data: P },
  /// The remote receiver asked a sender for a key frame (PLI / FIR).
  #[serde(rename = "keyframerequest")]
  KeyFrameRequest { transceiver: u32 },
  /// A received frame, for the receiver's encoded transform.
  #[serde(rename = "encodedframe")]
  EncodedFrame {
    transceiver: u32,
    data: P,
    #[serde(rename = "keyFrame")]
    key_frame: bool,
    width: Option<u16>,
    height: Option<u16>,
    info: crate::encoded_frames::ReceivedFrameInfo,
  },
  // wpt100:mediasink
  /// A receiver's RTP stopped for `media_sink::SILENCE`: its track mutes.
  #[serde(rename = "trackmute")]
  TrackMute { transceiver: u32 },
  /// A receiver's video names a new coded size (`getSettings()`).
  #[serde(rename = "trackresize")]
  TrackResize {
    transceiver: u32,
    width: u32,
    height: u32,
  },
  /// A received frame, for `Deno.webrtc.readFrames()` readers.
  #[serde(rename = "mediaframe")]
  MediaFrame {
    transceiver: u32,
    data: P,
    #[serde(rename = "keyFrame")]
    key_frame: bool,
    #[serde(rename = "mimeType")]
    mime_type: String,
    #[serde(rename = "rtpTimestamp")]
    rtp_timestamp: u32,
    width: Option<u32>,
    height: Option<u32>,
  },
  /// A two-phase operation finished ([`Peer::set_remote_description`],
  /// [`Peer::add_ice_candidate`]): `op` is the id the call returned, and
  /// `error` (left out on success) its failure as
  /// `{"kind": "NotCapable", "message": "..."}`, `kind` being an
  /// [`ErrorKind::name`].
  #[serde(rename = "opdone")]
  OpDone {
    op: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Error>,
  },
}

/// A received payload's bytes (a data channel message, an RTP packet, a
/// frame). Serializes as bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload(bytes::Bytes);

impl Payload {
  pub(crate) fn new(bytes: impl Into<bytes::Bytes>) -> Self {
    Self(bytes.into())
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.0
  }

  /// The bytes (`Vec::from` of them takes the buffer without a copy when
  /// nothing else holds it).
  pub fn into_bytes(self) -> bytes::Bytes {
    self.0
  }

  #[cfg(test)]
  pub fn bytes(&self) -> Vec<u8> {
    self.0.to_vec()
  }
}

impl Serialize for Payload {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(&self.0)
  }
}

impl<P> JsEvent<P> {
  /// The same event with its payload (if any) converted by `f`.
  pub fn map_payload<Q>(self, f: impl FnOnce(P) -> Q) -> JsEvent<Q> {
    use JsEvent as E;
    match self {
      E::IceCandidate {
        candidate,
        sdp_mid,
        sdp_m_line_index,
        username_fragment,
        url,
      } => E::IceCandidate {
        candidate,
        sdp_mid,
        sdp_m_line_index,
        username_fragment,
        url,
      },
      E::IceCandidateError {
        address,
        port,
        url,
        error_code,
        error_text,
      } => E::IceCandidateError {
        address,
        port,
        url,
        error_code,
        error_text,
      },
      E::SignalingState { state } => E::SignalingState { state },
      E::IceGatheringState { state } => E::IceGatheringState { state },
      E::IceConnectionState { state } => E::IceConnectionState { state },
      E::ConnectionState { state } => E::ConnectionState { state },
      E::NegotiationNeeded => E::NegotiationNeeded,
      E::OpDone { op, error } => E::OpDone { op, error },
      E::SctpState { state } => E::SctpState { state },
      E::DtlsState { state } => E::DtlsState { state },
      E::DataChannelOpen {
        channel,
        id,
        label,
        protocol,
        ordered,
        max_packet_life_time,
        max_retransmits,
        negotiated,
        priority,
      } => E::DataChannelOpen {
        channel,
        id,
        label,
        protocol,
        ordered,
        max_packet_life_time,
        max_retransmits,
        negotiated,
        priority,
      },
      E::DataChannelClosing { channel } => E::DataChannelClosing { channel },
      E::DataChannelClose { channel } => E::DataChannelClose { channel },
      E::DataChannelError {
        channel,
        error_detail,
        message,
        sctp_cause_code,
        label,
        id,
      } => E::DataChannelError {
        channel,
        error_detail,
        message,
        sctp_cause_code,
        label,
        id,
      },
      E::DataChannelSent { channel, bytes } => {
        E::DataChannelSent { channel, bytes }
      }
      E::DataChannelMessage {
        channel,
        text,
        data,
      } => E::DataChannelMessage {
        channel,
        text,
        data: f(data),
      },
      E::TrackUnmute {
        transceiver,
        generation,
      } => E::TrackUnmute {
        transceiver,
        generation,
      },
      E::Rtp { transceiver, data } => E::Rtp {
        transceiver,
        data: f(data),
      },
      E::KeyFrameRequest { transceiver } => E::KeyFrameRequest { transceiver },
      E::EncodedFrame {
        transceiver,
        data,
        key_frame,
        width,
        height,
        info,
      } => E::EncodedFrame {
        transceiver,
        data: f(data),
        key_frame,
        width,
        height,
        info,
      },
      E::TrackMute { transceiver } => E::TrackMute { transceiver },
      E::TrackResize {
        transceiver,
        width,
        height,
      } => E::TrackResize {
        transceiver,
        width,
        height,
      },
      E::MediaFrame {
        transceiver,
        data,
        key_frame,
        mime_type,
        rtp_timestamp,
        width,
        height,
      } => E::MediaFrame {
        transceiver,
        data: f(data),
        key_frame,
        mime_type,
        rtp_timestamp,
        width,
        height,
      },
    }
  }
}

/// A datagram one of the readers received. `stream` is the index of the
/// server client whose TCP/TLS connection carried it.
pub(crate) struct Datagram {
  pub(crate) local: SocketAddr,
  pub(crate) from: SocketAddr,
  pub(crate) stream: Option<usize>,
  /// Which kind of socket it came from.
  pub(crate) via: Via,
  pub(crate) data: BytesMut,
  /// A TCP/TLS link to a TURN server ended (`stream` names it): why.
  pub(crate) closed: Option<String>,
  /// The ECN codepoint a UDP datagram arrived with (`None`: Not-ECT, or a
  /// socket without ECN; always `None` over TCP and TURN).
  pub(crate) ecn: Option<EcnCodepoint>,
}

/// Where a [`Datagram`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
  /// A UDP socket, or a TURN server's stream (`Datagram::stream`).
  Socket,
  /// The ICE-TCP connection with this id.
  IceTcp(u64),
  /// The mDNS socket.
  Mdns,
}

/// One ICE-TCP connection, accepted on a passive candidate or dialled from
/// an active one.
struct TcpLink {
  id: u64,
  writer: mpsc::Sender<Vec<u8>>,
}

/// The connection's UDP socket for one address family.
struct UdpEndpoint {
  socket: Rc<EcnUdpSocket>,
  /// What the socket is bound to; a wildcard address for a wildcard bind.
  bound: SocketAddr,
  /// The host candidate addresses on this socket's port.
  hosts: Vec<IpAddr>,
}

enum ServerLink {
  Udp,
  /// A TCP or TLS connection: frames for the writer task.
  Stream(mpsc::UnboundedSender<Vec<u8>>),
}

/// One STUN/TURN client, for one ICE server URL.
struct ServerClient {
  url: String,
  client: TurnClient,
  /// The client's local address: a host candidate address on the UDP
  /// socket, or the stream's local address.
  base: SocketAddr,
  server: SocketAddr,
  link: ServerLink,
  binding: Option<TransactionId>,
  allocate: Option<TransactionId>,
  relay: Option<SocketAddr>,
}

impl ServerClient {
  fn pending(&self) -> bool {
    self.binding.is_some() || self.allocate.is_some()
  }

  fn protocol(&self) -> TransportProtocol {
    match self.link {
      ServerLink::Udp => TransportProtocol::UDP,
      ServerLink::Stream(_) => TransportProtocol::TCP,
    }
  }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum GatherPhase {
  NotStarted,
  Running,
  Complete,
}

/// The engine and the I/O state around it, shared by ops and the driver.
pub struct Core {
  pub pc: RTCPeerConnection,
  options: PeerOptions,
  endpoints: Vec<UdpEndpoint>,
  servers: Vec<ServerClient>,
  gathering: GatherPhase,
  /// ICE server URLs still being resolved / connected before their client
  /// exists.
  resolving: usize,
  /// The first gathering waits for the gate's answers for its binds.
  binds_pending: bool,
  srflx_seen: HashSet<SocketAddr>,
  pub(crate) events: VecDeque<JsEvent>,
  allowed: HashSet<SocketAddr>,
  refused: HashSet<SocketAddr>,
  /// Peer IP -> the local IP the OS routes to it from (wildcard sockets).
  /// Only for addresses ICE or the permission gate vouched for (see
  /// [`Core::local_for`]), and at most [`MAX_ROUTES`].
  routes: HashMap<IpAddr, IpAddr>,
  /// The selected candidate pair as (local, remote): where the engine's
  /// last non-STUN datagram went.
  selected: Option<(SocketAddr, SocketAddr)>,
  /// Remote addresses that sent STUN (see [`Core::is_from_selected_pair`]).
  stun_peers: HashSet<SocketAddr>,
  /// ICE is connected or completed.
  ice_up: bool,
  /// When ICE last reached connected/completed while DTLS hadn't.
  ice_up_at: Option<Instant>,
  dtls_connected: bool,
  /// A synthetic `failed` was reported (watchdog or panic): later engine
  /// connection states other than `closed` are not reported.
  failed: bool,
  recv_tx: mpsc::Sender<Datagram>,
  recv_rx: Option<mpsc::Receiver<Datagram>>,
  /// Transceivers, senders and receivers (media.rs).
  pub(crate) media: MediaState,
  /// Receivers whose frames go to an encoded transform (encoded_frames.rs).
  pub(crate) transforms: crate::encoded_frames::ReceiverTransforms,
  /// Received frames, sizes and silence per receiver (media_sink.rs).
  pub(crate) sinks: crate::media_sink::MediaSinks,
  /// A remote candidate is known (signalled, or a check arrived): until
  /// then ICE stays `new`, as the spec's `checking` needs one.
  remote_known: bool,
  /// `collect_events` wrote RTCP (a key-frame request after a loss): the
  /// pump goes round again so that it leaves now, not with the next
  /// datagram or timer.
  pub(crate) wrote_rtcp: bool,
  /// The engine went `checking` before that: reported once one is.
  checking_held: bool,
  /// An ICE restart's `checking` on a connected transport was not reported
  /// (see `collect_events`); cleared by the next other ICE state.
  restart_masked: bool,
  /// When `checking` was last reported (see [`CHECKING_STALL`]).
  checking_since: Option<Instant>,
  /// Per data channel handle, the application bytes SCTP had taken from the
  /// send queue when last reported (`track_sent`).
  sent: HashMap<u32, u64>,
  /// The `RTCSctpTransport` state last reported ("" before any).
  sctp_state: &'static str,
  /// The DTLS transport state last reported ("" before any).
  dtls_state: String,
  /// Local candidates signalled in this gathering phase (an ICE restart
  /// starts a new one).
  local_gathered: usize,
  /// The remote side signalled end-of-candidates for its current ICE
  /// generation (`addIceCandidate` with an empty candidate, or
  /// `a=end-of-candidates`).
  remote_gathered: bool,
  /// The current gathering phase runs under the relay-only ICE transport
  /// policy (`relay_only` when it started: the first gathering, or the ICE
  /// restart that applied a `setConfiguration`). Its traffic to and from the
  /// peer goes through TURN relays only (see [`Core::relay_path`]).
  relay_generation: bool,
  /// The connection itself, for a shared-port network's routes.
  this: Weak<Peer>,
  /// The socket factory (every socket the connection opens).
  pub(crate) io: Rc<dyn NetIo>,
  /// The permission gate, with the answers it gave this connection.
  gate: Rc<GateCache>,
  /// ICE-TCP connections by remote address.
  tcp_links: HashMap<SocketAddr, TcpLink>,
  /// Remote passive candidates being dialled, with the frames waiting for
  /// the connection.
  tcp_dialing: HashMap<SocketAddr, Vec<Vec<u8>>>,
  next_tcp_link: u64,
  /// The selected pair is an ICE-TCP one.
  selected_tcp: bool,
  /// What this connection does with `.local` candidates (`Off` when mDNS
  /// can't be used here: loopback only, or a permission refused).
  mdns_mode: MdnsMode,
  /// The mDNS socket, once opened.
  mdns_socket: Option<Rc<EcnUdpSocket>>,
  /// Opening the mDNS socket failed (reported once), or the gate refused
  /// it.
  mdns_failed: bool,
  /// The gate's allow for the mDNS socket, once it gave one.
  mdns_token: Option<GateToken>,
  /// 1:1 NAT in host mode is the engine's (`with_nat_1to1_ips`): a host
  /// candidate is added on its private address and announced on the public
  /// one, its base staying the private socket, so the addresses the engine
  /// reads and writes on are the sockets' own. Off with mDNS names (the
  /// engine can't map a name), where the public address is signalled here.
  engine_nat: bool,
  /// The remote description's `a=simulcast` lines the engine was given
  /// without a repeated rid-id, each with the line as signalled
  /// ([`simulcast_without_repeated_rids`]): `remoteDescription` shows the
  /// signalled one.
  remote_simulcast_lines: Vec<(String, String)>,
  /// The beginnings of the last datagrams sent through a TURN relay, so a
  /// TURN message the socket refused for its size can be traced to the
  /// path the engine sent on ([`Core::relayed_too_big`]).
  relayed_recent: VecDeque<RelayedWrite>,
}

/// How many relayed datagrams [`Core::relayed_recent`] remembers.
const RELAYED_RECENT: usize = 16;

/// How many octets of a relayed datagram [`RelayedWrite`] keeps: more than
/// the 13 the engine needs to match a quote against a DTLS datagram it sent
/// (RFC 8899 section 4.6.1), and enough to tell datagrams apart.
const RELAYED_HEAD: usize = 32;

/// A datagram the engine sent through a TURN relay: the relayed address it
/// went from, the peer, and its first octets.
struct RelayedWrite {
  relay: SocketAddr,
  peer: SocketAddr,
  head: [u8; RELAYED_HEAD],
  len: usize,
}

impl RelayedWrite {
  fn head(&self) -> &[u8] {
    &self.head[..self.len]
  }
}

/// The newest of `recent` sent from `relay` whose first octets (13 at
/// least, so a short match means nothing) the TURN message `message` holds.
fn find_relayed<'a>(
  recent: &'a VecDeque<RelayedWrite>,
  relay: SocketAddr,
  message: &[u8],
) -> Option<&'a RelayedWrite> {
  recent.iter().rev().find(|w| {
    w.relay == relay
      && w.len >= 13
      && message.windows(w.len).any(|window| window == w.head())
  })
}

/// RFC 7983 section 7: a first octet of 20 to 63 is DTLS.
fn is_dtls(data: &[u8]) -> bool {
  data.first().is_some_and(|b| (20..=63).contains(b))
}

/// One candidate of [`SelectedPair`], with the fields JavaScript needs to
/// build the `RTCIceCandidate` (a peer-reflexive remote candidate is exposed
/// without its address, so it can't be found among the signalled ones).
#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PairCandidate {
  /// `ip:port` (`[ip]:port` for IPv6), as the signalled candidates are matched.
  pub addr: String,
  pub address: String,
  pub port: u16,
  pub protocol: String,
  #[serde(rename = "type")]
  pub typ: String,
  pub foundation: String,
  pub priority: u32,
  pub related_address: String,
  pub related_port: u16,
}

impl PairCandidate {
  pub(crate) fn of(
    c: &rtci::peer_connection::transport::RTCIceCandidate,
  ) -> Self {
    let addr = match c.address.parse::<IpAddr>() {
      Ok(IpAddr::V6(ip)) => format!("[{ip}]:{}", c.port),
      Ok(IpAddr::V4(ip)) => format!("{ip}:{}", c.port),
      Err(_) => format!("{}:{}", c.address, c.port),
    };
    Self {
      addr,
      address: c.address.clone(),
      port: c.port,
      protocol: c.protocol.to_string(),
      typ: c.typ.to_string(),
      foundation: c.foundation.clone(),
      priority: c.priority,
      related_address: c.related_address.clone(),
      related_port: c.related_port,
    }
  }
}

/// The ICE agent's selected candidate pair.
#[derive(serde::Serialize, Debug)]
pub struct SelectedPair {
  pub local: PairCandidate,
  pub remote: PairCandidate,
}

/// The four description slots of a connection, each `(type, sdp)`.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerDescriptions {
  pub current_local: Option<(String, String)>,
  pub pending_local: Option<(String, String)>,
  pub current_remote: Option<(String, String)>,
  pub pending_remote: Option<(String, String)>,
}

pub struct Peer {
  pub(crate) core: RefCell<Core>,
  /// The permission gate, with the answers it gave this connection.
  gate: Rc<GateCache>,
  /// `setRemoteDescription` / `addIceCandidate` operations waiting, in
  /// order, for the gate (or for the one before them).
  ops: RefCell<VecDeque<(u32, PendingOp)>>,
  /// The operation the ops task is running, if any.
  current_op: Cell<Option<u32>>,
  /// The ops task is running.
  ops_running: Cell<bool>,
  last_op: Cell<u32>,
  /// Ops -> driver: there is something to flush.
  wake: Notify,
  /// Driver -> `op_webrtc_pc_next_events`: `core.events` is not empty.
  events_ready: Notify,
  cancel: Cancel,
  closed: Cell<bool>,
  driver_started: Cell<bool>,
}

/// A queued two-phase operation (its outcome is the `opdone` event).
type PendingOp = LocalBoxFuture<'static, Result<(), Error>>;

/// When a remote description's line is given to the engine.
enum Keep {
  Always,
  /// A candidate whose address the gate must allow (else the call fails).
  Allowed(Reach),
  /// A `.local` candidate: when the connection can resolve it.
  Mdns,
}

pub(crate) fn rtc_err(e: impl std::fmt::Display) -> Error {
  Error::new(ErrorKind::Operation, e.to_string())
}

/// The largest session description handed to the engine, in bytes (the
/// engine's own `MAX_SDP_SIZE`, 1 MiB).
pub(crate) const MAX_SDP_BYTES: usize = 1 << 20;

/// Refuses an offer, answer or pranswer longer than [`MAX_SDP_BYTES`] before
/// anything reads it, with the OperationError a description the engine can't
/// parse gets. A rollback's text is ignored, and an unknown type stays the
/// TypeError `description` reports.
pub(crate) fn check_sdp_size(kind: &str, sdp: &str) -> Result<(), Error> {
  if matches!(kind, "offer" | "answer" | "pranswer")
    && sdp.len() > MAX_SDP_BYTES
  {
    return Err(Error::new(
      ErrorKind::Operation,
      format!(
        "session description of {} bytes exceeds {MAX_SDP_BYTES}",
        sdp.len()
      ),
    ));
  }
  Ok(())
}

/// Whether an SDP has an m-section that isn't rejected: port zero without
/// `a=bundle-only` is a rejected one (RFC 8843 §6).
pub(crate) fn has_live_media_section(sdp: &str) -> bool {
  sdp.split("\nm=").skip(1).any(|section| {
    let port = section.split_ascii_whitespace().nth(1);
    port != Some("0") || section.contains("a=bundle-only")
  })
}

/// An engine error applying a description: a type the signaling state
/// doesn't take (RFC 9429 §5.5 / §5.6) is an InvalidStateError (W3C "set the
/// RTCSessionDescription", step 4); anything else an OperationError.
fn description_err(e: RtcError) -> Error {
  match e {
    RtcError::ErrSignalingStateCannotRollback
    | RtcError::ErrSignalingStateProposedTransitionInvalid(_) => {
      Error::new(ErrorKind::InvalidState, e.to_string())
    }
    // A description the engine can't apply as written (the legacy
    // InvalidAccessError browsers and the WPT keep).
    RtcError::ErrSessionDescriptionInvalidIceCredentials => {
      Error::new(ErrorKind::InvalidAccess, e.to_string())
    }
    e => rtc_err(e),
  }
}

/// The candidate's transport, address and port, from a candidate attribute
/// value (`candidate:<foundation> <component> <transport> <priority>
/// <address> <port> typ ...`).
pub fn candidate_address(candidate: &str) -> Option<(String, String, u16)> {
  let value = candidate
    .trim()
    .strip_prefix("a=")
    .unwrap_or(candidate.trim());
  let value = value.strip_prefix("candidate:").unwrap_or(value);
  let mut fields = value.split_ascii_whitespace();
  let _foundation = fields.next()?;
  let _component = fields.next()?;
  let transport = fields.next()?.to_ascii_lowercase();
  let _priority = fields.next()?;
  let address = fields.next()?.to_string();
  let port = fields.next()?.parse().ok()?;
  Some((transport, address, port))
}

/// What to do with a remote candidate before the engine sees it.
#[derive(Debug, PartialEq, Eq)]
pub enum RemoteCandidate {
  /// A UDP candidate with a literal address: check it, then add it.
  Udp(SocketAddr),
  /// A passive (or simultaneous-open) TCP candidate with a literal address,
  /// on a connection doing ICE over TCP: check it, then add it.
  Tcp(SocketAddr),
  /// An mDNS `.local` host candidate, on a connection that resolves them:
  /// the engine resolves it, and the address it resolves to is checked
  /// against the net permission before anything is sent there.
  Mdns,
  /// An active TCP candidate, on a connection doing ICE over TCP: handed
  /// to the engine unchecked, since nothing is sent to it (its port is RFC
  /// 6544's placeholder 9; the peer dials our passive candidate). The
  /// engine's check list then waits at end-of-candidates for that dial
  /// rather than failing with no pair (RFC 8838 section 8), until its
  /// checking timeout.
  Active,
  /// Skipped and reported as accepted, as a browser does with a candidate it
  /// cannot use: TCP candidates without ICE over TCP (a `tcpPort` network),
  /// untyped TCP candidates, and `.local` names when mDNS is off (such a
  /// peer is still reached as a peer-reflexive candidate once its checks
  /// arrive).
  Ignore,
}

/// The `tcptype` of a candidate attribute value, if it has one.
fn candidate_tcp_type(candidate: &str) -> Option<TcpType> {
  let mut fields = candidate.split_ascii_whitespace();
  while let Some(field) = fields.next() {
    if field.eq_ignore_ascii_case("tcptype") {
      return fields
        .next()
        .map(|t| TcpType::from(t.to_ascii_lowercase().as_str()));
    }
  }
  None
}

/// Classifies a remote candidate for a connection that does (`tcp`) or
/// doesn't do ICE over TCP, and does (`mdns`) or doesn't resolve `.local`
/// names.
pub fn classify_remote_candidate(
  candidate: &str,
  tcp: bool,
  mdns: bool,
) -> Result<RemoteCandidate, Error> {
  let Some((transport, address, port)) = candidate_address(candidate) else {
    return Err(Error::new(
      ErrorKind::Operation,
      format!("Invalid ICE candidate '{candidate}'"),
    ));
  };
  let is_tcp = match transport.as_str() {
    "udp" => false,
    "tcp" if tcp => true,
    _ => return Ok(RemoteCandidate::Ignore),
  };
  if is_tcp {
    match candidate_tcp_type(candidate) {
      Some(TcpType::Passive | TcpType::SimultaneousOpen) => {}
      Some(TcpType::Active) => return Ok(RemoteCandidate::Active),
      _ => return Ok(RemoteCandidate::Ignore),
    }
  }
  match address.trim_matches(['[', ']']).parse::<IpAddr>() {
    Ok(ip) if is_tcp => Ok(RemoteCandidate::Tcp(SocketAddr::new(ip, port))),
    Ok(ip) => Ok(RemoteCandidate::Udp(SocketAddr::new(ip, port))),
    Err(_) if mdns && is_mdns_name(&address) => Ok(RemoteCandidate::Mdns),
    Err(_) => Ok(RemoteCandidate::Ignore),
  }
}

/// A host candidate's `<name>.local` address (RFC 6762 names; WebRTC's are
/// `<uuid>.local`).
fn is_mdns_name(address: &str) -> bool {
  let lower = address.to_ascii_lowercase();
  let Some(label) = lower.strip_suffix(".local") else {
    return false;
  };
  !label.is_empty()
    && label.len() <= 63
    && label
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether this connection can use mDNS at all: never with
/// `DENO_WEBRTC_LOOPBACK_ONLY=1`, and only with the permissions the socket
/// needs (listening on the wildcard address, sending to the mDNS group) and
/// interface enumeration, without which the connection is on loopback and
/// can't reach a LAN address anyway.
///
/// Asks in that order, each question once the one before is allowed; the
/// token is the bind's.
async fn mdns_permitted(gate: Rc<GateCache>) -> Result<GateToken, String> {
  if loopback_only() {
    return Err("DENO_WEBRTC_LOOPBACK_ONLY=1".to_string());
  }
  gate.interfaces().await?;
  let token = gate
    .verdict(Reach::bind(
      ReachKind::Mdns,
      Proto::Udp,
      IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    ))
    .await?;
  gate
    .verdict(Reach::connect(ReachKind::Mdns, Proto::Udp, MDNS_DEST_ADDR))
    .await?;
  Ok(token)
}

/// An `a=simulcast` value (RFC 8853 section 5.1: `<direction> <alt-list>
/// [<direction> <alt-list>]`) without the rid-ids it repeats, or `None` when
/// it repeats none. webrtc-pc ignores a repeated rid in a remote offer
/// (w3c/webrtc-pc#2780, WPT `simulcast/negotiation-encodings`
/// "Duplicate rids in sRD(offer) are ignored"); rtci 0.2 refuses the
/// description for it (RFC 8853 section 5.8).
pub(crate) fn simulcast_without_repeated_rids(value: &str) -> Option<String> {
  let mut seen: Vec<&str> = Vec::new();
  let mut repeated = false;
  let mut fields: Vec<String> = Vec::new();
  for (i, field) in value.split(' ').enumerate() {
    // Odd fields are the rid lists; the others the directions.
    if i % 2 == 0 {
      fields.push(field.to_string());
      continue;
    }
    let mut alternatives: Vec<String> = Vec::new();
    for alternative in field.split(';') {
      let mut rids: Vec<&str> = Vec::new();
      for rid in alternative.split(',') {
        let id = rid.strip_prefix('~').unwrap_or(rid);
        if seen.contains(&id) {
          repeated = true;
        } else {
          seen.push(id);
          rids.push(rid);
        }
      }
      if !rids.is_empty() {
        alternatives.push(rids.join(","));
      }
    }
    fields.push(alternatives.join(";"));
  }
  repeated.then(|| fields.join(" "))
}

/// Whether an `a=extmap` value (`<id>[/<direction>] <uri> [attributes]`)
/// names its extension by an absolute URI, and for RFC 6904's encrypted form
/// (`urn:ietf:params:rtp-hdrext:encrypt <uri>`) the one it encrypts too.
pub(crate) fn extmap_names_absolute_uris(value: &str) -> bool {
  fn absolute(uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once(':') else {
      return false;
    };
    !rest.is_empty()
      && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
      && scheme
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
  }
  let mut tokens = value.split_ascii_whitespace().skip(1);
  match tokens.next() {
    Some("urn:ietf:params:rtp-hdrext:encrypt") => {
      tokens.next().is_none_or(absolute)
    }
    Some(uri) => absolute(uri),
    // A line without a URI is malformed, which the engine judges.
    None => true,
  }
}

/// Whether `name` is an SDP `attribute-name`, a token (RFC 8866 section 9:
/// `token-char = %x21 / %x23-27 / %x2A-2B / %x2D-2E / %x30-39 / %x41-5A /
/// %x5E-7E`).
pub(crate) fn is_attribute_name(name: &str) -> bool {
  !name.is_empty()
    && name.bytes().all(|b| {
      matches!(b,
        0x21 | 0x23..=0x27 | 0x2a..=0x2b | 0x2d..=0x2e | 0x30..=0x39
          | 0x41..=0x5a | 0x5e..=0x7e)
    })
}

/// Whether an `a=identity` value has RFC 8827 section 5's form, which the
/// engine's SDP parser requires: a base64 assertion, then single-space
/// separated extensions.
fn is_identity_value(value: &str) -> bool {
  let mut fields = value.split(' ');
  let assertion = fields.next().unwrap_or_default();
  let bytes = assertion.as_bytes();
  let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
  !bytes.is_empty()
    && bytes.len().is_multiple_of(4)
    && pad <= 2
    && bytes[..bytes.len() - pad]
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
    && fields.all(|f| !f.is_empty())
}

/// Sends one mDNS message to the IPv4 group from `from`, the address the
/// engine says it leaves from: an answer leaves from the address its record
/// names (rtci-mdns aggregates records per address), on that address's
/// interface (RFC 6762 section 14), so that its IP source is that address. A
/// resolver takes an A record only from the address it names, and only from
/// an on-link source (RFC 6762 section 11, the engine's hardening): sent from
/// the wildcard socket's default multicast interface instead, every answer
/// left from one address (a cloud host's public one, refused as off-link),
/// and no `.local` name resolved. A message from the unspecified address (a
/// query) or an IPv6 one (this socket is IPv4) takes the default interface.
fn send_mdns(socket: &EcnUdpSocket, message: &[u8], from: IpAddr) {
  let interface = match from {
    IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => v4,
    _ => Ipv4Addr::UNSPECIFIED,
  };
  if let Err(e) =
    socket2::SockRef::from(&**socket).set_multicast_if_v4(&interface)
  {
    log::debug!("webrtc: mDNS interface {interface}: {e}");
    return;
  }
  if let Err(e) = socket.try_send_to(message, MDNS_DEST_ADDR) {
    log::debug!("webrtc: mDNS send from {interface}: {e}");
  }
}

/// Hides the base address a server-reflexive or relay candidate names
/// (`raddr` / `rport`) when the host candidates are published under mDNS
/// names, as browsers do: it is the host address the name stands for.
pub(crate) fn redact_related_address(candidate: &str) -> String {
  let mut out = Vec::new();
  let mut fields = candidate.split(' ');
  while let Some(field) = fields.next() {
    out.push(field.to_string());
    let hidden = match field {
      "raddr" => fields
        .next()
        .map(|addr| if addr.contains(':') { "::" } else { "0.0.0.0" }),
      "rport" => fields.next().map(|_| "0"),
      _ => None,
    };
    if let Some(value) = hidden {
      out.push(value.to_string());
    }
  }
  out.join(" ")
}

/// `DENO_WEBRTC_LOOPBACK_ONLY=1`: gather on `127.0.0.1` alone, never binding
/// the wildcard address (test machines whose firewall asks about every
/// non-loopback listener; two peers on one machine still connect). Read by
/// the runtime like its other `DENO_*` switches, without `--allow-env`.
pub(crate) fn loopback_only() -> bool {
  std::env::var_os("DENO_WEBRTC_LOOPBACK_ONLY").is_some_and(|v| v == "1")
}

/// The machine's usable interface addresses (no loopback, no link-local),
/// of the named interfaces only when `names` is given.
pub(crate) fn interface_addresses(names: Option<&[String]>) -> Vec<IpAddr> {
  let Ok(ifaces) = netif::up() else {
    return Vec::new();
  };
  let mut out = Vec::new();
  for iface in ifaces {
    if names.is_some_and(|names| !names.iter().any(|n| n == iface.name())) {
      continue;
    }
    let ip = *iface.address();
    let usable = match ip {
      IpAddr::V4(v4) => {
        !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified()
      }
      IpAddr::V6(v6) => {
        // Link-local addresses need a scope id the candidate grammar can't
        // carry; IPv4-mapped ones duplicate the IPv4 candidate.
        !v6.is_loopback()
          && !v6.is_unspecified()
          && (v6.segments()[0] & 0xffc0) != 0xfe80
          && v6.to_ipv4_mapped().is_none()
      }
    };
    if usable && !out.contains(&ip) {
      out.push(ip);
    }
  }
  out
}

/// RFC 7983 demultiplexing: a STUN message starts with 0-3.
fn is_stun(data: &[u8]) -> bool {
  data.first().is_some_and(|b| *b < 4)
}

fn candidate_line(
  candidate: rtci::shared::error::Result<rtci::ice::candidate::Candidate>,
) -> Result<String, Error> {
  let candidate = candidate.map_err(rtc_err)?;
  Ok(
    RTCIceCandidate::from(&candidate)
      .to_json()
      .map_err(rtc_err)?
      .candidate,
  )
}

fn base_config(addr: SocketAddr) -> CandidateConfig {
  CandidateConfig {
    network: "udp".to_owned(),
    address: addr.ip().to_string(),
    port: addr.port(),
    component: 1,
    ..Default::default()
  }
}

/// An ICE-TCP host candidate's line.
fn tcp_host_line(addr: SocketAddr, tcp_type: TcpType) -> Result<String, Error> {
  candidate_line(
    CandidateHostConfig {
      base_config: CandidateConfig {
        network: "tcp".to_owned(),
        ..base_config(addr)
      },
      tcp_type,
    }
    .new_candidate_host(),
  )
}

/// The length of the first complete RFC 6544 frame in `buf` (a STUN message
/// or a padded ChannelData message), `Some(0)` for an incomplete one, `None`
/// for garbage.
fn stream_frame_len(buf: &[u8]) -> Option<usize> {
  if buf.len() < 4 {
    return Some(0);
  }
  let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
  let total = match buf[0] >> 6 {
    0 => 20 + len,
    1 => 4 + len.div_ceil(4) * 4,
    _ => return None,
  };
  if total > MAX_STREAM_FRAME {
    return None;
  }
  Some(if buf.len() >= total { total } else { 0 })
}

impl Core {
  /// The local description's first media section id, for candidates the
  /// engine reports without one (W3C: `sdpMid` of the bundled section).
  fn first_mid(&self) -> Option<String> {
    let desc = self.pc.local_description()?;
    desc.sdp.lines().find_map(|l| {
      l.trim_end()
        .strip_prefix("a=mid:")
        .map(|mid| mid.trim().to_string())
    })
  }

  fn local_ufrag(&self) -> Option<String> {
    let desc = self.pc.local_description()?;
    desc.sdp.lines().find_map(|l| {
      l.trim_end()
        .strip_prefix("a=ice-ufrag:")
        .map(|u| u.trim().to_string())
    })
  }

  fn add_local(
    &mut self,
    candidate: String,
    url: Option<String>,
  ) -> Result<(), Error> {
    self
      .pc
      .add_local_candidate(RTCIceCandidateInit {
        candidate,
        url,
        ..Default::default()
      })
      .map_err(rtc_err)?;
    self.local_gathered += 1;
    Ok(())
  }

  fn remote_ufrag(&self) -> Option<String> {
    let desc = self.pc.remote_description()?;
    desc.sdp.lines().find_map(|l| {
      l.trim_end()
        .strip_prefix("a=ice-ufrag:")
        .map(|u| u.trim().to_string())
    })
  }

  /// W3C `RTCSctpTransport.state`: `connecting` until the association is
  /// up, `connected`, then `closed` for good once it ends (the engine forgets
  /// a closed association, so anything after `connected` is `closed`).
  fn track_sctp_state(&mut self) {
    let Some(engine) = self.pc.sctp().map(|s| s.state()) else {
      return;
    };
    let next = match (self.sctp_state, engine) {
      ("closed", _) => "closed",
      (_, RTCSctpTransportState::Connected) => "connected",
      ("connected", _) | (_, RTCSctpTransportState::Closed) => "closed",
      _ => "connecting",
    };
    if next != self.sctp_state {
      self.sctp_state = next;
      self.events.push_back(JsEvent::SctpState { state: next });
    }
  }

  /// Reports what each channel's SCTP stream has sent since the last pass.
  fn track_sent(&mut self) {
    let handles: Vec<u32> = self.sent.keys().copied().collect();
    for handle in handles {
      let Some(now) = self
        .pc
        .data_channel(handle as RTCDataChannelId)
        .map(|c| c.bytes_dequeued())
      else {
        self.sent.remove(&handle);
        continue;
      };
      let last = self.sent.insert(handle, now).unwrap_or(0);
      if now > last {
        self.events.push_back(JsEvent::DataChannelSent {
          channel: handle,
          bytes: (now - last) as f64,
        });
      }
    }
  }

  /// The DTLS transport's state: reached through the SCTP transport, else
  /// through a receiver (all of them share the one bundled transport).
  fn track_dtls_state(&mut self) {
    let state = match self.pc.sctp() {
      Some(sctp) => Some(sctp.transport().state()),
      None => {
        let receivers: Vec<_> = self.pc.get_receivers().collect();
        receivers.into_iter().find_map(|id| {
          self
            .pc
            .rtp_receiver(id)
            .and_then(|r| r.transport().map(|t| t.state()))
        })
      }
    };
    let Some(state) = state.map(|s| s.to_string()) else {
      return;
    };
    if state != self.dtls_state {
      self.dtls_state.clone_from(&state);
      self.events.push_back(JsEvent::DtlsState { state });
    }
  }

  /// The engine's ICE transport's selected pair, reached through the SCTP
  /// transport, else through a receiver or a sender (all of them share the one
  /// bundled transport; a receiver or sender has one once it has a mid).
  fn ice_selected_pair(&mut self) -> Option<SelectedPair> {
    let to_pair =
      |p: rtci::peer_connection::transport::RTCIceCandidatePair| SelectedPair {
        local: PairCandidate::of(p.local()),
        remote: PairCandidate::of(p.remote()),
      };
    if let Some(sctp) = self.pc.sctp() {
      return sctp
        .transport()
        .ice_transport()
        .get_selected_candidate_pair()
        .map(to_pair);
    }
    let receivers: Vec<_> = self.pc.get_receivers().collect();
    for id in receivers {
      let pair = self.pc.rtp_receiver(id).and_then(|r| {
        r.transport()
          .map(|t| t.ice_transport().get_selected_candidate_pair())
      });
      match pair {
        Some(pair) => return pair.map(to_pair),
        None => continue,
      }
    }
    let senders: Vec<_> = self.pc.get_senders().collect();
    for id in senders {
      let pair = self.pc.rtp_sender(id).and_then(|s| {
        s.transport()
          .map(|t| t.ice_transport().get_selected_candidate_pair())
      });
      match pair {
        Some(pair) => return pair.map(to_pair),
        None => continue,
      }
    }
    None
  }

  /// W3C webrtc-pc 5.6.4 "failed" ("either zero local candidates were
  /// gathered or the PAC timer has expired"): with gathering complete on
  /// both sides and no local candidate at all (a relay-only policy without
  /// a TURN server), nothing can ever connect, so ICE is `failed` rather
  /// than left `checking` until the timeout.
  ///
  /// A connection with local candidates and none from the remote side is
  /// left to the engine: the peer, which has ours, can still check us and
  /// form a peer-reflexive pair, and rtci 0.3's RFC 8863 PAC timer holds the
  /// check list (39.5 s with the defaults) for that check before failing it.
  fn fail_without_pairs(&mut self) {
    if self.failed
      || self.gathering != GatherPhase::Complete
      || !self.remote_gathered
      || self.pc.remote_description().is_none()
    {
      return;
    }
    if self.local_gathered == 0 {
      self.fail("no local candidates, and gathering is complete");
    }
  }

  fn report_error(
    &mut self,
    url: &str,
    base: Option<SocketAddr>,
    error_code: u16,
    error_text: String,
  ) {
    self.events.push_back(JsEvent::IceCandidateError {
      address: base.map(|b| b.ip().to_string()),
      port: base.map(|b| b.port()),
      url: url.to_string(),
      error_code,
      error_text,
    });
  }

  /// Reports `failed` on the engine's behalf (watchdog, panic).
  fn fail(&mut self, why: &str) {
    if self.failed {
      return;
    }
    log::debug!("webrtc: connection failed: {why}");
    self.failed = true;
    self.events.push_back(JsEvent::IceConnectionState {
      state: "failed".to_string(),
    });
    self.events.push_back(JsEvent::ConnectionState {
      state: "failed".to_string(),
    });
  }

  /// The send-side permission gate: once per destination address. A
  /// question still being asked drops the datagram (counted as discarded
  /// on send; ICE and DTLS retransmit, and the answer pokes the driver).
  fn permit(
    &mut self,
    addr: SocketAddr,
    kind: ReachKind,
    proto: Proto,
    len: usize,
  ) -> bool {
    if self.allowed.contains(&addr) {
      return true;
    }
    if self.refused.contains(&addr) {
      return false;
    }
    match self.gate.lookup(&Reach::connect(kind, proto, addr)) {
      None => {
        self.media.pacer_refusals.add(len);
        false
      }
      Some(Ok(_)) => {
        self.allowed.insert(addr);
        true
      }
      Some(Err(message)) => {
        self.refused.insert(addr);
        self.events.push_back(JsEvent::IceCandidateError {
          address: Some(addr.ip().to_string()),
          port: Some(addr.port()),
          url: String::new(),
          error_code: ERROR_CODE_UNREACHABLE,
          error_text: message,
        });
        false
      }
    }
  }

  /// Marks a remote address as already checked (by `addIceCandidate` /
  /// `setRemoteDescription`, which reject when it is refused).
  pub(crate) fn mark_allowed(&mut self, addr: SocketAddr) {
    self.allowed.insert(addr);
    self.remote_known = true;
  }

  /// The UDP socket a datagram from `local` (a host candidate address or a
  /// base) goes out on.
  fn endpoint_for(&self, local: SocketAddr) -> Option<Rc<EcnUdpSocket>> {
    self
      .endpoints
      .iter()
      .find(|e| {
        e.bound.port() == local.port() && e.bound.is_ipv4() == local.is_ipv4()
      })
      .map(|e| e.socket.clone())
  }

  /// The local address a datagram on `endpoint` from `from` arrived on.
  /// The OS route is probed and cached only for an address ICE or the
  /// permission gate vouched for ([`Core::is_known_remote`]).
  fn local_for(&mut self, endpoint: usize, from: SocketAddr) -> SocketAddr {
    let known = self.is_known_remote(from.ip());
    self.local_address(endpoint, from, known)
  }

  /// Whether `ip` is a remote address ICE or the permission gate vouched for:
  /// a signalled remote candidate, a STUN/TURN server, a destination the
  /// engine sent to (which it does only for a signalled candidate or after
  /// authenticating a check), or the selected pair's.
  fn is_known_remote(&self, ip: IpAddr) -> bool {
    self.selected.is_some_and(|(_, r)| r.ip() == ip)
      || self.allowed.iter().any(|a| a.ip() == ip)
  }

  /// [`Core::local_for`] with the trust decided by the caller. With `probe`,
  /// the OS route to `from` (a connected probe socket) is resolved and
  /// cached. Without it the first host address stands in and nothing is
  /// opened or kept, so a datagram from an address nobody vouched for costs
  /// neither a socket nor memory.
  fn local_address(
    &mut self,
    endpoint: usize,
    from: SocketAddr,
    probe: bool,
  ) -> SocketAddr {
    let e = &self.endpoints[endpoint];
    let port = e.bound.port();
    let ip = if !e.bound.ip().is_unspecified() {
      e.bound.ip()
    } else if let Some(ip) = self.routes.get(&from.ip()) {
      *ip
    } else if !probe || e.hosts.len() <= 1 {
      // With one host address (or none) a probe could give no other answer.
      e.hosts.first().copied().unwrap_or(from.ip())
    } else {
      let ip = self
        .io
        .route_probe(from.ip())
        .filter(|ip| e.hosts.contains(ip))
        .or_else(|| e.hosts.first().copied())
        .unwrap_or(from.ip());
      // A cache: once full it starts over rather than grow.
      if self.routes.len() >= MAX_ROUTES {
        self.routes.clear();
      }
      self.routes.insert(from.ip(), ip);
      ip
    };
    // 1:1 NAT in host mode: the host candidate is the public address (unless
    // the engine maps it, keeping the private socket as the base).
    let ip = match self.options.network.as_ref().map(|n| &n.options) {
      Some(net) if !net.public_srflx && !self.engine_nat => {
        net.public_for(ip).unwrap_or(ip)
      }
      _ => ip,
    };
    SocketAddr::new(ip, port)
  }

  /// Whether a non-STUN packet on (`local`, `from`) belongs to the selected
  /// pair. The engine sends DTLS (and everything inside it) only on the
  /// selected pair, so the pair is the one its last non-STUN datagram went
  /// out on. Until it has sent one (the DTLS server waiting for the client's
  /// first flight), a packet is accepted only while ICE is connected and only
  /// from an address ICE has exchanged STUN with. The local side is compared
  /// by family and port (exactly for a relay): a wildcard socket's local
  /// address is the routed one.
  fn is_from_selected_pair(
    &self,
    local: SocketAddr,
    from: SocketAddr,
    relayed: bool,
  ) -> bool {
    match self.selected {
      Some(_) if self.selected_tcp => false,
      Some((l, r)) => {
        r == from
          && if relayed {
            l == local
          } else {
            l.port() == local.port() && l.is_ipv4() == local.is_ipv4()
          }
      }
      None => self.ice_up && self.stun_peers.contains(&from),
    }
  }

  /// Remembers a remote address that sent STUN (bounded: a flood of
  /// spoofed sources can't grow it without limit).
  fn saw_stun(&mut self, from: SocketAddr) {
    self.remote_known = true;
    if self.stun_peers.len() < MAX_STUN_PEERS {
      self.stun_peers.insert(from);
    }
  }

  /// ICE over TCP (a `tcpPort` network): a passive candidate on each of the
  /// network's listeners per host address, and an active one (port 9) per
  /// host address, which dials the peer's passive candidates.
  /// Signals the host (and 1:1 NAT server-reflexive) candidates of one UDP
  /// endpoint, unless the policy is relay-only; `advertised` keeps an address
  /// shared by two endpoints from being signalled twice.
  fn announce_udp_hosts(
    &mut self,
    opts: &NetworkOptions,
    bound: SocketAddr,
    hosts: &[IpAddr],
    gather_names: bool,
    advertised: &mut HashSet<SocketAddr>,
  ) {
    if !self.options.relay_only {
      for ip in &published_hosts(hosts, gather_names) {
        let private = SocketAddr::new(*ip, bound.port());
        let public = opts
          .public_for(*ip)
          .map(|p| SocketAddr::new(p, bound.port()));
        let (host, srflx) = match public {
          Some(p) if opts.public_srflx => (private, Some(p)),
          // The engine announces it on the public address.
          Some(_) if self.engine_nat => (private, None),
          Some(p) => (p, None),
          None => (private, None),
        };
        if advertised.insert(host) {
          let line = candidate_line(
            CandidateHostConfig {
              base_config: base_config(host),
              ..Default::default()
            }
            .new_candidate_host(),
          );
          if let Err(e) = line.and_then(|line| self.add_local(line, None)) {
            self.report_error(
              "",
              Some(host),
              ERROR_CODE_UNREACHABLE,
              e.to_string(),
            );
          }
        }
        if let Some(srflx) = srflx
          && advertised.insert(srflx)
        {
          let line = candidate_line(
            CandidateServerReflexiveConfig {
              base_config: base_config(srflx),
              rel_addr: private.ip().to_string(),
              rel_port: private.port(),
              url: None,
            }
            .new_candidate_server_reflexive(),
          );
          if let Err(e) = line.and_then(|line| self.add_local(line, None)) {
            self.report_error(
              "",
              Some(srflx),
              ERROR_CODE_UNREACHABLE,
              e.to_string(),
            );
          }
        }
      }
    }
  }

  /// What candidates are gathered on: the network's options, or loopback
  /// included by default.
  fn gather_options(&self) -> NetworkOptions {
    match self.options.network.as_ref() {
      Some(n) => n.options.clone(),
      None => NetworkOptions {
        include_loopback: true,
        ..Default::default()
      },
    }
  }

  fn gather_tcp(&mut self, opts: &NetworkOptions, gather_names: bool) {
    let Some(net) = self.options.network.clone().filter(|n| n.has_tcp()) else {
      return;
    };
    let mut lines: Vec<(SocketAddr, TcpType)> = Vec::new();
    let mut active: Vec<IpAddr> = Vec::new();
    for endpoint in &net.tcp {
      for ip in published_hosts(&endpoint.hosts, gather_names) {
        // 1:1 NAT: the public address in place of the private one (host
        // mode), as for UDP; in srflx mode, or when the engine maps it, the
        // host address itself.
        let advertised = match opts.public_for(ip) {
          Some(public) if !opts.public_srflx && !self.engine_nat => public,
          _ => ip,
        };
        let passive = SocketAddr::new(advertised, endpoint.bound.port());
        if !lines.contains(&(passive, TcpType::Passive)) {
          lines.push((passive, TcpType::Passive));
        }
        if !active.contains(&advertised) {
          active.push(advertised);
        }
      }
    }
    for ip in active {
      lines.push((SocketAddr::new(ip, ACTIVE_TCP_PORT), TcpType::Active));
    }
    for (addr, tcp_type) in lines {
      if let Err(e) = tcp_host_line(addr, tcp_type)
        .and_then(|line| self.add_local(line, None))
      {
        self.report_error(
          "",
          Some(addr),
          ERROR_CODE_UNREACHABLE,
          e.to_string(),
        );
      }
    }
  }

  /// Sends an ICE-TCP frame: on the connection to `to`, or, from an active
  /// candidate, by dialling `to` (a remote passive candidate) first. A
  /// passive candidate only answers on connections it accepted.
  fn send_tcp(&mut self, local: SocketAddr, to: SocketAddr, data: &[u8]) {
    let Some(frame) = try_frame_packet(data) else {
      return;
    };
    if let Some(link) = self.tcp_links.get(&to) {
      if link.writer.try_send(frame).is_err() {
        log::debug!("webrtc: ICE-TCP queue to {to} is full");
      }
      return;
    }
    if local.port() != ACTIVE_TCP_PORT {
      return;
    }
    if let Some(queue) = self.tcp_dialing.get_mut(&to) {
      if queue.len() < MAX_DIAL_QUEUE {
        queue.push(frame);
      }
      return;
    }
    if self.tcp_links.len() + self.tcp_dialing.len() >= MAX_TCP_LINKS {
      return;
    }
    // `permit` asked this dial's question (as a `TcpDial`): this is a cache
    // hit, or the synchronous gate asked again.
    let Some(Ok(token)) =
      self
        .gate
        .lookup(&Reach::connect(ReachKind::TcpDial, Proto::Tcp, to))
    else {
      return;
    };
    self.tcp_dialing.insert(to, vec![frame]);
    let bind = self.tcp_bind_ip(local.ip());
    if let Some(peer) = self.this.upgrade() {
      let cancel = peer.cancel.clone();
      let weak = self.this.clone();
      let io = self.io.clone();
      crate::rt::spawn(
        async move {
          let stream = tokio::time::timeout(
            TCP_CONNECT_TIMEOUT,
            connect_tcp(&*io, &token, bind, to),
          )
          .await;
          let Some(peer) = weak.upgrade() else {
            return;
          };
          match stream {
            Ok(Ok(stream)) => {
              peer.attach_tcp(stream, to, TcpFrameDecoder::new(), None)
            }
            Ok(Err(e)) => {
              log::debug!("webrtc: ICE-TCP connect to {to}: {e}");
              peer.core.borrow_mut().tcp_dialing.remove(&to);
            }
            Err(_) => {
              log::debug!("webrtc: ICE-TCP connect to {to} timed out");
              peer.core.borrow_mut().tcp_dialing.remove(&to);
            }
          }
        }
        .or_cancel(cancel),
      );
    }
  }

  /// The local address an outbound ICE-TCP connection binds for an active
  /// candidate on `ip`: that host address itself (a public one in 1:1 NAT
  /// host mode stands for its private address), or none (the OS picks).
  fn tcp_bind_ip(&self, ip: IpAddr) -> Option<IpAddr> {
    let net = self.options.network.as_ref()?;
    let hosts: Vec<IpAddr> = net
      .tcp
      .iter()
      .flat_map(|e| e.hosts.iter().copied())
      .collect();
    if hosts.contains(&ip) {
      return Some(ip);
    }
    net
      .options
      .private_for(ip, &hosts)
      .filter(|private| hosts.contains(private))
  }

  /// The local address the engine knows an ICE-TCP connection's local
  /// address by: in 1:1 NAT host mode the public address stands for the
  /// private one, as for UDP.
  fn tcp_local(&self, local: SocketAddr) -> SocketAddr {
    match self.options.network.as_ref().map(|n| &n.options) {
      Some(net) if !net.public_srflx && !self.engine_nat => SocketAddr::new(
        net.public_for(local.ip()).unwrap_or(local.ip()),
        local.port(),
      ),
      _ => local,
    }
  }

  /// Opens the mDNS socket once (on first need): `false` when it can't be.
  fn open_mdns(&mut self) -> bool {
    if self.mdns_socket.is_some() {
      return true;
    }
    if self.mdns_failed || self.mdns_mode == MdnsMode::Off {
      return false;
    }
    let hosts = if self.endpoints.is_empty() {
      interface_addresses(
        self
          .options
          .network
          .as_ref()
          .and_then(|n| n.options.interfaces.as_deref()),
      )
    } else {
      self
        .endpoints
        .iter()
        .flat_map(|e| e.hosts.clone())
        .collect()
    };
    let Some(token) = self.mdns_token.clone() else {
      return false;
    };
    let socket = match self.io.bind_mdns(&token, &hosts) {
      Ok(socket) => Rc::new(EcnUdpSocket::plain(socket)),
      Err(e) => {
        self.mdns_failed = true;
        self.report_error(
          "",
          None,
          ERROR_CODE_UNREACHABLE,
          format!("mDNS is unavailable: {e}"),
        );
        return false;
      }
    };
    if let Some(peer) = self.this.upgrade() {
      spawn_udp_reader_via(
        socket.clone(),
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), MDNS_PORT),
        self.recv_tx.clone(),
        peer.cancel.clone(),
        Via::Mdns,
      );
    }
    self.mdns_socket = Some(socket);
    true
  }

  /// Whether a remote `.local` candidate can be resolved here (opening the
  /// mDNS socket if it isn't yet).
  fn resolves_mdns(&mut self) -> bool {
    self.mdns_mode != MdnsMode::Off && self.open_mdns()
  }

  /// Whether this connection does ICE over TCP (a `tcpPort` network).
  fn ice_tcp(&self) -> bool {
    self.options.network.as_ref().is_some_and(|n| n.has_tcp())
  }

  /// A candidate line as JavaScript sees it: with the host candidates
  /// published under mDNS names, the base address a server-reflexive or
  /// relay candidate names is hidden too.
  fn public_candidate(&self, line: String) -> String {
    if self.mdns_mode == MdnsMode::Gather && line.contains(" raddr ") {
      redact_related_address(&line)
    } else {
      line
    }
  }

  /// Whether the engine's path from local address `local` may carry
  /// traffic to and from the peer: any path, or under a relay-only
  /// gathering phase (W3C webrtc-pc 4.2.2 `relay`: "The ICE Agent uses only
  /// media relay candidates such as candidates passing through a TURN
  /// server") only one from a TURN relay's address.
  ///
  /// The engine is not told the policy (this driver gathers for it), and an
  /// ICE restart keeps the previous generation's selected pair in use until
  /// the new generation selects one (RFC 8445 section 9, rtci's
  /// `previous_media_path`), consent included. After `setConfiguration({
  /// iceTransportPolicy: "relay" })` and the restart it causes, that pair is
  /// a host or server-reflexive one, which the new policy rules out: without
  /// this the connection went on over it, both sides answering its consent
  /// checks, and never failed (WPT RTCConfiguration-iceTransportPolicy
  /// "Changing iceTransportPolicy from \"all\" to \"relay\" causes an ICE
  /// restart which should fail" timed out waiting for the answerer's
  /// `failed`). Refused here, the pair loses consent on both sides, and the
  /// peer fails as its PAC timer runs out.
  fn relay_path(&self, local: SocketAddr) -> bool {
    !self.relay_generation
      || self.servers.iter().any(|s| s.relay == Some(local))
  }

  /// Sends what the engine wants sent, through the socket or a TURN relay.
  fn flush_engine_writes(&mut self) -> bool {
    let mut progressed = false;
    while let Some(msg) = self.pc.poll_write() {
      progressed = true;
      let local = msg.transport.local_addr;
      let to = msg.transport.peer_addr;
      // mDNS queries and answers (permitted when the socket was opened).
      if to == MDNS_DEST_ADDR {
        if let Some(socket) = &self.mdns_socket {
          send_mdns(socket, &msg.message, local.ip());
        }
        continue;
      }
      if !self.relay_path(local) {
        continue;
      }
      let tcp = msg.transport.transport_protocol == TransportProtocol::TCP;
      // The first frame to a remote passive candidate from an active one
      // dials it: an ICE-TCP dial.
      let (kind, proto) = if !tcp {
        (ReachKind::SendTo, Proto::Udp)
      } else if local.port() == ACTIVE_TCP_PORT
        && !self.tcp_links.contains_key(&to)
      {
        (ReachKind::TcpDial, Proto::Tcp)
      } else {
        (ReachKind::SendTo, Proto::Tcp)
      };
      if !self.permit(to, kind, proto, msg.message.len()) {
        continue;
      }
      if !is_stun(&msg.message) {
        self.selected = Some((local, to));
        self.selected_tcp = tcp;
      }
      if tcp {
        self.send_tcp(local, to, &msg.message);
        continue;
      }
      if let Some(server) =
        self.servers.iter_mut().find(|s| s.relay == Some(local))
      {
        let now = Instant::now();
        let sent = server
          .client
          .relay(local)
          .and_then(|mut relay| relay.send_to(now, &msg.message, to));
        if sent.is_err() {
          // No permission for this peer on the relay yet: ask for it and
          // drop the datagram (ICE retransmits its checks).
          if let Ok(mut relay) = server.client.relay(local) {
            let _ = relay.create_permission(now, to);
          }
        } else if !is_stun(&msg.message) {
          self.remember_relayed(local, to, &msg.message);
        }
        continue;
      }
      // The codepoint the engine chose (ECT(1) on the RTP of a stream
      // that negotiated `ack ccfb`, with ECN on), per datagram.
      let Some(socket) = self.endpoint_for(local) else {
        continue;
      };
      if let Err(e) =
        socket.try_send_to_ecn(&msg.message, to, msg.transport.ecn)
      {
        log::debug!("webrtc: send {local} -> {to}: {e}");
        if crate::ecn::refused_for_size(&e) {
          self.datagram_too_big(msg.transport, &msg.message);
        }
      }
    }
    progressed
  }

  /// Tells the engine that a datagram it sent on `transport` was refused
  /// for its size (RFC 6347 4.1.1.1, RFC 9147 section 4.4: the DTLS record
  /// layer "MUST inform the upper layer protocol of the error"). The engine
  /// takes it only for the path a transport sends DTLS on, cuts its DTLS
  /// handshake records for it and reports `OnPathMtuExceeded`
  /// (`collect_events`). A refused send names no MTU, so the engine assumes
  /// the family's minimum (576 / 1280). Only a DTLS datagram is quoted: the
  /// engine checks a quote against the DTLS datagrams it sent (RFC 8899
  /// section 4.6.1), and with a checked quote SCTP lowers its packet size
  /// too. An SRTP or STUN datagram goes unquoted (it would not match and the
  /// report would be ignored), which still reaches the DTLS handshake and
  /// the event, not SCTP.
  fn datagram_too_big(&mut self, transport: TransportContext, datagram: &[u8]) {
    let quoted = is_dtls(datagram).then_some(datagram);
    let taken =
      self
        .pc
        .handle_datagram_too_big(Instant::now(), transport, None, quoted);
    log::debug!(
      "webrtc: {} -> {}: a datagram was too big for the path{}",
      transport.local_addr,
      transport.peer_addr,
      if taken {
        ""
      } else {
        " (ignored by the engine)"
      }
    );
  }

  /// Remembers the first octets of a datagram the engine sent from a TURN
  /// relay's address `relay` to `peer` (see [`Core::relayed_too_big`]).
  fn remember_relayed(
    &mut self,
    relay: SocketAddr,
    peer: SocketAddr,
    datagram: &[u8],
  ) {
    let len = datagram.len().min(RELAYED_HEAD);
    let mut head = [0; RELAYED_HEAD];
    head[..len].copy_from_slice(&datagram[..len]);
    if self.relayed_recent.len() == RELAYED_RECENT {
      self.relayed_recent.pop_front();
    }
    self.relayed_recent.push_back(RelayedWrite {
      relay,
      peer,
      head,
      len,
    });
  }

  /// The path and the beginning of the engine's datagram that a TURN
  /// message `message` the socket refused for its size carried: the newest
  /// datagram sent from `relay` whose first octets the message holds (in its
  /// ChannelData or its Send indication's DATA attribute). `None` when the
  /// message carried none of them (a refresh, a permission request).
  fn relayed_too_big(
    &self,
    relay: SocketAddr,
    message: &[u8],
  ) -> Option<(TransportContext, Vec<u8>)> {
    let sent = find_relayed(&self.relayed_recent, relay, message)?;
    let transport = TransportContext {
      local_addr: sent.relay,
      peer_addr: sent.peer,
      ecn: None,
      transport_protocol: TransportProtocol::UDP,
    };
    Some((transport, sent.head().to_vec()))
  }

  /// Runs the STUN/TURN clients: their datagrams out, their results in.
  fn service_servers(&mut self, now: Instant) -> bool {
    let mut progressed = false;
    let mut found: Vec<(String, SocketAddr, SocketAddr)> = Vec::new();
    let mut relays: Vec<(String, SocketAddr, SocketAddr)> = Vec::new();
    let mut errors: Vec<(String, SocketAddr, String)> = Vec::new();
    let mut relayed_in: Vec<(SocketAddr, SocketAddr, BytesMut)> = Vec::new();
    // TURN messages the socket refused for their size, by relayed address.
    let mut too_big: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    for server in &mut self.servers {
      while let Some(tx) = server.client.poll_write() {
        progressed = true;
        match &server.link {
          ServerLink::Stream(writer) => {
            let _ = writer.send(tx.message.to_vec());
          }
          ServerLink::Udp => {
            if let Some(net) =
              self.options.network.as_ref().filter(|n| n.is_shared())
            {
              net.register_transaction(&tx.message, &self.this);
            }
            if let Some(e) = self.endpoints.iter().find(|e| {
              e.bound.port() == tx.transport.local_addr.port()
                && e.bound.is_ipv4() == tx.transport.local_addr.is_ipv4()
            }) && let Err(err) =
              e.socket.try_send_to(&tx.message, tx.transport.peer_addr)
            {
              log::debug!("webrtc: STUN/TURN send: {err}");
              if crate::ecn::refused_for_size(&err)
                && let Some(relay) = server.relay
              {
                too_big.push((relay, tx.message.to_vec()));
              }
            }
          }
        }
      }
      while let Some(event) = server.client.poll_event() {
        progressed = true;
        let url = server.url.clone();
        match event {
          TurnEvent::BindingResponse(tid, addr) => {
            if server.binding == Some(tid) {
              server.binding = None;
              if matches!(server.link, ServerLink::Udp) {
                found.push((url, server.base, addr));
              }
            }
          }
          TurnEvent::BindingError(tid, e) => {
            if server.binding == Some(tid) {
              server.binding = None;
              errors.push((url, server.base, e.to_string()));
            }
          }
          TurnEvent::AllocateResponse(tid, relay) => {
            if server.allocate == Some(tid) {
              server.allocate = None;
              server.relay = Some(relay);
              relays.push((url, server.base, relay));
            }
          }
          TurnEvent::AllocateError(tid, e) => {
            if server.allocate == Some(tid) {
              server.allocate = None;
              errors.push((url, server.base, e.to_string()));
            }
          }
          TurnEvent::TransactionTimeout(tid) => {
            if server.binding == Some(tid) {
              server.binding = None;
              errors.push((
                url,
                server.base,
                "STUN binding request timed out".to_string(),
              ));
            } else if server.allocate == Some(tid) {
              server.allocate = None;
              errors.push((
                url,
                server.base,
                "TURN allocate request timed out".to_string(),
              ));
            }
          }
          TurnEvent::DataIndicationOrChannelData(_, from, data) => {
            if let Some(relay) = server.relay {
              relayed_in.push((relay, from, data));
            }
          }
          _ => {}
        }
      }
    }
    for (url, base, addr) in found {
      let host = self
        .endpoints
        .iter()
        .any(|e| e.bound.port() == addr.port() && e.hosts.contains(&addr.ip()));
      if host || self.options.relay_only || !self.srflx_seen.insert(addr) {
        continue;
      }
      let line = candidate_line(
        CandidateServerReflexiveConfig {
          base_config: base_config(addr),
          rel_addr: base.ip().to_string(),
          rel_port: base.port(),
          url: Some(url.clone()),
        }
        .new_candidate_server_reflexive(),
      );
      if let Err(e) =
        line.and_then(|line| self.add_local(line, Some(url.clone())))
      {
        self.report_error(
          &url,
          Some(base),
          ERROR_CODE_UNREACHABLE,
          e.to_string(),
        );
      }
    }
    for (url, base, relay) in relays {
      let line = candidate_line(
        CandidateRelayConfig {
          base_config: base_config(relay),
          rel_addr: base.ip().to_string(),
          rel_port: base.port(),
          url: Some(url.clone()),
        }
        .new_candidate_relay(),
      );
      if let Err(e) =
        line.and_then(|line| self.add_local(line, Some(url.clone())))
      {
        self.report_error(
          &url,
          Some(base),
          ERROR_CODE_UNREACHABLE,
          e.to_string(),
        );
      }
    }
    // A relayed datagram's TURN message too big for the path to the server
    // is the relayed path's report: the engine matches it on the relayed
    // address and the peer, and takes the TURN header off the MTU itself.
    for (relay, message) in too_big {
      if let Some((transport, head)) = self.relayed_too_big(relay, &message) {
        self.datagram_too_big(transport, &head);
      }
    }
    for (url, base, text) in errors {
      self.report_error(&url, Some(base), ERROR_CODE_UNREACHABLE, text);
    }
    for (relay, from, data) in relayed_in {
      if self.refused.contains(&from) {
        continue;
      }
      if is_stun(&data) {
        self.saw_stun(from);
      } else if !self.is_from_selected_pair(relay, from, true) {
        continue;
      }
      let _ = self.pc.handle_read(TaggedBytesMut {
        now,
        transport: TransportContext {
          local_addr: relay,
          peer_addr: from,
          ecn: None,
          transport_protocol: TransportProtocol::UDP,
        },
        message: data,
      });
    }
    progressed
  }

  /// Moves the engine's events and received messages to the JS queue.
  pub(crate) fn collect_events(&mut self, now: Instant) {
    if self.checking_held && self.remote_known {
      self.checking_held = false;
      if !self.failed {
        self.checking_since = Some(now);
        self.events.push_back(JsEvent::IceConnectionState {
          state: "checking".to_string(),
        });
      }
    }
    let mut mid = None::<String>;
    // A channel's closing, error and close come after the messages the engine
    // delivered with them: the engine queues messages apart from events, and
    // a close the peer started follows its data on the wire (RFC 8831
    // section 6.7), so none of it may be dropped as arriving "after" close.
    let mut closes = Vec::new();
    while let Some(event) = self.pc.poll_event() {
      match event {
        RTCPeerConnectionEvent::OnNegotiationNeededEvent => {
          self.events.push_back(JsEvent::NegotiationNeeded)
        }
        RTCPeerConnectionEvent::OnIceCandidateEvent(e) => {
          // The engine's end-of-candidates (a "" candidate) and its null
          // candidate: the JS side fires both itself, from the gathering
          // state this driver ends (`maybe_complete_gathering`).
          let Some(candidate) = e.candidate.filter(|c| !c.end_of_candidates)
          else {
            continue;
          };
          if self.options.relay_only
            && candidate.typ != RTCIceCandidateType::Relay
          {
            continue;
          }
          let Ok(init) = candidate.to_json() else {
            continue;
          };
          if mid.is_none() {
            mid = Some(self.first_mid().unwrap_or_else(|| "0".to_string()));
          }
          let ufrag = self.local_ufrag();
          let candidate = self.public_candidate(init.candidate);
          self.events.push_back(JsEvent::IceCandidate {
            candidate,
            sdp_mid: mid.clone(),
            sdp_m_line_index: Some(0),
            username_fragment: ufrag,
            url: e.url.filter(|u| !u.is_empty()),
          });
        }
        RTCPeerConnectionEvent::OnIceCandidateErrorEvent(e) => {
          self.events.push_back(JsEvent::IceCandidateError {
            address: Some(e.address.clone()).filter(|a| !a.is_empty()),
            port: Some(e.port).filter(|p| *p != 0),
            url: e.url.clone(),
            error_code: e.error_code,
            error_text: e.error_text.clone(),
          })
        }
        RTCPeerConnectionEvent::OnSignalingStateChangeEvent(s) => {
          self.events.push_back(JsEvent::SignalingState {
            state: s.to_string(),
          })
        }
        RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(s) => {
          // rtci 0.2's agent goes `completed` once both sides have ended
          // their candidates (`Agent::healthy_state`); the 0.22 engine
          // stayed `connected`, as Chromium and WebKit do for these
          // connections. It is reported as `connected`: WPT
          // RTCRtpTransceiver.https.html's `iceConnected(pc)` resolves only
          // on `connected`, so the side it waits for second, already
          // `completed`, never resolved and the file timed out
          // (`checkSendrecvWithNoSendTrack`, `checkStopAfterCreateAnswer`).
          let mut state = s.to_string();
          if state == "completed" {
            state = "connected".to_string();
          }
          // An ICE restart on a connected transport keeps its selected pair
          // (the engine's previous media path) until the new generation
          // selects one, so the transport stays connected: W3C webrtc-pc
          // 4.3.3 has `checking` only for a transport with no working pair.
          // Its `checking` (and the connection's `connecting`) is not
          // reported; a restart from `disconnected` or `failed` is.
          if state == "checking" && self.ice_up {
            self.restart_masked = true;
            continue;
          }
          if state != "checking" {
            self.restart_masked = false;
          }
          if state == "checking" && !self.remote_known {
            self.checking_held = true;
            continue;
          }
          self.checking_held = false;
          if state == "connected" || state == "completed" {
            self.ice_up = true;
            if !self.dtls_connected && self.ice_up_at.is_none() {
              self.ice_up_at = Some(now);
            }
          } else {
            self.ice_up = false;
            self.ice_up_at = None;
          }
          self.checking_since =
            (state == "checking" && !self.failed).then_some(now);
          if !self.failed || state == "closed" {
            self.events.push_back(JsEvent::IceConnectionState { state });
          }
        }
        RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(s) => {
          let state = s.to_string();
          // W3C webrtc-pc 4.4.4 "update the ICE gathering state": with no
          // transport to gather for (a local description without a live
          // media section) the state stays where it is; rtci 0.2 still
          // reports gathering for one (WPT
          // RTCPeerConnection-iceGatheringState "setLocalDescription() with
          // no transports should not cause iceGatheringState to change").
          // Its `new` (transports closed) is passed on.
          if state != "new"
            && !self
              .pc
              .local_description()
              .is_some_and(|d| has_live_media_section(&d.sdp))
          {
            continue;
          }
          self.events.push_back(JsEvent::IceGatheringState { state })
        }
        RTCPeerConnectionEvent::OnConnectionStateChangeEvent(s) => {
          let state = s.to_string();
          if state == "connecting" && self.restart_masked {
            continue;
          }
          if state == "connected" {
            self.dtls_connected = true;
            self.ice_up_at = None;
          }
          if !self.failed || state == "closed" {
            self.events.push_back(JsEvent::ConnectionState { state });
          }
        }
        RTCPeerConnectionEvent::OnDataChannel(dc) => {
          let event = match dc {
            RTCDataChannelEvent::OnOpen(handle) => {
              self.sent.entry(handle as u32).or_insert(0);
              let Some(channel) = self.pc.data_channel(handle) else {
                continue;
              };
              JsEvent::DataChannelOpen {
                channel: handle as u32,
                id: channel.stream_id(),
                label: channel.label().to_string(),
                protocol: channel.protocol().to_string(),
                ordered: channel.ordered(),
                max_packet_life_time: channel.max_packet_life_time(),
                max_retransmits: channel.max_retransmits(),
                negotiated: channel.negotiated(),
                priority: channel.priority(),
              }
            }
            RTCDataChannelEvent::OnClosing(handle) => {
              JsEvent::DataChannelClosing {
                channel: handle as u32,
              }
            }
            RTCDataChannelEvent::OnClose(handle) => JsEvent::DataChannelClose {
              channel: handle as u32,
            },
            RTCDataChannelEvent::OnError(handle) => {
              let error = self.pc.data_channel_error(handle).cloned();
              let channel = self.pc.data_channel(handle);
              JsEvent::DataChannelError {
                channel: handle as u32,
                error_detail: error.as_ref().map_or_else(
                  || "data-channel-failure".to_string(),
                  |e| e.error_detail.to_string(),
                ),
                message: error
                  .as_ref()
                  .map(|e| e.message.clone())
                  .filter(|m| !m.is_empty())
                  .unwrap_or_default(),
                sctp_cause_code: error.as_ref().and_then(|e| e.sctp_cause_code),
                label: channel.as_ref().map(|c| c.label().to_string()),
                id: channel.as_ref().and_then(|c| c.stream_id()),
              }
            }
            // `bufferedamountlow` follows what is sent, not what is
            // acknowledged (`track_sent`).
            _ => continue,
          };
          if matches!(event, JsEvent::DataChannelOpen { .. }) {
            self.events.push_back(event);
          } else {
            closes.push(event);
          }
        }
        RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
          let index: usize = init.receiver_id.into();
          if let Some(key) = self.key_for_receiver_index(index) {
            self.media.track_keys.insert(init.track_id.to_string(), key);
          }
        }
        // The engine took a datagram-too-big report (`datagram_too_big`):
        // its DTLS handshake and SCTP already keep to the new size; the
        // RTP this crate packetizes keeps to it from the next frame
        // (`MediaState::path_datagram_limit`). Not a W3C event, so nothing
        // goes to JavaScript.
        RTCPeerConnectionEvent::OnPathMtuExceeded {
          path_mtu,
          max_datagram,
          validated,
          ..
        } => {
          log::debug!(
            "webrtc: path MTU {path_mtu} (datagrams of {max_datagram} bytes{})",
            if validated { "" } else { ", unvalidated" }
          );
          self.media.limit_datagrams(max_datagram);
        }
        _ => {}
      }
    }
    while let Some(message) = self.pc.poll_read() {
      match message.message {
        RTCMessage::DataChannelMessage(handle, message) => {
          self.events.push_back(JsEvent::DataChannelMessage {
            channel: handle as u32,
            text: message.is_string,
            data: Payload::new(message.data.to_vec()),
          });
        }
        RTCMessage::RtpPacket(track_id, packet) => {
          let Some(key) = self.key_for_track(&track_id) else {
            continue;
          };
          // A packet unmutes only once this side's negotiation receives on
          // the section (`currentDirection`): one the remote sent before it
          // stopped (a pacer's queue, a datagram read late) and that is read
          // while a renegotiation is still under way is no media of the new
          // state.
          if !self.media.flowing.contains(&key) && self.receives_now(key) {
            self.media.flowing.insert(key);
            let generation =
              self.media.unmute_generation.get(&key).copied().unwrap_or(0);
            self.events.push_back(JsEvent::TrackUnmute {
              transceiver: key,
              generation,
            });
          }
          self.media.saw_rtp(key, &packet.header);
          self.count_received_frame(key, &packet);
          // wpt100:mediasink
          let sink = self.sink_packet(key, &packet, now);
          if let Some((width, height)) = sink.resize {
            self.events.push_back(JsEvent::TrackResize {
              transceiver: key,
              width,
              height,
            });
          }
          if let Some(frame) = sink.frame {
            self.events.push_back(JsEvent::MediaFrame {
              transceiver: key,
              key_frame: frame.key_frame,
              mime_type: frame.mime_type,
              rtp_timestamp: frame.rtp_timestamp,
              width: frame.width_height.map(|(w, _)| w),
              height: frame.width_height.map(|(_, h)| h),
              data: Payload::new(frame.data),
            });
          }
          if let Some(frame) = self.receive_for_transform(key, &packet) {
            self.events.push_back(JsEvent::EncodedFrame {
              transceiver: key,
              data: Payload::new(frame.data),
              key_frame: frame.key_frame,
              width: frame.width_height.map(|(w, _)| w),
              height: frame.width_height.map(|(_, h)| h),
              info: frame.info,
            });
          }
          // A frame assembler that lost a frame stays broken until a key
          // frame: ask the sender for one (rate-limited per stream).
          if self.sink_needs_key_frame(key)
            || self.transform_needs_key_frame(key)
          {
            self.request_key_frame_after_loss(key, packet.header.ssrc, now);
          }
          if self.media.reading.contains(&key)
            && let Ok(bytes) = packet.marshal()
          {
            self.events.push_back(JsEvent::Rtp {
              transceiver: key,
              data: Payload::new(bytes.to_vec()),
            });
          }
        }
        RTCMessage::RtcpPacket(track_id, packets) => {
          if crate::media::wants_key_frame(&packets)
            && let Some(key) = self.key_for_track(&track_id)
          {
            // A fake device's video starts over on its key frame.
            if let Some(cursor) = self.media.fake.get_mut(&key) {
              cursor.next = 0;
            }
            self
              .events
              .push_back(JsEvent::KeyFrameRequest { transceiver: key });
          }
        }
        _ => {}
      }
    }
    self.events.extend(closes);
  }

  /// Ends gathering once every server answered or gave up.
  fn maybe_complete_gathering(&mut self) {
    if self.gathering != GatherPhase::Running
      || self.binds_pending
      || self.resolving > 0
      || self.servers.iter().any(ServerClient::pending)
    {
      return;
    }
    self.gathering = GatherPhase::Complete;
    // An empty candidate is the engine's end-of-candidates: it sets the
    // gathering state to "complete" and emits the state change.
    let _ = self.pc.add_local_candidate(RTCIceCandidateInit::default());
  }

  /// One driver pass: loop until the engine and the clients are idle.
  fn pump(&mut self) {
    let now = Instant::now();
    if self
      .ice_up_at
      .is_some_and(|t| now.duration_since(t) >= DTLS_TIMEOUT)
    {
      self.ice_up_at = None;
      self.fail("DTLS did not connect after ICE did");
    }
    if let Some(since) = self.checking_since
      && now.duration_since(since) >= CHECKING_STALL
    {
      self.checking_since = None;
      if !self.failed && !self.remote_gathered {
        self.events.push_back(JsEvent::IceConnectionState {
          state: "disconnected".to_string(),
        });
        self.events.push_back(JsEvent::ConnectionState {
          state: "disconnected".to_string(),
        });
      }
    }
    for _ in 0..MAX_PUMP_ROUNDS {
      let a = self.flush_engine_writes();
      let b = self.service_servers(now);
      self.maybe_complete_gathering();
      self.fail_without_pairs();
      // The transports' states before the events they come with (a channel's
      // open after its SCTP transport is connected).
      self.track_sctp_state();
      self.track_dtls_state();
      self.collect_events(now);
      self.track_sent();
      // wpt100:mediasink
      self.check_silence(now);
      let c = std::mem::take(&mut self.wrote_rtcp);
      if !a && !b && !c {
        break;
      }
    }
  }

  fn next_deadline(&mut self) -> Option<Instant> {
    let mut deadline = self.pc.poll_timeout();
    for server in &mut self.servers {
      if let Some(t) = server.client.poll_timeout() {
        deadline = Some(deadline.map_or(t, |d| d.min(t)));
      }
    }
    if let Some(up) = self.ice_up_at {
      let t = up + DTLS_TIMEOUT;
      deadline = Some(deadline.map_or(t, |d| d.min(t)));
    }
    if let Some(since) = self.checking_since {
      let t = since + CHECKING_STALL;
      deadline = Some(deadline.map_or(t, |d| d.min(t)));
    }
    // wpt100:mediasink
    if let Some(t) = self.sinks.silence_deadline() {
      deadline = Some(deadline.map_or(t, |d| d.min(t)));
    }
    deadline
  }

  fn handle_timeout(&mut self, now: Instant) {
    let _ = self.pc.handle_timeout(now);
    for server in &mut self.servers {
      let _ = server.client.handle_timeout(now);
    }
  }

  fn handle_datagram(&mut self, dg: Datagram) {
    if self.refused.contains(&dg.from) {
      return;
    }
    let now = Instant::now();
    match dg.via {
      Via::Socket => {}
      Via::Mdns => {
        // Only what a responder sends from its mDNS port; the engine takes
        // answers only from the mDNS socket (local port 5353).
        if dg.from.port() == MDNS_PORT {
          let _ = self.pc.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
              local_addr: dg.local,
              peer_addr: dg.from,
              ecn: None,
              transport_protocol: TransportProtocol::UDP,
            },
            message: dg.data,
          });
        }
        return;
      }
      Via::IceTcp(id) => {
        if dg.closed.is_some() {
          if self.tcp_links.get(&dg.from).is_some_and(|l| l.id == id) {
            self.tcp_links.remove(&dg.from);
          }
          return;
        }
        if !self.tcp_links.get(&dg.from).is_some_and(|l| l.id == id)
          || self.relay_generation
        {
          return;
        }
        if is_stun(&dg.data) {
          self.saw_stun(dg.from);
        } else {
          let from_selected = match self.selected {
            Some((_, r)) => self.selected_tcp && r == dg.from,
            None => self.ice_up && self.stun_peers.contains(&dg.from),
          };
          if !from_selected {
            return;
          }
        }
        let local = self.tcp_local(dg.local);
        let _ = self.pc.handle_read(TaggedBytesMut {
          now,
          transport: TransportContext {
            local_addr: local,
            peer_addr: dg.from,
            ecn: None,
            transport_protocol: TransportProtocol::TCP,
          },
          message: dg.data,
        });
        return;
      }
    }
    if let (Some(index), Some(reason)) = (dg.stream, dg.closed.as_ref()) {
      if let Some(server) = self.servers.get_mut(index) {
        let (url, base) = (server.url.clone(), server.base);
        server.binding = None;
        server.allocate = None;
        server.relay = None;
        self.report_error(
          &url,
          Some(base),
          ERROR_CODE_UNREACHABLE,
          format!("The TURN connection ended: {reason}"),
        );
      }
      return;
    }
    if let Some(index) = dg.stream {
      if let Some(server) = self.servers.get_mut(index) {
        let protocol = server.protocol();
        let _ = server.client.handle_read(TaggedBytesMut {
          now,
          transport: TransportContext {
            local_addr: server.base,
            peer_addr: dg.from,
            ecn: None,
            transport_protocol: protocol,
          },
          message: dg.data,
        });
      }
      return;
    }
    // A reply from a STUN/TURN server on the UDP socket.
    if let Some(server) = self.servers.iter_mut().find(|s| {
      matches!(s.link, ServerLink::Udp)
        && s.server == dg.from
        && s.base.port() == dg.local.port()
    }) {
      let base = server.base;
      let _ = server.client.handle_read(TaggedBytesMut {
        now,
        transport: TransportContext {
          local_addr: base,
          peer_addr: dg.from,
          ecn: None,
          transport_protocol: TransportProtocol::UDP,
        },
        message: dg.data,
      });
      return;
    }
    // The peer straight on a socket: not a relayed path (`relay_path`).
    if self.relay_generation {
      return;
    }
    let Some(endpoint) = self
      .endpoints
      .iter()
      .position(|e| e.bound.port() == dg.local.port())
    else {
      return;
    };
    let local = self.local_for(endpoint, dg.from);
    if is_stun(&dg.data) {
      self.saw_stun(dg.from);
    } else if !self.is_from_selected_pair(local, dg.from, false) {
      return;
    }
    let _ = self.pc.handle_read(TaggedBytesMut {
      now,
      transport: TransportContext {
        local_addr: local,
        peer_addr: dg.from,
        ecn: dg.ecn,
        transport_protocol: TransportProtocol::UDP,
      },
      message: dg.data,
    });
  }
}

impl Peer {
  pub fn new(
    options: PeerOptions,
    guard: Rc<dyn NetGate>,
    io: Rc<dyn NetIo>,
  ) -> Result<Rc<Self>, Error> {
    let config = RTCConfigurationBuilder::new()
      .with_certificates(options.certificates.clone())
      .with_bundle_policy(options.bundle_policy)
      .build();
    let pacer_refusals = Arc::<crate::media::PacerRefusals>::default();
    let (media_engine, registry) =
      crate::media::media_stack_counting(pacer_refusals.clone())?;
    // Messages up to 256 KiB, as browsers take (the engine's own default is
    // RFC 8841's 64 KiB); the connection's maxMessageSize is the smaller of
    // this and the peer's.
    let net = options.network.as_ref().map(|n| &n.options);
    // An ICE restart starts a new gathering phase (`regather`), so the
    // previous generation's local candidates go with the old credentials.
    let mut settings = SettingEngineBuilder::new()
      .with_discard_local_candidates_during_ice_restart(true)
      // A new DTLS association (a peer's new `a=tls-id`, the engine's SRTP
      // re-keying) keeps the sockets this driver has: one per family, or a
      // network's shared port, which can't move to new ports (RFC 8842
      // section 5.1's new 3-tuple is left to the peer). The engine's default
      // would refuse their addresses and wait for candidates on new ports.
      .with_dtls_new_association_on_previous_addresses(true)
      .with_sctp_max_message_size(SctpMaxMessageSize::Bounded(
        net
          .and_then(|n| n.max_message_size)
          .unwrap_or(SctpMaxMessageSize::MAX_MESSAGE_SIZE),
      ))
      // ECN (L4S): the engine marks the RTP of a stream that negotiated
      // `ack ccfb` ECT(1) and counts the codepoints datagrams arrive with,
      // which the UDP sockets carry both ways where the platform lets them
      // (`crate::ecn`). Over ICE-TCP and TURN relays nothing is marked on
      // the wire, which the remote's feedback reports as bleached.
      .with_ecn(crate::ecn::supported())
      // A bundle-only section of an initial offer (every section but the
      // first under `max-bundle`, a second section of one media type under
      // `balanced`) in the form browsers take: `a=rtcp-mux` and the group's
      // ICE credentials in it (rtci's `Chrome` profile value). Chromium,
      // WebKit and Firefox refuse the RFC 9143 / RFC 9429 section 5.2.1 form
      // ("rtcp-mux must be enabled when BUNDLE is enabled."), and this side
      // offers to browsers.
      .with_bundle_only_sections_in_browser_form(true)
      // An app that never relays the peer's end-of-candidates (the common
      // `if (e.candidate) pc.addIceCandidate(e.candidate)`) still reaches
      // `failed` once the RFC 8863 PAC timer runs out, as Chrome, Safari and
      // Firefox do, instead of staying `disconnected` for ever.
      .with_ice_failed_without_end_of_candidates(true);
    if let Some(net) = net {
      settings = settings.with_lite(net.ice_lite);
      if let Some((disconnected, failed, keep_alive)) = net.ice_timeouts {
        settings = settings.with_ice_timeouts(disconnected, failed, keep_alive);
      }
    }
    // mDNS: what the network asks for (resolving the peer's `.local`
    // candidates by default, as browsers do), when it can be used here.
    // A gate that hasn't answered yet leaves the connection resolving names
    // only, once it allows (publishing them needs the socket now).
    let gate = GateCache::new(guard);
    let mut mdns_note = None;
    let mut mdns_token = None;
    let mdns_mode = match net.map(|n| n.mdns).unwrap_or_default() {
      MdnsMode::Off => MdnsMode::Off,
      wanted => {
        match crate::rt::poll_now(Box::pin(mdns_permitted(gate.clone()))) {
          Ok(Ok(token)) => {
            mdns_token = Some(token);
            wanted
          }
          Ok(Err(why)) => {
            if wanted == MdnsMode::Gather {
              mdns_note = Some(format!(
                "Host candidates are not published under mDNS names: {why}"
              ));
            }
            MdnsMode::Off
          }
          Err(_asked) => {
            if wanted == MdnsMode::Gather {
              mdns_note = Some(
                "Host candidates are not published under mDNS names: the \
                 permission gate has not answered yet"
                  .to_string(),
              );
            }
            MdnsMode::Resolve
          }
        }
      }
    };
    // Publishing names nobody could resolve would hide the host candidates
    // for nothing: the socket is opened first, and a failure keeps them
    // literal.
    let mut mdns_socket = None;
    let mdns_mode = if mdns_mode == MdnsMode::Gather
      && let Some(token) = &mdns_token
    {
      match io.bind_mdns(
        token,
        &interface_addresses(net.and_then(|n| n.interfaces.as_deref())),
      ) {
        Ok(socket) => {
          mdns_socket = Some(Rc::new(EcnUdpSocket::plain(socket)));
          MdnsMode::Gather
        }
        Err(e) => {
          mdns_note = Some(format!(
            "Host candidates are not published under mDNS names: {e}"
          ));
          MdnsMode::Resolve
        }
      }
    } else {
      mdns_mode
    };
    // 1:1 NAT in host mode: the engine announces a mapped host candidate on
    // the public address and keeps its private socket as the base, which is
    // what its remote-address policy pairs (a loopback remote only from a
    // loopback base). It can't map an mDNS name.
    let engine_nat = mdns_mode != MdnsMode::Gather
      && net.is_some_and(|n| !n.public_srflx && !n.public_addresses.is_empty());
    if engine_nat && let Some(net) = net {
      settings = settings.with_nat_1to1_ips(
        net
          .public_addresses
          .iter()
          .map(|p| match p.private {
            Some(private) => format!("{}/{private}", p.public),
            None => p.public.to_string(),
          })
          .collect(),
        RTCIceCandidateType::Host,
      );
    }
    settings = settings
      .with_multicast_dns_mode(match mdns_mode {
        MdnsMode::Off => MulticastDnsMode::Disabled,
        MdnsMode::Resolve => MulticastDnsMode::QueryOnly,
        MdnsMode::Gather => MulticastDnsMode::QueryAndGather,
      })
      .with_multicast_dns_timeout(Some(MDNS_QUERY_TIMEOUT));
    let settings = settings.build();
    let pc = RTCPeerConnectionBuilder::new()
      .with_configuration(config)
      .with_setting_engine(settings)
      .with_media_engine(media_engine)
      .with_interceptor_registry(registry)
      .build(Instant::now())
      .map_err(rtc_err)?;
    let (recv_tx, recv_rx) = mpsc::channel(RECV_QUEUE);
    let mut events = VecDeque::new();
    if let Some(note) = mdns_note {
      events.push_back(JsEvent::IceCandidateError {
        address: None,
        port: None,
        url: String::new(),
        error_code: ERROR_CODE_UNREACHABLE,
        error_text: note,
      });
    }
    let peer = Rc::new_cyclic(|this| Self {
      core: RefCell::new(Core {
        pc,
        options,
        endpoints: Vec::new(),
        servers: Vec::new(),
        gathering: GatherPhase::NotStarted,
        resolving: 0,
        binds_pending: false,
        srflx_seen: HashSet::new(),
        events,
        allowed: HashSet::new(),
        refused: HashSet::new(),
        routes: HashMap::new(),
        selected: None,
        stun_peers: HashSet::new(),
        ice_up: false,
        ice_up_at: None,
        dtls_connected: false,
        failed: false,
        recv_tx,
        recv_rx: Some(recv_rx),
        media: MediaState {
          pacer_refusals,
          ..Default::default()
        },
        transforms: Default::default(),
        sinks: Default::default(),
        remote_known: false,
        wrote_rtcp: false,
        sent: HashMap::new(),
        sctp_state: "",
        dtls_state: String::new(),
        local_gathered: 0,
        remote_gathered: false,
        relay_generation: false,
        checking_held: false,
        restart_masked: false,
        checking_since: None,
        this: this.clone(),
        io: io.clone(),
        gate: gate.clone(),
        tcp_links: HashMap::new(),
        tcp_dialing: HashMap::new(),
        next_tcp_link: 0,
        selected_tcp: false,
        mdns_mode,
        mdns_socket: mdns_socket.clone(),
        mdns_failed: false,
        mdns_token,
        engine_nat,
        remote_simulcast_lines: Vec::new(),
        relayed_recent: VecDeque::new(),
      }),
      gate,
      ops: RefCell::new(VecDeque::new()),
      current_op: Cell::new(None),
      ops_running: Cell::new(false),
      last_op: Cell::new(0),
      wake: Notify::new(),
      events_ready: Notify::new(),
      cancel: Cancel::new(),
      closed: Cell::new(false),
      driver_started: Cell::new(false),
    });
    // An answer lets held-back sends go (the driver tries them again).
    // Operations waiting on it hold their own futures.
    let weak = Rc::downgrade(&peer);
    peer.gate.set_on_answer(move || {
      if let Some(peer) = weak.upgrade() {
        peer.poke();
      }
    });
    if let Some(socket) = mdns_socket {
      spawn_udp_reader_via(
        socket,
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), MDNS_PORT),
        peer.core.borrow().recv_tx.clone(),
        peer.cancel.clone(),
        Via::Mdns,
      );
    }
    Ok(peer)
  }

  pub fn is_closed(&self) -> bool {
    self.closed.get()
  }

  /// The panic boundary: runs `f` on the engine; a panic poisons the
  /// connection (`failed`, then closed) and becomes an `OperationError`.
  fn guarded<T>(
    &self,
    f: impl FnOnce(&mut Core) -> Result<T, Error>,
  ) -> Result<T, Error> {
    if self.closed.get() {
      return Err(Error::new(
        ErrorKind::InvalidState,
        "RTCPeerConnection is closed".to_string(),
      ));
    }
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
      f(&mut self.core.borrow_mut())
    }));
    match result {
      Ok(r) => r,
      Err(_) => {
        self.poison();
        Err(Error::new(
          ErrorKind::Operation,
          "the WebRTC engine failed; the connection is closed".to_string(),
        ))
      }
    }
  }

  fn poison(&self) {
    if let Ok(mut core) = self.core.try_borrow_mut() {
      core.fail("engine panic");
    }
    self.shutdown(false);
  }

  /// Ops call this after changing the engine: the driver flushes what the
  /// change produced and JavaScript gets the resulting events.
  pub fn poke(&self) {
    self.wake.notify_one();
  }

  /// The next batch of events, or `None` once the connection is closed and
  /// the queue is drained.
  pub async fn next_events(&self) -> Option<Vec<JsEvent>> {
    loop {
      {
        let mut core = self.core.borrow_mut();
        if !core.events.is_empty() {
          return Some(core.events.drain(..).collect());
        }
        if self.closed.get() {
          return None;
        }
      }
      self.events_ready.notified().await;
    }
  }

  pub fn create_offer(
    self: &Rc<Self>,
    ice_restart: bool,
  ) -> Result<String, Error> {
    let sdp = self.guarded(|core| {
      if ice_restart {
        core.pc.restart_ice();
      }
      Ok(core.pc.create_offer(None).map_err(rtc_err)?.sdp)
    })?;
    Ok(sdp)
  }

  /// `setConfiguration`: the ICE servers and policy the next gathering
  /// (an ICE restart) uses.
  pub fn set_ice_servers(
    &self,
    specs: Vec<IceServerSpec>,
    relay_only: bool,
    tls: Option<Arc<rustls::ClientConfig>>,
  ) {
    let mut core = self.core.borrow_mut();
    core.options.ice_servers = specs;
    core.options.relay_only = relay_only;
    if tls.is_some() {
      core.options.tls = tls;
    }
  }

  pub fn selected_pair(&self) -> Option<(SocketAddr, SocketAddr)> {
    self.core.borrow().selected
  }

  /// The ICE agent's selected candidate pair (W3C webrtc-pc 5.6
  /// `getSelectedCandidatePair()`): the nominated pair as soon as ICE has
  /// one, on the controlled side too, before either side sent anything on it.
  /// `None` before that, or when the connection is closed.
  pub fn ice_selected_pair(&self) -> Option<SelectedPair> {
    if self.closed.get() {
      return None;
    }
    self
      .guarded(|core| Ok(core.ice_selected_pair()))
      .ok()
      .flatten()
  }

  /// Whether the selected pair is an ICE-TCP one.
  pub fn selected_is_tcp(&self) -> bool {
    self.core.borrow().selected_tcp
  }

  /// The engine's answer. It lists only the formats the remote offer has
  /// (rtci 0.3's default, `with_answer_offered_formats_only`), so a peer
  /// can't switch to a format its offer lacked (DENEXT.md item 565).
  pub fn create_answer(&self) -> Result<String, Error> {
    self.guarded(|core| Ok(core.pc.create_answer(None).map_err(rtc_err)?.sdp))
  }

  fn description(
    kind: &str,
    sdp: String,
  ) -> Result<RTCSessionDescription, Error> {
    match kind {
      "offer" => RTCSessionDescription::offer(sdp),
      "answer" => RTCSessionDescription::answer(sdp),
      "pranswer" => RTCSessionDescription::pranswer(sdp),
      "rollback" => RTCSessionDescription::rollback(None),
      other => {
        return Err(Error::new(
          ErrorKind::Type,
          format!("'{other}' is not a valid RTCSdpType"),
        ));
      }
    }
    .map_err(rtc_err)
  }

  pub fn set_local_description(
    self: &Rc<Self>,
    kind: &str,
    sdp: String,
  ) -> Result<(), Error> {
    check_sdp_size(kind, &sdp)?;
    // Gathering starts with the first description that has a transport to
    // gather for (W3C: an m-section that isn't rejected).
    let has_transport = has_live_media_section(&sdp);
    let desc = Self::description(kind, sdp)?;
    let restarted = self.guarded(|core| {
      let ufrag_before = core.local_ufrag();
      let applied = core.pc.set_local_description(Instant::now(), desc);
      // The engine may have removed transceivers (a rollback, an answer
      // rejecting a stopped one's section), even on the way to an error.
      core.sync_removed_transceivers();
      applied.map_err(|e| match e {
        // JSEP: an offer or answer other than the last one created.
        RtcError::ErrSDPDoesNotMatchOffer
        | RtcError::ErrSDPDoesNotMatchAnswer => {
          Error::new(ErrorKind::InvalidModification, e.to_string())
        }
        e => description_err(e),
      })?;
      Ok(
        kind != "rollback"
          && ufrag_before.is_some()
          && core.local_ufrag() != ufrag_before,
      )
    })?;
    if kind != "rollback" && has_transport {
      if restarted {
        self.regather();
      } else {
        self.start_gathering();
      }
      self.register_on_shared_port();
    }
    self.ensure_driver();
    self.poke();
    Ok(())
  }

  /// On a shared-port network, the local ufrag routes the remote peer's
  /// checks to this connection (registered again after an ICE restart).
  fn register_on_shared_port(&self) {
    let core = self.core.borrow();
    if let Some(net) = core
      .options
      .network
      .as_ref()
      .filter(|n| n.routes_by_ufrag())
      && let Some(ufrag) = core.local_ufrag()
    {
      net.register_ufrag(ufrag, &core.this);
    }
  }

  /// A datagram a shared-port network routed to this connection.
  pub(crate) fn deliver(&self, dg: Datagram) {
    if self.closed.get() {
      return;
    }
    if let Ok(core) = self.core.try_borrow() {
      let _ = core.recv_tx.try_send(dg);
    }
  }

  /// Runs `op` here when no operation is waiting and the gate answers at
  /// once (its `opdone` is queued before this returns), else queues it
  /// behind the others; returns its id.
  fn submit_op(self: &Rc<Self>, op: PendingOp) -> u32 {
    let id = self.last_op.get().wrapping_add(1);
    self.last_op.set(id);
    if self.ops_running.get() || !self.ops.borrow().is_empty() {
      self.ops.borrow_mut().push_back((id, op));
      return id;
    }
    match crate::rt::poll_now(op) {
      Ok(result) => self.op_done(id, result),
      Err(op) => {
        self.ops.borrow_mut().push_back((id, op));
        self.ops_running.set(true);
        let peer = self.clone();
        let cancel = self.cancel.clone();
        crate::rt::spawn(async move {
          let _ = Self::run_ops(peer).or_cancel(cancel).await;
        });
      }
    }
    id
  }

  /// Runs the queued operations in order (closing the connection cancels
  /// this; `shutdown` reports the ones left).
  async fn run_ops(peer: Rc<Self>) {
    loop {
      let next = peer.ops.borrow_mut().pop_front();
      let Some((id, op)) = next else {
        break;
      };
      peer.current_op.set(Some(id));
      let result = op.await;
      if peer.current_op.take() == Some(id) {
        peer.op_done(id, result);
      }
    }
    peer.ops_running.set(false);
  }

  /// Queues the `opdone` event for operation `op`.
  fn op_done(&self, op: u32, result: Result<(), Error>) {
    self.core.borrow_mut().events.push_back(JsEvent::OpDone {
      op,
      error: result.err(),
    });
    self.events_ready.notify_one();
  }

  fn check_open(&self) -> Result<(), Error> {
    if self.closed.get() {
      return Err(Error::new(
        ErrorKind::InvalidState,
        "RTCPeerConnection is closed".to_string(),
      ));
    }
    Ok(())
  }

  /// Whether the connection can resolve `.local` candidates now, waiting
  /// for the gate's answer for the mDNS socket if it was asked (and
  /// opening the socket on the first allow).
  async fn mdns_ready(self: &Rc<Self>) -> bool {
    {
      let core = self.core.borrow();
      if core.mdns_socket.is_some() {
        return true;
      }
      if core.mdns_mode == MdnsMode::Off || core.mdns_failed {
        return false;
      }
    }
    if self.core.borrow().mdns_token.is_none() {
      match mdns_permitted(self.gate.clone()).await {
        Ok(token) => self.core.borrow_mut().mdns_token = Some(token),
        Err(why) => {
          log::debug!("webrtc: mDNS is not used: {why}");
          self.core.borrow_mut().mdns_failed = true;
          return false;
        }
      }
    }
    if self.closed.get() {
      return false;
    }
    self.core.borrow_mut().resolves_mdns()
  }

  /// Checks every candidate the remote description carries and hands the
  /// engine a copy without the ones it can't use (see
  /// [`RemoteCandidate::Ignore`]). A refused address fails the whole call.
  ///
  /// Two-phase: an `Err` here is an argument error (a closed connection, an
  /// oversized description, an invalid type, a malformed candidate). The
  /// rest happens once the gate answered for every candidate (at once with
  /// a gate that decides, before this returns), and its outcome is the
  /// `opdone` event whose `op` is the id returned: no `error` when the
  /// description was applied, else a [`ErrorKind::NotCapable`] refusal or
  /// the engine's error. Operations complete in the order they were made.
  pub fn set_remote_description(
    self: &Rc<Self>,
    kind: &str,
    sdp: String,
  ) -> Result<u32, Error> {
    self.check_open()?;
    check_sdp_size(kind, &sdp)?;
    if !matches!(kind, "offer" | "answer" | "pranswer" | "rollback") {
      return Err(Error::new(
        ErrorKind::Type,
        format!("'{kind}' is not a valid RTCSdpType"),
      ));
    }
    // The lines the engine is given, each with the condition it is kept on.
    let mut lines: Vec<(String, Keep)> = Vec::new();
    let mut simulcast_lines = Vec::new();
    let mut section_rids: Vec<String> = Vec::new();
    // A candidate kept without an address to check: an active TCP one.
    let mut unchecked = false;
    let (tcp, mdns) = {
      let core = self.core.borrow();
      (core.ice_tcp(), core.mdns_mode != MdnsMode::Off)
    };
    for line in sdp.split_inclusive('\n') {
      // webrtc-identity: JavaScript validates the a=identity assertion
      // (06_identity.js), and a malformed one rejects `peerIdentity`, not the
      // description; the engine's RFC 8827 grammar would refuse the whole
      // description, so it isn't given one it can't parse.
      if let Some(value) = line.trim_end().strip_prefix("a=identity:")
        && !is_identity_value(value)
      {
        continue;
      }
      // RFC 8866 section 9's `attribute-name` is a token: a line such as
      // `a=notssrc1 cname:x` (WPT RTCPeerConnection-connectionState munges
      // `a=ssrc:` so, to hide the SSRCs) names no attribute anyone knows,
      // which browsers ignore as an attribute they don't understand (RFC
      // 9429 section 5.8); rtci 0.2's parser refuses the description for it.
      if let Some(attribute) = line.trim_end().strip_prefix("a=")
        && !is_attribute_name(
          attribute
            .split_once(':')
            .map_or(attribute, |(name, _)| name),
        )
      {
        continue;
      }
      // An `a=extmap` line whose extension is not named by an absolute URI
      // (RFC 8285 section 5: "The URI ... MUST be absolute") is one no
      // endpoint understands, which an answerer leaves out (section 7, WPT
      // `protocol/rtp-headerextensions` "Negotiates the subset of supported
      // extensions offered" offers `bogus`). rtci 0.2 takes it into its
      // negotiated extensions and then fails to write the answer ("url
      // parse: relative URL without a base"), so it isn't given the line.
      if let Some(value) = line.trim_end().strip_prefix("a=extmap:")
        && !extmap_names_absolute_uris(value)
      {
        continue;
      }
      // A media section's rids are its own (RFC 8851 section 4).
      if line.starts_with("m=") {
        section_rids.clear();
      }
      // A second `a=rid` line for a rid-id the section declared already
      // (WPT `simulcast/negotiation-encodings` writes one per entry of
      // `a=simulcast:recv foo;bar;foo`): the engine is given the first one
      // only, as the repeated rid in `a=simulcast` is dropped below; with
      // both it negotiated no simulcast in its answer.
      if let Some(value) = line.trim_end().strip_prefix("a=rid:") {
        let id = value.split(' ').next().unwrap_or_default().to_string();
        if section_rids.contains(&id) {
          continue;
        }
        section_rids.push(id);
      }
      if let Some(value) = line.trim_end().strip_prefix("a=simulcast:")
        && let Some(deduped) = simulcast_without_repeated_rids(value)
      {
        let end = &line[line.trim_end().len()..];
        let engine_line = format!("a=simulcast:{deduped}");
        lines.push((format!("{engine_line}{end}"), Keep::Always));
        simulcast_lines.push((engine_line, line.trim_end().to_string()));
        continue;
      }
      if let Some(value) = line.trim_end().strip_prefix("a=candidate:") {
        let keep = match classify_remote_candidate(value, tcp, mdns)? {
          RemoteCandidate::Ignore => continue,
          RemoteCandidate::Active => {
            unchecked = true;
            Keep::Always
          }
          RemoteCandidate::Udp(addr) => Keep::Allowed(Reach::connect(
            ReachKind::RemoteCandidate,
            Proto::Udp,
            addr,
          )),
          RemoteCandidate::Tcp(addr) => Keep::Allowed(Reach::connect(
            ReachKind::RemoteCandidate,
            Proto::Tcp,
            addr,
          )),
          RemoteCandidate::Mdns => Keep::Mdns,
        };
        lines.push((line.to_string(), keep));
        continue;
      }
      lines.push((line.to_string(), Keep::Always));
    }
    let kind = kind.to_string();
    let peer = self.clone();
    Ok(self.submit_op(Box::pin(async move {
      // Each candidate's address in order; the first refusal fails the call.
      let mut checked = Vec::new();
      for (_, keep) in &lines {
        if let Keep::Allowed(reach) = keep {
          peer
            .gate
            .verdict(reach.clone())
            .await
            .map_err(Error::not_capable)?;
          checked.extend(reach.socket_addr());
        }
      }
      // `.local` candidates, all kept or all skipped.
      let mdns = if lines.iter().any(|(_, k)| matches!(k, Keep::Mdns)) {
        let ready = peer.mdns_ready().await;
        unchecked |= ready;
        ready
      } else {
        false
      };
      let kept: String = lines
        .iter()
        .filter(|(_, k)| mdns || !matches!(k, Keep::Mdns))
        .map(|(l, _)| l.as_str())
        .collect();
      let end_of_candidates =
        kept.lines().any(|l| l.trim_end() == "a=end-of-candidates");
      let desc = Self::description(&kind, kept)?;
      peer.guarded(|core| {
        let ufrag_before = core.remote_ufrag();
        let applied = core.pc.set_remote_description(Instant::now(), desc);
        core.sync_removed_transceivers();
        applied.map_err(description_err)?;
        core.remote_simulcast_lines = simulcast_lines;
        // An ICE restart by the remote side: its candidates, and its
        // end-of-candidates, start over.
        if ufrag_before.is_some() && core.remote_ufrag() != ufrag_before {
          core.remote_known = false;
          core.remote_gathered = false;
        }
        if end_of_candidates {
          core.remote_gathered = true;
        }
        for addr in checked {
          core.mark_allowed(addr);
        }
        if unchecked {
          core.remote_known = true;
        }
        Ok(())
      })?;
      peer.ensure_driver();
      peer.poke();
      Ok(())
    })))
  }

  /// Two-phase, as [`Peer::set_remote_description`]: an `Err` is an
  /// argument error (a closed connection, a malformed candidate); the
  /// outcome (a refused address, the engine's error, or none) is the
  /// `opdone` event for the id returned.
  pub fn add_ice_candidate(
    &self,
    candidate: String,
    sdp_mid: Option<String>,
    sdp_m_line_index: Option<u16>,
    username_fragment: Option<String>,
  ) -> Result<u32, Error> {
    self.check_open()?;
    let Some(peer) = self.core.borrow().this.upgrade() else {
      return Err(Error::new(
        ErrorKind::InvalidState,
        "RTCPeerConnection is closed".to_string(),
      ));
    };
    let init = |candidate: String| RTCIceCandidateInit {
      candidate,
      sdp_mid: sdp_mid.clone(),
      sdp_mline_index: sdp_m_line_index,
      username_fragment: username_fragment.clone(),
      url: None,
      relay_protocol: None,
    };
    if candidate.trim().is_empty() {
      // End-of-candidates: the engine checks the media section and the
      // usernameFragment and marks the remote description; then the
      // remote's current generation is complete.
      let init = init(String::new());
      let this = peer.clone();
      return Ok(peer.submit_op(Box::pin(async move {
        this.guarded(|core| {
          core.pc.add_remote_candidate(init).map_err(rtc_err)?;
          core.remote_gathered = true;
          Ok(())
        })?;
        this.poke();
        Ok(())
      })));
    }
    let (tcp, mdns) = {
      let core = self.core.borrow();
      (core.ice_tcp(), core.mdns_mode != MdnsMode::Off)
    };
    let class = classify_remote_candidate(&candidate, tcp, mdns)?;
    let init = init(candidate);
    let this = peer.clone();
    Ok(peer.submit_op(Box::pin(async move {
      let addr = match class {
        RemoteCandidate::Ignore => return Ok(()),
        RemoteCandidate::Active => None,
        RemoteCandidate::Mdns => {
          if !this.mdns_ready().await {
            return Ok(());
          }
          None
        }
        RemoteCandidate::Udp(addr) => Some((addr, Proto::Udp)),
        RemoteCandidate::Tcp(addr) => Some((addr, Proto::Tcp)),
      };
      if let Some((addr, proto)) = addr {
        this
          .gate
          .verdict(Reach::connect(ReachKind::RemoteCandidate, proto, addr))
          .await
          .map_err(Error::not_capable)?;
      }
      this.guarded(|core| {
        core.pc.add_remote_candidate(init).map_err(rtc_err)?;
        match addr {
          Some((addr, _)) => core.mark_allowed(addr),
          None => core.remote_known = true,
        }
        Ok(())
      })?;
      this.poke();
      Ok(())
    })))
  }

  /// Returns the channel's engine handle and its SCTP stream id when it
  /// already has one (a negotiated channel).
  pub fn create_data_channel(
    self: &Rc<Self>,
    label: &str,
    init: RTCDataChannelInit,
  ) -> Result<(u32, Option<u16>), Error> {
    let created = self.guarded(|core| {
      let channel = core
        .pc
        .create_data_channel(label, Some(init))
        .map_err(rtc_err)?;
      let handle = channel.id() as u32;
      let id = channel.stream_id();
      core.sent.insert(handle, 0);
      // A negotiated channel created on a live association is open at once
      // and the engine reports no open for it; JavaScript still gets its
      // `open` event (asynchronously, as the spec has it).
      if channel.ready_state() == RTCDataChannelState::Open {
        let open = JsEvent::DataChannelOpen {
          channel: handle,
          id,
          label: channel.label().to_string(),
          protocol: channel.protocol().to_string(),
          ordered: channel.ordered(),
          max_packet_life_time: channel.max_packet_life_time(),
          max_retransmits: channel.max_retransmits(),
          negotiated: channel.negotiated(),
          priority: channel.priority(),
        };
        core.events.push_back(open);
      }
      Ok((handle, id))
    })?;
    self.events_ready.notify_one();
    self.poke();
    Ok(created)
  }

  /// Sends one message and returns the channel's buffered amount after it.
  pub fn send(
    &self,
    handle: u32,
    text: bool,
    data: &[u8],
  ) -> Result<u32, Error> {
    let buffered = self.guarded(|core| {
      let Some(mut channel) = core.pc.data_channel(handle as RTCDataChannelId)
      else {
        return Err(Error::new(ErrorKind::InvalidState,
          "RTCDataChannel is closed".to_string(),
        ));
      };
      let now = Instant::now();
      let sent = if text {
        let s = std::str::from_utf8(data)
          .map_err(|e| Error::new(ErrorKind::Type, e.to_string()))?;
        channel.send_text(now, s)
      } else {
        channel.send(now, BytesMut::from(data))
      };
      match sent {
        Ok(()) => {}
        // W3C: a message over the SCTP transport's maxMessageSize is a
        // TypeError; a channel that isn't open an InvalidStateError.
        Err(RtcError::ErrOutboundPacketTooLarge) => {
          return Err(Error::new(ErrorKind::Type, format!(
            "The message ({} bytes) is larger than the connection's maxMessageSize",
            data.len()
          )));
        }
        Err(
          e @ (RtcError::ErrDataChannelNotOpen | RtcError::ErrDataChannelClosed),
        ) => {
          return Err(Error::new(ErrorKind::InvalidState, e.to_string()));
        }
        Err(e) => return Err(rtc_err(e)),
      }
      Ok(u32::try_from(channel.outstanding_bytes()).unwrap_or(u32::MAX))
    })?;
    self.poke();
    Ok(buffered)
  }

  /// Bytes sent that SCTP hasn't released (acknowledged or abandoned): the
  /// engine's send back-pressure, which the tests watch drain.
  #[cfg(test)]
  pub fn buffered_amount(&self, handle: u32) -> u32 {
    let mut core = self.core.borrow_mut();
    core
      .pc
      .data_channel(handle as RTCDataChannelId)
      .map(|c| u32::try_from(c.outstanding_bytes()).unwrap_or(u32::MAX))
      .unwrap_or(0)
  }

  /// `RTCDataChannel.id`: the SCTP stream id, once the engine has assigned
  /// one (when the DTLS role is negotiated, RFC 8832 section 6).
  pub fn data_channel_id(&self, handle: u32) -> Option<u16> {
    let mut core = self.core.borrow_mut();
    core
      .pc
      .data_channel(handle as RTCDataChannelId)
      .and_then(|c| c.stream_id())
  }

  pub fn set_buffered_amount_low_threshold(&self, handle: u32, threshold: u32) {
    let _ = self.guarded(|core| {
      if let Some(mut channel) =
        core.pc.data_channel(handle as RTCDataChannelId)
      {
        channel.set_buffered_amount_low_threshold(threshold);
      }
      Ok(())
    });
  }

  pub fn close_data_channel(&self, handle: u32) {
    let _ = self.guarded(|core| {
      if let Some(mut channel) =
        core.pc.data_channel(handle as RTCDataChannelId)
      {
        let _ = channel.close();
      }
      Ok(())
    });
    self.poke();
  }

  /// `RTCSctpTransport.maxMessageSize`, once SCTP is up.
  pub fn max_message_size(&self) -> Option<u32> {
    self
      .core
      .borrow()
      .pc
      .sctp()
      .and_then(|s| s.max_message_size())
  }

  /// `localDescription`: the pending local description, else the current
  /// one.
  pub fn local_description(&self) -> Option<(String, String)> {
    let d = self.descriptions();
    d.pending_local.or(d.current_local)
  }

  /// `remoteDescription`: the pending remote description, else the current
  /// one.
  pub fn remote_description(&self) -> Option<(String, String)> {
    let d = self.descriptions();
    d.pending_remote.or(d.current_remote)
  }

  /// The four description slots of the W3C API, each as `(type, sdp)`: a
  /// current description stays in place while a new offer is pending, as
  /// `currentLocalDescription` / `pendingLocalDescription` (and the remote
  /// pair) have it.
  pub fn descriptions(&self) -> PeerDescriptions {
    let core = self.core.borrow();
    let redact = core.mdns_mode == MdnsMode::Gather;
    let local = |d: RTCSessionDescription| {
      let sdp = if redact {
        d.sdp
          .split_inclusive('\n')
          .map(|line| match line.strip_prefix("a=candidate:") {
            Some(_) if line.contains(" raddr ") => {
              let end = line.len() - line.trim_end().len();
              let (body, tail) = line.split_at(line.len() - end);
              redact_related_address(body) + tail
            }
            _ => line.to_string(),
          })
          .collect()
      } else {
        d.sdp
      };
      (d.sdp_type.to_string(), sdp)
    };
    let remote = |d: &RTCSessionDescription| {
      let sdp = if core.remote_simulcast_lines.is_empty() {
        d.sdp.clone()
      } else {
        d.sdp
          .split_inclusive('\n')
          .map(|line| {
            let body = line.trim_end();
            match core.remote_simulcast_lines.iter().find(|(e, _)| e == body) {
              Some((_, signalled)) => {
                format!("{signalled}{}", &line[body.len()..])
              }
              None => line.to_string(),
            }
          })
          .collect()
      };
      (d.sdp_type.to_string(), sdp)
    };
    PeerDescriptions {
      current_local: core.pc.current_local_description().map(local),
      pending_local: core.pc.pending_local_description().map(local),
      current_remote: core.pc.current_remote_description().map(remote),
      pending_remote: core.pc.pending_remote_description().map(remote),
    }
  }

  /// `getStats()`; `selector` is a transceiver key and whether its sender
  /// (else its receiver) is the selector.
  pub fn stats(
    &self,
    selector: Option<(u32, bool)>,
  ) -> Result<Vec<serde_json::Value>, Error> {
    self.guarded(|core| {
      let selector = match selector {
        None => StatsSelector::None,
        Some((key, sender)) => {
          let Some(index) = core.media.keys.iter().position(|k| *k == key)
          else {
            return Ok(Vec::new());
          };
          if sender {
            StatsSelector::Sender(index.into())
          } else {
            StatsSelector::Receiver(index.into())
          }
        }
      };
      let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
        * 1000.0;
      let now = Instant::now();
      core.refresh_media_stats(now);
      let report = core.pc.get_stats(now, selector);
      use RTCStatsReportEntry as E;
      let mut stats: Vec<serde_json::Value> = report
        .iter()
        .filter_map(|entry| {
          match entry {
            E::PeerConnection(s) => serde_json::to_value(s),
            E::Transport(s) => serde_json::to_value(s),
            E::IceCandidatePair(s) => serde_json::to_value(s),
            E::LocalCandidate(s) => serde_json::to_value(s),
            E::RemoteCandidate(s) => serde_json::to_value(s),
            E::Certificate(s) => serde_json::to_value(s),
            E::Codec(s) => serde_json::to_value(s),
            E::DataChannel(s) => serde_json::to_value(s),
            E::InboundRtp(s) => serde_json::to_value(s),
            E::OutboundRtp(s) => serde_json::to_value(s),
            E::RemoteInboundRtp(s) => serde_json::to_value(s),
            E::RemoteOutboundRtp(s) => serde_json::to_value(s),
            E::AudioSource(s) => serde_json::to_value(s),
            E::VideoSource(s) => serde_json::to_value(s),
            E::AudioPlayout(s) => serde_json::to_value(s),
            _ => return None,
          }
          .ok()
          .map(|stats| epoch_fields_relative(stats, wall_ms))
        })
        .collect();
      add_pacer_refusals(&mut stats, core.media.pacer_refusals.get());
      Ok(stats)
    })
  }

  /// Runs a media operation on the engine (media.rs), then lets the driver
  /// flush what it produced.
  pub(crate) fn media<T>(
    &self,
    f: impl FnOnce(&mut Core) -> Result<T, Error>,
  ) -> Result<T, Error> {
    let out = self.guarded(f)?;
    self.events_ready.notify_one();
    self.poke();
    Ok(out)
  }

  /// `close()`: stops the engine, the sockets and the driver. Idempotent.
  pub fn close(&self) {
    self.shutdown(true);
  }

  fn shutdown(&self, graceful: bool) {
    if self.closed.replace(true) {
      return;
    }
    // Operations still waiting (for the gate, or for the one before them)
    // fail as the closed connection's.
    let mut unfinished: Vec<u32> = self.current_op.take().into_iter().collect();
    let dropped: Vec<_> = self.ops.borrow_mut().drain(..).collect();
    unfinished.extend(dropped.iter().map(|(id, _)| *id));
    drop(dropped);
    self.gate.close();
    if graceful && let Ok(mut core) = self.core.try_borrow_mut() {
      let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let now = Instant::now();
        let _ = core.pc.close();
        core.collect_events(now);
        for server in &mut core.servers {
          if let Some(relay) = server.relay
            && let Ok(mut relay) = server.client.relay(relay)
          {
            let _ = relay.close(now);
          }
        }
        // A last flush so the peer hears the SCTP abort / DTLS close and a
        // TURN allocation is released, then the sockets go.
        let writes: Vec<_> =
          std::iter::from_fn(|| core.pc.poll_write()).collect();
        for msg in writes {
          if core.allowed.contains(&msg.transport.peer_addr)
            && core
              .servers
              .iter()
              .all(|s| s.relay != Some(msg.transport.local_addr))
            && let Some(socket) = core.endpoint_for(msg.transport.local_addr)
          {
            let _ = socket.try_send_to_ecn(
              &msg.message,
              msg.transport.peer_addr,
              msg.transport.ecn,
            );
          }
        }
        let mut udp_writes = Vec::new();
        for server in &mut core.servers {
          while let Some(tx) = server.client.poll_write() {
            match &server.link {
              ServerLink::Stream(writer) => {
                let _ = writer.send(tx.message.to_vec());
              }
              ServerLink::Udp => udp_writes.push(tx),
            }
          }
        }
        for tx in udp_writes {
          if let Some(socket) = core.endpoint_for(tx.transport.local_addr) {
            let _ = socket.try_send_to(&tx.message, tx.transport.peer_addr);
          }
        }
      }));
    }
    if let Ok(mut core) = self.core.try_borrow_mut() {
      for op in unfinished {
        core.events.push_back(JsEvent::OpDone {
          op,
          error: Some(Error::new(
            ErrorKind::InvalidState,
            "RTCPeerConnection is closed".to_string(),
          )),
        });
      }
      core.servers.clear();
      core.endpoints.clear();
      core.tcp_links.clear();
      core.tcp_dialing.clear();
      core.mdns_socket = None;
      if let Some(net) = core.options.network.take() {
        net.forget(self);
      }
    }
    self.cancel.cancel();
    self.wake.notify_one();
    self.events_ready.notify_one();
  }

  /// An ICE-TCP stream the network accepted for this connection (its first
  /// frame, a binding request, named our ufrag).
  pub(crate) fn adopt_tcp(
    self: &Rc<Self>,
    stream: tokio::net::TcpStream,
    remote: SocketAddr,
    decoder: TcpFrameDecoder,
    first: Vec<u8>,
  ) {
    self.attach_tcp(stream, remote, decoder, Some(first));
  }

  /// Starts an ICE-TCP connection's reader and writer and makes it the one
  /// frames to `remote` go out on (with what waited while it was dialled).
  fn attach_tcp(
    self: &Rc<Self>,
    stream: tokio::net::TcpStream,
    remote: SocketAddr,
    decoder: TcpFrameDecoder,
    first: Option<Vec<u8>>,
  ) {
    if self.closed.get() {
      return;
    }
    let Ok(local) = stream.local_addr() else {
      return;
    };
    let mut core = self.core.borrow_mut();
    let queued = core.tcp_dialing.remove(&remote).unwrap_or_default();
    if core.tcp_links.len() >= MAX_TCP_LINKS
      && !core.tcp_links.contains_key(&remote)
    {
      return;
    }
    core.next_tcp_link += 1;
    let id = core.next_tcp_link;
    let (writer, rx) = mpsc::channel(TCP_WRITE_QUEUE);
    for frame in queued {
      let _ = writer.try_send(frame);
    }
    core.tcp_links.insert(remote, TcpLink { id, writer });
    let recv_tx = core.recv_tx.clone();
    drop(core);
    let (r, w) = stream.into_split();
    crate::rt::spawn(
      read_ice_tcp(r, local, remote, id, decoder, first, recv_tx)
        .or_cancel(self.cancel.clone()),
    );
    crate::rt::spawn(write_ice_tcp(w, rx).or_cancel(self.cancel.clone()));
    self.ensure_driver();
    self.poke();
  }

  fn ensure_driver(self: &Rc<Self>) {
    if self.driver_started.replace(true) || self.closed.get() {
      return;
    }
    let Some(rx) = self.core.borrow_mut().recv_rx.take() else {
      return;
    };
    let peer = self.clone();
    let cancel = self.cancel.clone();
    crate::rt::spawn(async move {
      let _ = run_driver(peer, rx).or_cancel(cancel).await;
    });
  }

  /// Binds one UDP socket per family and adds the host candidates, then
  /// starts one client per ICE server, once (the first
  /// `setLocalDescription`).
  /// An ICE restart applied by setLocalDescription: a new gathering phase
  /// (RFC 8445 section 9, JSEP section 3.5.1) on the sockets already bound,
  /// under the current ICE candidate policy and servers. The engine dropped
  /// the previous generation's local candidates when it applied the restart.
  fn regather(self: &Rc<Self>) {
    let specs = {
      let mut core = self.core.borrow_mut();
      if core.gathering == GatherPhase::NotStarted {
        drop(core);
        self.start_gathering();
        return;
      }
      // The new generation's policy, for its paths as for its candidates.
      core.relay_generation = core.options.relay_only;
      // The first gathering hasn't bound yet: it gathers under the current
      // policy and servers when it does.
      if core.binds_pending {
        return;
      }
      core.gathering = GatherPhase::Running;
      core.failed = false;
      core.local_gathered = 0;
      core.events.push_back(JsEvent::IceGatheringState {
        state: "gathering".to_string(),
      });
      let opts = core.gather_options();
      let gather_names = core.mdns_mode == MdnsMode::Gather;
      let endpoints: Vec<(SocketAddr, Vec<IpAddr>)> = core
        .endpoints
        .iter()
        .map(|e| (e.bound, e.hosts.clone()))
        .collect();
      let mut advertised: HashSet<SocketAddr> = HashSet::new();
      for (bound, hosts) in endpoints {
        core.announce_udp_hosts(
          &opts,
          bound,
          &hosts,
          gather_names,
          &mut advertised,
        );
      }
      if !core.options.relay_only {
        core.gather_tcp(&opts, gather_names);
      }
      core.servers.clear();
      core.resolving = core.options.ice_servers.len();
      core.options.ice_servers.clone()
    };
    for spec in specs {
      let peer = self.clone();
      let cancel = self.cancel.clone();
      crate::rt::spawn(async move {
        let _ = add_server(peer, spec).or_cancel(cancel).await;
      });
    }
    self.poke();
  }

  fn start_gathering(self: &Rc<Self>) {
    let (net, opts) = {
      let mut core = self.core.borrow_mut();
      if core.gathering != GatherPhase::NotStarted {
        return;
      }
      core.gathering = GatherPhase::Running;
      core.relay_generation = core.options.relay_only;
      core.binds_pending = true;
      core.events.push_back(JsEvent::IceGatheringState {
        state: "gathering".to_string(),
      });
      (core.options.network.clone(), core.gather_options())
    };
    // Two-phase: the binds wait for the gate (ready at once with a gate
    // that decides, which then gathers here, as before).
    let finish = Box::pin(Self::finish_gathering(self.clone(), net, opts));
    if let Err(pending) = crate::rt::poll_now(finish) {
      crate::rt::spawn(pending.or_cancel(self.cancel.clone()));
    }
  }

  /// [`Peer::start_gathering`] once the gate answered for the binds.
  async fn finish_gathering(
    self: Rc<Self>,
    net: Option<Rc<Network>>,
    opts: NetworkOptions,
  ) {
    let plan = match net.as_ref().filter(|n| n.is_shared()) {
      Some(_) => None,
      None => Some(
        crate::net::bind_plan(
          &opts,
          &crate::gate_cache::Verdicts::Cache(self.gate.clone()),
          Proto::Udp,
        )
        .await,
      ),
    };
    if self.closed.get() {
      return;
    }
    let specs = {
      let mut core = self.core.borrow_mut();
      core.binds_pending = false;
      // (socket, bound address, host candidate addresses, own reader)
      let mut planned: Vec<(Rc<EcnUdpSocket>, SocketAddr, Vec<IpAddr>, bool)> =
        Vec::new();
      match (net.as_ref().filter(|n| n.is_shared()), plan) {
        (Some(net), _) => {
          for e in &net.shared {
            planned.push((e.socket.clone(), e.bound, e.hosts.clone(), false));
          }
        }
        (None, None) => {}
        (None, Some(plan)) => match plan {
          Ok((plan, notes)) => {
            for note in notes {
              core.report_error("", None, ERROR_CODE_UNREACHABLE, note);
            }
            for (bind, hosts, token) in plan {
              let socket = match opts.port_range {
                Some(range) => {
                  crate::net::bind_in_range(&*core.io, &token, bind, range)
                }
                None => {
                  let addr = SocketAddr::new(bind, 0);
                  core.io.bind_udp(&token, addr, UdpOpts::for_addr(addr))
                }
              };
              let socket = match socket {
                Ok(s) => Rc::new(EcnUdpSocket::new(s)),
                Err(e) => {
                  core.report_error(
                    "",
                    Some(SocketAddr::new(bind, 0)),
                    ERROR_CODE_UNREACHABLE,
                    e.to_string(),
                  );
                  continue;
                }
              };
              let Ok(bound) = socket.local_addr() else {
                continue;
              };
              planned.push((socket, bound, hosts, true));
            }
          }
          Err(e) => {
            core.report_error("", None, ERROR_CODE_UNREACHABLE, e.to_string())
          }
        },
      }

      let mut advertised: HashSet<SocketAddr> = HashSet::new();
      let gather_names = core.mdns_mode == MdnsMode::Gather;
      for (socket, bound, hosts, own_reader) in planned {
        if own_reader {
          spawn_udp_reader(
            socket.clone(),
            bound,
            core.recv_tx.clone(),
            self.cancel.clone(),
          );
        }
        core.announce_udp_hosts(
          &opts,
          bound,
          &hosts,
          gather_names,
          &mut advertised,
        );
        core.endpoints.push(UdpEndpoint {
          socket,
          bound,
          hosts,
        });
      }
      if !core.options.relay_only {
        core.gather_tcp(&opts, gather_names);
      }
      core.resolving = core.options.ice_servers.len();
      core.options.ice_servers.clone()
    };
    for spec in specs {
      let peer = self.clone();
      let cancel = self.cancel.clone();
      crate::rt::spawn(async move {
        let _ = add_server(peer, spec).or_cancel(cancel).await;
      });
    }
    self.poke();
  }
}

/// The host addresses candidates are gathered on: all of them, except that a
/// connection publishing mDNS names leaves out loopback when it has another
/// address (a name for 127.0.0.1 would send a LAN peer to itself).
fn published_hosts(hosts: &[IpAddr], gather_names: bool) -> Vec<IpAddr> {
  if gather_names && hosts.iter().any(|ip| !ip.is_loopback()) {
    hosts
      .iter()
      .copied()
      .filter(|ip| !ip.is_loopback())
      .collect()
  } else {
    hosts.to_vec()
  }
}

/// Dials a remote passive ICE-TCP candidate, from `bind` when given.
async fn connect_tcp(
  io: &dyn NetIo,
  token: &GateToken,
  bind: Option<IpAddr>,
  to: SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
  let bind = bind.filter(|ip| ip.is_ipv4() == to.is_ipv4());
  let stream = io.connect_tcp(token, bind, to, None).await?;
  let _ = stream.set_nodelay(true);
  Ok(stream)
}

/// Reads RFC 4571 frames off an ICE-TCP connection into the driver's queue
/// (waiting when it is full: a stream pushes back instead of dropping), then
/// tells the driver the connection ended.
async fn read_ice_tcp<R: tokio::io::AsyncRead + Unpin>(
  mut reader: R,
  local: SocketAddr,
  remote: SocketAddr,
  id: u64,
  mut decoder: TcpFrameDecoder,
  first: Option<Vec<u8>>,
  tx: mpsc::Sender<Datagram>,
) {
  let datagram = |data: BytesMut, closed: Option<String>| Datagram {
    local,
    from: remote,
    stream: None,
    via: Via::IceTcp(id),
    data,
    closed,
    ecn: None,
  };
  if let Some(frame) = first
    && tx
      .send(datagram(BytesMut::from(&frame[..]), None))
      .await
      .is_err()
  {
    return;
  }
  let mut chunk = vec![0u8; RECV_BUFFER_SIZE];
  let reason = 'read: loop {
    while let Some(frame) = decoder.next_packet() {
      if tx
        .send(datagram(BytesMut::from(&frame[..]), None))
        .await
        .is_err()
      {
        return;
      }
    }
    let n = match reader.read(&mut chunk).await {
      Ok(0) => break 'read "the peer closed the connection".to_string(),
      Err(e) => break 'read e.to_string(),
      Ok(n) => n,
    };
    if decoder.push(&chunk[..n]).is_err() {
      break 'read "the peer sent more than it framed".to_string();
    }
  };
  let _ = tx.send(datagram(BytesMut::new(), Some(reason))).await;
}

/// Writes queued RFC 4571 frames to an ICE-TCP connection.
async fn write_ice_tcp<W: tokio::io::AsyncWrite + Unpin>(
  mut writer: W,
  mut rx: mpsc::Receiver<Vec<u8>>,
) {
  while let Some(frame) = rx.recv().await {
    if writer.write_all(&frame).await.is_err() {
      let _ = writer.shutdown().await;
      return;
    }
  }
}

fn spawn_udp_reader(
  socket: Rc<EcnUdpSocket>,
  local: SocketAddr,
  tx: mpsc::Sender<Datagram>,
  cancel: Cancel,
) {
  spawn_udp_reader_via(socket, local, tx, cancel, Via::Socket);
}

fn spawn_udp_reader_via(
  socket: Rc<EcnUdpSocket>,
  local: SocketAddr,
  tx: mpsc::Sender<Datagram>,
  cancel: Cancel,
  via: Via,
) {
  crate::rt::spawn(
    async move {
      let mut buf = vec![0u8; RECV_BUFFER_SIZE];
      loop {
        match socket.recv_from(&mut buf).await {
          Ok((n, from, ecn)) => {
            let dg = Datagram {
              local,
              from,
              stream: None,
              via,
              data: BytesMut::from(&buf[..n]),
              closed: None,
              ecn,
            };
            if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(dg) {
              break;
            }
          }
          Err(e) => {
            // ICMP port unreachable surfaces as a read error on some
            // platforms (Windows' WSAECONNRESET); keep reading.
            log::debug!("webrtc: recv on {local}: {e}");
            tokio::time::sleep(Duration::from_millis(1)).await;
          }
        }
      }
    }
    .or_cancel(cancel),
  );
}

/// Reads RFC 6544 frames off a TURN server stream into the driver's queue;
/// when the stream ends, tells the driver why.
async fn read_stream<R: tokio::io::AsyncRead + Unpin>(
  mut reader: R,
  local: SocketAddr,
  server: SocketAddr,
  index: usize,
  tx: mpsc::Sender<Datagram>,
) {
  let mut buf: Vec<u8> = Vec::with_capacity(RECV_BUFFER_SIZE);
  let mut chunk = vec![0u8; RECV_BUFFER_SIZE];
  let reason = 'read: loop {
    let n = match reader.read(&mut chunk).await {
      Ok(0) => break 'read "the server closed the connection".to_string(),
      Err(e) => break 'read e.to_string(),
      Ok(n) => n,
    };
    buf.extend_from_slice(&chunk[..n]);
    loop {
      match stream_frame_len(&buf) {
        None => break 'read "the server sent a malformed frame".to_string(),
        Some(0) => break,
        Some(len) => {
          let frame: Vec<u8> = buf.drain(..len).collect();
          let dg = Datagram {
            local,
            from: server,
            stream: Some(index),
            via: Via::Socket,
            data: BytesMut::from(&frame[..]),
            closed: None,
            ecn: None,
          };
          if tx.send(dg).await.is_err() {
            return;
          }
        }
      }
    }
  };
  let _ = tx
    .send(Datagram {
      local,
      from: server,
      stream: Some(index),
      via: Via::Socket,
      data: BytesMut::new(),
      closed: Some(reason),
      ecn: None,
    })
    .await;
}

async fn write_stream<W: tokio::io::AsyncWrite + Unpin>(
  mut writer: W,
  mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
  // A failed write also ends the read side, which reports it.
  while let Some(frame) = rx.recv().await {
    if writer.write_all(&frame).await.is_err() {
      let _ = writer.shutdown().await;
      return;
    }
  }
}

/// Opens the TCP (or TLS) connection to a stream TURN server and starts its
/// reader and writer; returns the writer's queue and the local address.
async fn connect_stream(
  peer: &Rc<Peer>,
  token: &GateToken,
  spec: &IceServerSpec,
  server: SocketAddr,
  index: usize,
) -> Result<(mpsc::UnboundedSender<Vec<u8>>, SocketAddr), String> {
  let io = peer.core.borrow().io.clone();
  let tcp = io
    .connect_tcp(token, None, server, Some(&spec.host))
    .await
    .map_err(|e| format!("Could not connect to {}: {e}", spec.url))?;
  let _ = tcp.set_nodelay(true);
  let local = tcp.local_addr().map_err(|e| e.to_string())?;
  let (writer_tx, writer_rx) = mpsc::unbounded_channel();
  let recv_tx = peer.core.borrow().recv_tx.clone();
  let cancel = peer.cancel.clone();
  match spec.transport {
    ServerTransport::Tls => {
      let config = peer
        .core
        .borrow()
        .options
        .tls
        .clone()
        .ok_or_else(|| "TLS is not available here".to_string())?;
      let name = rustls::pki_types::ServerName::try_from(spec.host.clone())
        .map_err(|e| e.to_string())?;
      let conn = rustls::ClientConnection::new(config, name)
        .map_err(|e| e.to_string())?;
      let mut stream =
        rustls_tokio_stream::TlsStream::new_client_side(tcp, conn, None);
      // Handshake first, so a refused certificate is reported now rather
      // than as a request timeout.
      stream
        .handshake()
        .await
        .map_err(|e| format!("TLS handshake with {} failed: {e}", spec.url))?;
      let (r, w) = stream.into_split();
      crate::rt::spawn(
        read_stream(r, local, server, index, recv_tx).or_cancel(cancel.clone()),
      );
      crate::rt::spawn(write_stream(w, writer_rx).or_cancel(cancel));
    }
    _ => {
      let (r, w) = tcp.into_split();
      crate::rt::spawn(
        read_stream(r, local, server, index, recv_tx).or_cancel(cancel.clone()),
      );
      crate::rt::spawn(write_stream(w, writer_rx).or_cancel(cancel));
    }
  }
  Ok((writer_tx, local))
}

/// Resolves one ICE server and starts its client.
async fn add_server(peer: Rc<Peer>, spec: IceServerSpec) {
  let finish = |peer: &Rc<Peer>, error: Option<String>| {
    let mut core = peer.core.borrow_mut();
    core.resolving = core.resolving.saturating_sub(1);
    if let Some(text) = error {
      core.report_error(&spec.url, None, ERROR_CODE_UNREACHABLE, text);
    }
    drop(core);
    peer.poke();
  };
  let proto = match spec.transport {
    ServerTransport::Udp => Proto::Udp,
    ServerTransport::Tcp => Proto::Tcp,
    ServerTransport::Tls => Proto::Tls,
  };
  // The URL's host before DNS (a front end may have asked already, before
  // the constructor: then a cache hit, or the synchronous gate again).
  let token = match peer
    .gate
    .verdict(Reach::ice_server(proto, &spec.host, spec.port))
    .await
  {
    Ok(token) => token,
    Err(message) => {
      finish(&peer, Some(message));
      return;
    }
  };
  let io = peer.core.borrow().io.clone();
  let resolved: Vec<SocketAddr> =
    match io.resolve(&token, &spec.host, spec.port).await {
      Ok(addrs) => addrs,
      Err(e) => {
        finish(&peer, Some(format!("Could not resolve {}: {e}", spec.host)));
        return;
      }
    };
  // A family the connection has a socket for (UDP), or any (TCP/TLS).
  let server = {
    let core = peer.core.borrow();
    resolved.iter().copied().find(|server| {
      spec.transport != ServerTransport::Udp
        || core.endpoints.iter().any(|e| {
          e.bound.is_ipv4() == server.is_ipv4()
            && (!e.bound.ip().is_loopback() || server.ip().is_loopback())
        })
    })
  };
  let Some(server) = server else {
    finish(
      &peer,
      Some(format!(
        "No local address can reach {} (interface enumeration or the \
         wildcard listen permission may be denied)",
        spec.host
      )),
    );
    return;
  };
  // The address it resolved to must not be denied either.
  let reach = Reach {
    resolved_from: Some(spec.host.clone()),
    ..Reach::connect(ReachKind::IceServerResolved, proto, server)
  };
  let token = match peer.gate.verdict(reach).await {
    Ok(token) => token,
    Err(message) => {
      finish(&peer, Some(message));
      return;
    }
  };
  if peer.closed.get() {
    return;
  }
  let shared = peer
    .core
    .borrow()
    .options
    .network
    .as_ref()
    .is_some_and(|n| n.is_shared());
  if shared && spec.turn && spec.transport == ServerTransport::Udp {
    finish(
      &peer,
      Some(
        "TURN over UDP isn't available on a shared-port Deno.webrtc.Network \
         (use ?transport=tcp or turns:)"
          .to_string(),
      ),
    );
    return;
  }
  let index = peer.core.borrow().servers.len();
  let (link, base) = match spec.transport {
    ServerTransport::Udp => {
      let base = {
        let mut core = peer.core.borrow_mut();
        let Some(endpoint) = core
          .endpoints
          .iter()
          .position(|e| e.bound.is_ipv4() == server.is_ipv4())
        else {
          drop(core);
          finish(&peer, Some("No UDP socket for this family".to_string()));
          return;
        };
        // The permission gate allowed `server` above.
        core.local_address(endpoint, server, true)
      };
      (ServerLink::Udp, base)
    }
    ServerTransport::Tcp | ServerTransport::Tls => {
      if !spec.turn {
        // A server-reflexive address over TCP describes the TCP mapping,
        // useless to a UDP agent.
        finish(&peer, None);
        return;
      }
      match connect_stream(&peer, &token, &spec, server, index).await {
        Ok((tx, local)) => (ServerLink::Stream(tx), local),
        Err(text) => {
          finish(&peer, Some(text));
          return;
        }
      }
    }
  };
  if peer.closed.get() {
    return;
  }
  let protocol = match link {
    ServerLink::Udp => TransportProtocol::UDP,
    ServerLink::Stream(_) => TransportProtocol::TCP,
  };
  let config = TurnClientConfig {
    stun_serv_addr: server.to_string(),
    turn_serv_addr: if spec.turn {
      server.to_string()
    } else {
      String::new()
    },
    local_addr: base,
    transport_protocol: protocol,
    username: spec.username.clone(),
    password: spec.credential.clone(),
    realm: String::new(),
    software: String::new(),
    rto_in_ms: 0,
    allocation_refresh_interval_cap: None,
    // The default timer (RFC 8489 section 6.2.1) and every password
    // algorithm the client implements (SHA-256, and MD5 for RFC 5389
    // servers).
    ..TurnClientConfig::default()
  };
  let provider = match rtci::crypto::default_provider() {
    Ok(p) => p,
    Err(e) => {
      finish(&peer, Some(e.to_string()));
      return;
    }
  };
  let client = match TurnClient::new(config, provider) {
    Ok(c) => c,
    Err(e) => {
      finish(&peer, Some(e.to_string()));
      return;
    }
  };
  {
    let mut core = peer.core.borrow_mut();
    // A server, not a remote candidate (ICE stays `new` without one).
    core.allowed.insert(server);
    let now = Instant::now();
    let mut entry = ServerClient {
      url: spec.url.clone(),
      client,
      base,
      server,
      link,
      binding: None,
      allocate: None,
      relay: None,
    };
    if matches!(entry.link, ServerLink::Udp) {
      entry.binding = entry.client.send_binding_request(now).ok();
    }
    if spec.turn {
      entry.allocate = entry.client.allocate(now).ok();
    }
    core.servers.push(entry);
  }
  finish(&peer, None);
}

async fn run_driver(peer: Rc<Peer>, mut rx: mpsc::Receiver<Datagram>) {
  loop {
    if peer.closed.get() {
      break;
    }
    let pumped = std::panic::catch_unwind(AssertUnwindSafe(|| {
      let mut core = peer.core.borrow_mut();
      core.pump();
      (!core.events.is_empty(), core.next_deadline())
    }));
    let Ok((has_events, deadline)) = pumped else {
      peer.poison();
      break;
    };
    if has_events {
      peer.events_ready.notify_one();
    }
    let sleep = async {
      match deadline {
        Some(d) => {
          tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await
        }
        None => std::future::pending::<()>().await,
      }
    };
    let step = tokio::select! {
      _ = peer.wake.notified() => None,
      dg = rx.recv() => match dg {
        Some(dg) => Some(Some(dg)),
        None => break,
      },
      _ = sleep => Some(None),
    };
    let handled = std::panic::catch_unwind(AssertUnwindSafe(|| {
      let mut core = peer.core.borrow_mut();
      match step {
        Some(Some(dg)) => {
          core.handle_datagram(dg);
          // Whatever else already arrived goes in before the next pump.
          while let Ok(dg) = rx.try_recv() {
            core.handle_datagram(dg);
          }
        }
        Some(None) => core.handle_timeout(Instant::now()),
        None => {}
      }
    }));
    if handled.is_err() {
      peer.poison();
      break;
    }
  }
}

#[cfg(test)]
pub(crate) fn frame_len_for_tests(buf: &[u8]) -> Option<usize> {
  stream_frame_len(buf)
}

#[cfg(test)]
impl Peer {
  pub(crate) fn selected_for_tests(&self) -> Option<(SocketAddr, SocketAddr)> {
    self.core.borrow().selected
  }

  pub(crate) fn selected_is_tcp_for_tests(&self) -> bool {
    let core = self.core.borrow();
    core.selected.is_some() && core.selected_tcp
  }

  pub(crate) fn mdns_open_for_tests(&self) -> bool {
    self.core.borrow().mdns_socket.is_some()
  }
}

#[cfg(test)]
impl Core {
  /// Test hook: a wildcard UDP endpoint on `socket` with these host
  /// addresses; returns its index.
  pub(crate) fn add_endpoint_for_test(
    &mut self,
    socket: tokio::net::UdpSocket,
    hosts: Vec<IpAddr>,
  ) -> usize {
    let bound = socket.local_addr().unwrap();
    self.endpoints.push(UdpEndpoint {
      socket: Rc::new(EcnUdpSocket::new(socket)),
      bound,
      hosts,
    });
    self.endpoints.len() - 1
  }

  /// Test hook: one datagram through the driver's receive path.
  pub(crate) fn handle_datagram_for_test(&mut self, dg: Datagram) {
    self.handle_datagram(dg);
  }

  /// Test hook: how many peer routes are cached.
  pub(crate) fn route_count_for_test(&self) -> usize {
    self.routes.len()
  }

  /// Test hook: a send of `datagram` on `transport` was refused for its
  /// size.
  pub(crate) fn datagram_too_big_for_test(
    &mut self,
    transport: TransportContext,
    datagram: &[u8],
  ) {
    self.datagram_too_big(transport, datagram);
  }
}

#[cfg(test)]
mod relayed_tests {
  use super::*;

  fn sent(
    relay: SocketAddr,
    peer: SocketAddr,
    datagram: &[u8],
  ) -> RelayedWrite {
    let len = datagram.len().min(RELAYED_HEAD);
    let mut head = [0; RELAYED_HEAD];
    head[..len].copy_from_slice(&datagram[..len]);
    RelayedWrite {
      relay,
      peer,
      head,
      len,
    }
  }

  // A TURN message refused for its size is traced to the relayed datagram
  // it carries (ChannelData: a 4-byte header, then the datagram) and so to
  // the path the engine sent it on; a message carrying none of the
  // remembered datagrams, or one from another relayed address, to none.
  #[test]
  fn a_refused_turn_message_names_the_relayed_datagram_it_carried() {
    let relay: SocketAddr = "198.51.100.1:50000".parse().unwrap();
    let other_relay: SocketAddr = "198.51.100.2:50000".parse().unwrap();
    let peer_a: SocketAddr = "203.0.113.1:4000".parse().unwrap();
    let peer_b: SocketAddr = "203.0.113.2:4000".parse().unwrap();
    let dtls: Vec<u8> = (0..200u32).map(|i| (i * 7 + 23) as u8).collect();
    let srtp: Vec<u8> = (0..300u32).map(|i| (i * 13 + 128) as u8).collect();
    let mut recent = VecDeque::new();
    recent.push_back(sent(relay, peer_a, &dtls));
    recent.push_back(sent(relay, peer_b, &srtp));
    let mut channel_data = vec![0x40, 0x00, 0x00, 0xc8];
    channel_data.extend_from_slice(&dtls);
    let found = find_relayed(&recent, relay, &channel_data).unwrap();
    assert_eq!(found.peer, peer_a);
    assert_eq!(found.head(), &dtls[..RELAYED_HEAD]);
    assert!(is_dtls(found.head()));
    let mut channel_data = vec![0x40, 0x01, 0x01, 0x2c];
    channel_data.extend_from_slice(&srtp);
    let found = find_relayed(&recent, relay, &channel_data).unwrap();
    assert_eq!(found.peer, peer_b);
    assert!(!is_dtls(found.head()));
    assert!(find_relayed(&recent, other_relay, &channel_data).is_none());
    assert!(
      find_relayed(&recent, relay, &[0x40, 0, 0, 4, 1, 2, 3, 4]).is_none()
    );
  }

  // Too short a datagram is not remembered usefully: a match of a few
  // octets could be anything in the message.
  #[test]
  fn a_short_relayed_datagram_matches_nothing() {
    let relay: SocketAddr = "198.51.100.1:50000".parse().unwrap();
    let peer: SocketAddr = "203.0.113.1:4000".parse().unwrap();
    let mut recent = VecDeque::new();
    recent.push_back(sent(relay, peer, &[22, 254, 253]));
    assert!(
      find_relayed(&recent, relay, &[0x40, 0, 0, 3, 22, 254, 253]).is_none()
    );
  }
}
