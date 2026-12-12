//! The server core under a fuzzer: client datagrams (raw, or requests the harness signs with
//! the nonce the server last gave that client, so the fuzzer gets past authentication), peer
//! datagrams, relay sockets opening or failing, connections closing and the clock moving.
//!
//! Beside "does not panic", the harness checks what a relay must never do: send to a peer the
//! policy denies or to one of the server's own addresses, send from a relay socket that is not
//! open, or answer a client that does not exist.
use std::collections::HashMap;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;

use shared::TransportProtocol;
use stun::attributes::*;
use stun::fingerprint::FINGERPRINT;
use stun::integrity::MessageIntegrity;
use stun::integrity::MessageIntegritySha256;
use stun::integrity::long_term_key;
use stun::message::*;
use stun::password_algorithm::PASSWORD_ALGORITHM_MD5;
use stun::textattrs::TextAttribute;

use super::byte;
use super::take_arg;
use crate::proto::PROTO_TCP;
use crate::proto::PROTO_UDP;
use crate::proto::chandata::ChannelData;
use crate::proto::channum::ChannelNumber;
use crate::proto::data::Data;
use crate::proto::lifetime::Lifetime;
use crate::proto::peeraddr::PeerAddress;
use crate::proto::reqtrans::RequestedTransport;
use crate::rest::rest_password;
use crate::server::Credentials;
use crate::server::FiveTuple;
use crate::server::Output;
use crate::server::PeerPolicy;
use crate::server::RelayId;
use crate::server::Server;
use crate::server::ServerConfig;

const USERNAME: &str = "fuzz-user";
const PASSWORD: &str = "fuzz-password";
const REALM: &str = "fuzz.example";
const SECRET: &[u8] = b"fuzz-secret";
/// The wall clock at start: REST usernames around it expire or not.
const UNIX_START: u64 = 1_800_000_000;

fn listener() -> SocketAddr {
  SocketAddr::from(([192, 0, 2, 100], 3478))
}

/// Three clients: two over UDP, one over TCP.
fn tuple(selector: u8) -> FiveTuple {
  let client = SocketAddr::from(([198, 51, 100, 1 + (selector % 3)], 40000));
  FiveTuple {
    client,
    server: listener(),
    protocol: if selector % 3 == 2 {
      TransportProtocol::TCP
    } else {
      TransportProtocol::UDP
    },
  }
}

/// Peers allowed and denied, the server's own listener among them, of both families.
fn peer(selector: u8) -> SocketAddr {
  let ips: [IpAddr; 8] = [
    [192, 0, 2, 1].into(),
    [192, 0, 2, 2].into(),
    [10, 0, 0, 1].into(),
    [127, 0, 0, 1].into(),
    [192, 0, 2, 100].into(),
    "::ffff:127.0.0.1".parse().expect("an address"),
    "2001:db8::1".parse().expect("an address"),
    "64:ff9b::a00:1".parse().expect("an address"),
  ];
  let ip = ips[usize::from(selector & 0x07)];
  let port = if selector & 0x08 != 0 { 3478 } else { 4000 };
  SocketAddr::new(ip, port)
}

fn method(selector: u8) -> Method {
  [
    METHOD_ALLOCATE,
    METHOD_REFRESH,
    METHOD_CREATE_PERMISSION,
    METHOD_CHANNEL_BIND,
  ][usize::from(selector & 0x03)]
}

/// Attributes from a small program: each step is a kind byte and its operands.
fn attributes(mut program: &[u8]) -> Vec<Box<dyn Setter>> {
  let mut out: Vec<Box<dyn Setter>> = vec![];
  while let Some((&kind, rest)) = program.split_first() {
    program = rest;
    let a = byte(program, 0);
    let b = byte(program, 1);
    match kind % 7 {
      0 => out.push(Box::new(RequestedTransport {
        protocol: if a & 1 == 0 { PROTO_UDP } else { PROTO_TCP },
      })),
      1 => out.push(Box::new(Lifetime(Duration::from_secs(u64::from(
        u16::from_be_bytes([a, b]),
      ))))),
      2 => {
        let p = peer(a);
        out.push(Box::new(PeerAddress {
          ip: p.ip(),
          port: p.port(),
        }));
      }
      3 => out.push(Box::new(ChannelNumber(0x4000 | u16::from(a & 0x0f)))),
      4 => out.push(Box::new(RawAttr(
        ATTR_REQUESTED_ADDRESS_FAMILY,
        vec![a % 4, 0, 0, 0],
      ))),
      5 => out.push(Box::new(RawAttr(
        AttrType(u16::from_be_bytes([a, b])),
        vec![b; usize::from(a % 9)],
      ))),
      _ => out.push(Box::new(ChannelNumber(u16::from_be_bytes([a, b])))),
    }
    program = program.get(2..).unwrap_or(&[]);
  }
  out
}

struct RawAttr(AttrType, Vec<u8>);

impl Setter for RawAttr {
  fn add_to(&self, m: &mut Message) -> shared::error::Result<()> {
    m.add(self.0, &self.1);
    Ok(())
  }
}

struct Harness {
  server: Server,
  now: Instant,
  policy: PeerPolicy,
  nonces: HashMap<u8, String>,
  pending: Vec<RelayId>,
  open: Vec<RelayId>,
}

impl Harness {
  /// Drains the outputs, checking each, remembering nonces and relay sockets.
  fn drain(&mut self) {
    while let Some(output) = self.server.poll_output() {
      match output {
        Output::ToClient { tuple: t, data } => {
          let index = (0..3).find(|i| tuple(*i) == t);
          let index =
            index.expect("an answer goes to a client that sent something");
          let mut m = Message::new();
          if m.unmarshal_binary(&data).is_ok()
            && let Ok(nonce) = TextAttribute::get_from_as(&m, ATTR_NONCE)
          {
            self.nonces.insert(index, nonce.text);
          }
        }
        Output::ToPeer { relay, peer, .. } => {
          assert!(
            self.open.contains(&relay),
            "sent from a relay that is not open"
          );
          assert!(
            self.policy.is_allowed(peer.ip()),
            "relayed to denied {peer}"
          );
          assert_ne!(peer, listener(), "relayed to the server itself");
        }
        Output::OpenRelay { relay, .. } => self.pending.push(relay),
        Output::CloseRelay { relay } => {
          self.pending.retain(|r| *r != relay);
          self.open.retain(|r| *r != relay);
        }
        _ => {}
      }
    }
  }

  fn signed(&self, client: u8, arg: &[u8]) -> Vec<u8> {
    let flags = byte(arg, 1);
    let username = match flags >> 4 & 0x03 {
      0 | 1 => USERNAME.to_owned(),
      2 => format!("{}:fuzz", UNIX_START + 600),
      _ => format!("{}:fuzz", UNIX_START - 1),
    };
    let password = if username == USERNAME {
      PASSWORD.to_owned()
    } else {
      let Ok(password) =
        rest_password(SECRET, &username, self.provider().crypto())
      else {
        return vec![];
      };
      String::from_utf8_lossy(password.as_ref()).into_owned()
    };
    let Ok(key) = long_term_key(
      PASSWORD_ALGORITHM_MD5,
      &username,
      REALM,
      &password,
      self.provider().crypto(),
    ) else {
      return vec![];
    };
    let nonce = self
      .nonces
      .get(&client)
      .cloned()
      .unwrap_or_else(|| "no-nonce".to_owned());
    let provider = self.provider();
    let mut setters: Vec<Box<dyn Setter + '_>> = vec![
      Box::new(MessageType::new(method(byte(arg, 0)), CLASS_REQUEST)),
      Box::new(TransactionId::new()),
    ];
    setters.extend(attributes(arg.get(2..).unwrap_or(&[])));
    if flags & 0x01 == 0 {
      setters.push(Box::new(TextAttribute::new(ATTR_USERNAME, username)));
    }
    setters.push(Box::new(TextAttribute::new(ATTR_REALM, REALM.to_owned())));
    setters.push(Box::new(TextAttribute::new(ATTR_NONCE, nonce)));
    let crypto = provider.crypto();
    match flags >> 1 & 0x03 {
      0 => setters.push(Box::new(
        MessageIntegrity::new_raw_integrity_with_provider(key, crypto),
      )),
      1 => setters.push(Box::new(MessageIntegritySha256::new_raw(key, crypto))),
      2 => setters.push(Box::new(
        MessageIntegrity::new_raw_integrity_with_provider(
          vec![0u8; 16],
          crypto,
        ),
      )),
      _ => {}
    }
    if flags & 0x40 == 0 {
      setters.push(Box::new(FINGERPRINT));
    }
    let mut m = Message::new();
    match m.build(&setters) {
      Ok(()) => m.raw,
      Err(_) => vec![],
    }
  }

  fn provider(&self) -> std::sync::Arc<dyn crypto::RTCCryptoProvider> {
    crypto::fuzzing::deterministic_provider(37, false)
      .expect("checked at start")
  }
}

/// Runs the server through the operations `data` encodes. The first byte configures it (a
/// bandwidth limit, small quotas); then each operation is an op byte and an argument (a
/// length byte and that many bytes):
///
/// - a raw datagram from one of three clients (two UDP, one TCP);
/// - a request of one of the four TURN methods signed by the harness (static user, valid or
///   expired REST user, wrong key, no integrity, no USERNAME, no FINGERPRINT), with attributes
///   from a small program (REQUESTED-TRANSPORT, LIFETIME, XOR-PEER-ADDRESS, CHANNEL-NUMBER,
///   REQUESTED-ADDRESS-FAMILY, any attribute);
/// - a Send indication or ChannelData to one of eight peers (allowed, denied, the server's own
///   address);
/// - a datagram from a peer to a relay socket;
/// - a relay socket opened (or failing to open), a TCP client closing;
/// - the clock (monotonic and wall) moving.
pub fn server_handle_inputs(mut data: &[u8], start: Instant) {
  let Some((&config, rest)) = data.split_first() else {
    return;
  };
  data = rest;
  let Ok(provider) = crypto::fuzzing::deterministic_provider(37, false) else {
    return;
  };
  let policy =
    PeerPolicy::new().allow("192.0.2.0/24".parse().expect("a range"));
  let Ok(server) = Server::new(
    ServerConfig {
      realm: REALM.to_owned(),
      credentials: Credentials::new()
        .with_user(USERNAME, PASSWORD)
        .with_rest_secret(SECRET.to_vec()),
      own_addresses: vec![listener()],
      peer_policy: policy.clone(),
      user_quota: u32::from(config & 0x03),
      total_quota: u32::from(config >> 2 & 0x03),
      max_bps: if config & 0x10 != 0 { 2000 } else { 0 },
      max_permissions: 4,
      relay_ipv6: config & 0x20 == 0,
      ..Default::default()
    },
    provider,
    start,
    SystemTime::UNIX_EPOCH + Duration::from_secs(UNIX_START),
  ) else {
    return;
  };
  let mut h = Harness {
    server,
    now: start,
    policy,
    nonces: HashMap::new(),
    pending: vec![],
    open: vec![],
  };

  let mut ops = 0;
  while let Some((&op, rest)) = data.split_first() {
    data = rest;
    ops += 1;
    if ops > 256 {
      break;
    }
    let arg = take_arg(&mut data);
    let client = byte(arg, 0) % 3;
    match op % 9 {
      0 => {
        let t = tuple(client);
        h.server
          .handle_client(h.now, t, arg.get(1..).unwrap_or(&[]));
      }
      1 => {
        let request = h.signed(client, arg.get(1..).unwrap_or(&[]));
        h.server.handle_client(h.now, tuple(client), &request);
      }
      2 => {
        let p = peer(byte(arg, 1));
        let mut m = Message::new();
        if m
          .build(&[
            Box::new(MessageType::new(METHOD_SEND, CLASS_INDICATION)),
            Box::new(TransactionId::new()),
            Box::new(PeerAddress {
              ip: p.ip(),
              port: p.port(),
            }),
            Box::new(Data(arg.get(2..).unwrap_or(&[]).to_vec())),
          ])
          .is_ok()
        {
          h.server.handle_client(h.now, tuple(client), &m.raw);
        }
      }
      3 => {
        let mut c = ChannelData {
          data: arg.get(2..).unwrap_or(&[]).to_vec(),
          number: ChannelNumber(0x4000 | u16::from(byte(arg, 1) & 0x0f)),
          raw: vec![],
        };
        if c.encode().is_ok() {
          h.server.handle_client(h.now, tuple(client), &c.raw);
        }
      }
      4 => {
        let relay = h
          .open
          .get(usize::from(byte(arg, 0)) % h.open.len().max(1))
          .copied()
          .unwrap_or(RelayId(u64::from(byte(arg, 0))));
        h.server.handle_peer(
          h.now,
          relay,
          peer(byte(arg, 1)),
          arg.get(2..).unwrap_or(&[]),
        );
      }
      5 => {
        if let Some(relay) = h.pending.pop() {
          let relayed = (byte(arg, 0) & 0x80 == 0).then(|| {
            SocketAddr::from((
              [192, 0, 2, 100],
              49152 + u16::from(byte(arg, 1)),
            ))
          });
          h.server.relay_opened(h.now, relay, relayed);
          if relayed.is_some() {
            h.open.push(relay);
          }
        }
      }
      6 => h.server.client_closed(tuple(client)),
      7 => {
        let step = u64::from(u16::from_be_bytes([byte(arg, 0), byte(arg, 1)]));
        h.now += Duration::from_millis(step * 50);
        h.server.handle_timeout(h.now);
      }
      _ => {
        let offset =
          u64::from(u16::from_be_bytes([byte(arg, 0), byte(arg, 1)]));
        h.server.set_unix_time(
          h.now,
          SystemTime::UNIX_EPOCH
            + Duration::from_secs(UNIX_START - 1000 + offset),
        );
      }
    }
    h.drain();
  }
}
