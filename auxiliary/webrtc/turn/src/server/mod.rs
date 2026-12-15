//! A sans-I/O TURN server (RFC 8656) with the hardening a public relay needs.
//!
//! [`Server`] is the protocol core: allocations, permissions, channel bindings, their
//! lifetimes, the long-term credential mechanism (RFC 8489 section 9.2) with coturn's
//! `use-auth-secret` REST credentials, quotas, a bandwidth limit and a peer address policy.
//! It opens no socket and reads no clock. The caller (a driver, such as the repository's
//! `examples/turn-server`) owns the client listeners and the relay sockets, hands the core
//! what arrives with the time, and carries out what [`Server::poll_output`] returns:
//!
//! * inputs: a datagram (or one framed message off a TCP stream, see [`stream_frame_len`])
//!   from a client and its [`FiveTuple`] ([`Server::handle_client`]); a datagram a relay socket
//!   received and the peer it came from ([`Server::handle_peer`]); the outcome of opening a
//!   relay socket ([`Server::relay_opened`]); a TCP client gone ([`Server::client_closed`]);
//!   the timer ([`Server::handle_timeout`], when [`Server::poll_timeout`] says).
//! * outputs ([`Output`]): bytes to send to a client, bytes to send from a relay socket to a
//!   peer, a relay socket to open (of an address family) or to close, and events for metrics.
//!
//! ```
//! use std::time::{Instant, SystemTime};
//! use rtci_turn::server::{Credentials, Output, Server, ServerConfig};
//!
//! let provider = rtci_turn::crypto::default_provider().unwrap();
//! let config = ServerConfig {
//!     realm: "example.org".to_owned(),
//!     credentials: Credentials::new().with_rest_secret(b"shared secret".to_vec()),
//!     ..Default::default()
//! };
//! let now = Instant::now();
//! let mut server = Server::new(config, provider, now, SystemTime::now()).unwrap();
//! // The driver loop: feed what arrives, then drain the outputs.
//! while let Some(output) = server.poll_output() {
//!     match output {
//!         Output::ToClient { .. } | Output::ToPeer { .. } => { /* send it */ }
//!         Output::OpenRelay { .. } | Output::CloseRelay { .. } => { /* bind or drop a socket */ }
//!         Output::Event(_) => { /* count it */ }
//!         _ => {}
//!     }
//! }
//! ```
//!
//! # What it implements
//!
//! * Allocate with REQUESTED-TRANSPORT UDP, of the family REQUESTED-ADDRESS-FAMILY names (IPv4
//!   unless it says IPv6; 440 for a family the server does not relay), with LIFETIME clamped to
//!   [`ServerConfig::default_lifetime`]..=[`ServerConfig::max_lifetime`]; a retransmitted
//!   Allocate gets its success response again, any other Allocate on the 5-tuple 437.
//!   ADDITIONAL-ADDRESS-FAMILY (comprehension-optional) is ignored: one relayed address per
//!   allocation. TCP relaying (RFC 6062) is not implemented: REQUESTED-TRANSPORT TCP is
//!   answered 442. EVEN-PORT, RESERVATION-TOKEN and DONT-FRAGMENT are not supported and,
//!   being comprehension-required, are answered 420 (RFC 8656 sections 7.2 and 18).
//! * Refresh (LIFETIME 0 deletes), CreatePermission (one or more XOR-PEER-ADDRESS, all or
//!   nothing), ChannelBind (0x4000..=0x4FFF, one peer per channel and one channel per peer),
//!   Send and Data indications, ChannelData (padded to four bytes towards a TCP client,
//!   unpadded over UDP). Permissions last [`ServerConfig::permission_lifetime`], channels
//!   [`ServerConfig::channel_lifetime`]; data in either direction needs a permission for the
//!   peer's IP address.
//! * Binding requests on the same port, answered by [`stun::server::BindingServer`] under a
//!   per-source rate limit.
//! * Long-term credentials: a request without integrity gets 401 with REALM and a NONCE; one
//!   with a stale or forged nonce 438 with a fresh one; a wrong user, an expired REST
//!   username or a wrong MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 401. Responses carry the
//!   integrity attribute the request used, and FINGERPRINT. Nonces are stateless: the expiry
//!   and an HMAC over it and the client's 5-tuple, under a key drawn at start. The key is the
//!   RFC 5389 MD5 one (what browsers implement); PASSWORD-ALGORITHMS and USERHASH are not
//!   offered. Every request on an allocation must use the user that created it (441).
//!
//! # Hardening
//!
//! * Peers: [`PeerPolicy`] denies the special-purpose ranges by default (private, loopback,
//!   link-local, CGNAT, documentation, benchmarking, multicast, broadcast; IPv4-mapped, NAT64
//!   and 6to4 IPv6 addresses by the IPv4 address they carry), with an allow-list override.
//!   CreatePermission and ChannelBind for a denied peer are answered 403.
//! * Loops: nothing is relayed to [`ServerConfig::own_addresses`] (the server's listening
//!   addresses), and a ChannelBind to one is answered 403.
//! * Quotas: [`ServerConfig::user_quota`] allocations per user (a REST credential's user is the
//!   part after the timestamp, so fresh credentials do not reset it) and
//!   [`ServerConfig::total_quota`] in all; past either, 486.
//! * Bandwidth: [`ServerConfig::max_bps`] bytes a second per allocation and direction, a token
//!   bucket with a second's worth of burst; what does not fit is dropped.
//! * Permissions per allocation are capped ([`ServerConfig::max_permissions`], 508 past it).
//! * Malformed input, indications and ChannelData that match nothing are dropped without an
//!   answer and counted ([`Metrics`]).

mod framing;
mod policy;

use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;

use crypto::HmacAlgorithm;
use crypto::RTCCryptoProvider;
use crypto::SecretVec;
use crypto::constant_time_eq;
pub use framing::stream_frame_len;
pub use policy::DEFAULT_DENIED_IPV4;
pub use policy::DEFAULT_DENIED_IPV6;
pub use policy::IpRange;
pub use policy::PeerPolicy;
pub use policy::embedded_ipv4;
pub use shared::TransportProtocol;
pub use stun::Error as StreamError;
use stun::attributes::*;
use stun::error_code::*;
use stun::fingerprint::FINGERPRINT;
use stun::integrity::IntegrityAlgorithm;
use stun::integrity::MessageIntegrity;
use stun::integrity::MessageIntegritySha256;
use stun::integrity::long_term_key;
use stun::message::*;
use stun::nonce_cookie::SecurityFeatures;
use stun::password_algorithm::PASSWORD_ALGORITHM_MD5;
use stun::password_algorithm::PASSWORD_ALGORITHM_SHA256;
use stun::password_algorithm::PasswordAlgorithm;
use stun::password_algorithm::PasswordAlgorithms;
use stun::server::BindingServer;
use stun::server::PerSourceRateLimiter;
use stun::textattrs::TextAttribute;
use stun::userhash::Userhash;
use stun::validated::Rejection;
use stun::validated::ValidatedMessage;
use stun::validated::Validator;
use stun::validated::unknown_attributes_response;
use stun::xoraddr::XorMappedAddress;

use crate::error::Error;
use crate::error::Result;
use crate::proto::PROTO_TCP;
use crate::proto::PROTO_UDP;
use crate::proto::addfamily::ATTR_ADDITIONAL_ADDRESS_FAMILY;
use crate::proto::addfamily::AdditionalAddressFamily;
use crate::proto::addrerror::AddressErrorCode;
use crate::proto::channum::ChannelNumber;
use crate::proto::connid::ConnectionId;
use crate::proto::data::Data;
use crate::proto::icmp::Icmp;
use crate::proto::lifetime::Lifetime;
use crate::proto::peeraddr::PeerAddress;
use crate::proto::relayaddr::RelayedAddress;
use crate::proto::reqfamily::REQUESTED_FAMILY_IPV4;
use crate::proto::reqfamily::REQUESTED_FAMILY_IPV6;
use crate::proto::reqfamily::RequestedAddressFamily;
use crate::proto::reqtrans::RequestedTransport;
use crate::rest::rest_password;
use crate::rest::rest_username_expiry;

/// The realm a [`ServerConfig`] has by default.
pub const DEFAULT_REALM: &str = "rtci";
/// The SOFTWARE a [`ServerConfig`] has by default.
pub const DEFAULT_SOFTWARE: &str = "rtci";
/// The default allocation lifetime (RFC 8656 section 3.2: 10 minutes).
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(600);
/// The default longest allocation lifetime (RFC 8656 section 7.2: 3600 s recommended).
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(3600);
/// The permission lifetime (RFC 8656 section 9: 300 s).
pub const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
/// The channel binding lifetime (RFC 8656 section 12: 10 minutes).
pub const CHANNEL_LIFETIME: Duration = Duration::from_secs(600);
/// How long a nonce is accepted by default (coturn's `stale-nonce` default, 600 s).
pub const DEFAULT_NONCE_LIFETIME: Duration = Duration::from_secs(600);
/// The default cap on permissions per allocation.
pub const DEFAULT_MAX_PERMISSIONS: usize = 1024;
/// The longest message [`stream_frame_len`] needs to accept for any TURN message: a STUN
/// message of the largest length a STUN header can say, or a padded ChannelData message of
/// the largest.
pub const MAX_STREAM_FRAME: usize = MESSAGE_HEADER_SIZE + 65_532;

/// How often the timer sweeps expired allocations, permissions and channels.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Default expiry for an allocation waiting for the driver to bind its relay socket(s).
const DEFAULT_PENDING_ALLOCATION_TIMEOUT: Duration = Duration::from_secs(10);
/// RFC 6062 §§5.2–5.4: Connect and ConnectionBind timeout (30 s).
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on concurrent RFC 6062 TCP peer connections per allocation.
const DEFAULT_MAX_TCP_PER_ALLOCATION: usize = 64;
/// Default global cap on concurrent RFC 6062 TCP peer connections.
const DEFAULT_MAX_TCP_TOTAL: usize = 4096;
/// Hex digits of a nonce's expiry, and of its MAC.
const NONCE_EXPIRY_HEX: usize = 16;
const NONCE_MAC_BYTES: usize = 12;

/// The long-term credentials a [`Server`] accepts: users with a password (or a precomputed
/// key), a REST shared secret, or both. A user listed by name is looked up first.
///
/// Passwords, keys and the secret are erased when this is dropped and never printed.
#[derive(Clone, Default)]
pub struct Credentials {
  users: HashMap<String, UserSecret>,
  rest_secret: Option<SecretVec>,
  rest_separator: Option<char>,
}

#[derive(Clone)]
enum UserSecret {
  Password(SecretVec),
  Key(SecretVec),
}

impl fmt::Debug for Credentials {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Credentials")
      .field("users", &self.users.len())
      .field(
        "rest_secret",
        &self.rest_secret.as_ref().map(|_| "[REDACTED]"),
      )
      .field("rest_separator", &self.separator())
      .finish()
  }
}

impl Credentials {
  /// No users and no REST secret: every authenticated request is refused until some are
  /// added.
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  /// Adds (or replaces) a user with its password (coturn's `user=name:password`).
  #[must_use]
  pub fn with_user(mut self, username: &str, password: &str) -> Self {
    self.users.insert(
      username.to_owned(),
      UserSecret::Password(SecretVec::new(password.as_bytes().to_vec())),
    );
    self
  }

  /// Adds (or replaces) a user by its long-term key, MD5(username ":" realm ":" password)
  /// (coturn's `user=name:0x<hex key>`, from `turnadmin -k`): the password need not be
  /// stored. The key is only right for the server's realm.
  #[must_use]
  pub fn with_user_key(mut self, username: &str, key: Vec<u8>) -> Self {
    self
      .users
      .insert(username.to_owned(), UserSecret::Key(SecretVec::new(key)));
    self
  }

  /// Accepts REST credentials (coturn's `use-auth-secret` with `static-auth-secret`): a
  /// username `<unix expiry>[:<id>]` whose password is base64(HMAC-SHA1(secret, username)),
  /// refused once the expiry has passed ([`crate::rest`]).
  #[must_use]
  pub fn with_rest_secret(mut self, secret: Vec<u8>) -> Self {
    self.rest_secret = Some(SecretVec::new(secret));
    self
  }

  /// The separator between a REST username's timestamp and its id (coturn's
  /// `rest-api-separator`); `:` by default.
  #[must_use]
  pub fn with_rest_separator(mut self, separator: char) -> Self {
    self.rest_separator = Some(separator);
    self
  }

  /// How many users are listed.
  #[must_use]
  pub fn user_count(&self) -> usize {
    self.users.len()
  }

  /// Whether a REST secret is set.
  #[must_use]
  pub fn has_rest_secret(&self) -> bool {
    self.rest_secret.is_some()
  }

  fn separator(&self) -> char {
    self.rest_separator.unwrap_or(':')
  }
}

/// A [`Server`]'s configuration. [`Default`] is a server on the default realm with no
/// credentials, relaying IPv4 and IPv6 under the default [`PeerPolicy`], with no quota or
/// bandwidth limit.
#[derive(Debug, Clone)]
pub struct ServerConfig {
  /// The REALM of the long-term credentials (coturn's `realm`).
  pub realm: String,
  /// Who may allocate.
  pub credentials: Credentials,
  /// The SOFTWARE of responses, or `None` for none (coturn's `no-software-attribute`).
  pub software: Option<String>,
  /// Whether IPv4 relayed addresses are handed out.
  pub relay_ipv4: bool,
  /// Whether IPv6 relayed addresses are handed out.
  pub relay_ipv6: bool,
  /// The server's own transport addresses (its listeners, under their public addresses
  /// too): nothing is relayed to them, so a client cannot loop the relay into the server.
  pub own_addresses: Vec<SocketAddr>,
  /// Which peers may be reached.
  pub peer_policy: PeerPolicy,
  /// The lifetime of an allocation that asks for less, or for none.
  pub default_lifetime: Duration,
  /// The longest lifetime granted (coturn's `max-allocate-lifetime`).
  pub max_lifetime: Duration,
  /// How long a permission lasts.
  pub permission_lifetime: Duration,
  /// How long a channel binding lasts (coturn's `channel-lifetime`).
  pub channel_lifetime: Duration,
  /// How long a nonce is accepted (coturn's `stale-nonce`).
  pub nonce_lifetime: Duration,
  /// Allocations one user may hold at once; 0 for no limit (coturn's `user-quota`).
  pub user_quota: u32,
  /// Allocations the server holds at once; 0 for no limit (coturn's `total-quota`).
  pub total_quota: u32,
  /// Bytes a second an allocation may relay in each direction; 0 for no limit (coturn's
  /// `max-bps`, which is bytes a second as well).
  pub max_bps: u64,
  /// Permissions one allocation may hold at once.
  pub max_permissions: usize,
  /// Binding requests a source may send at once, and a second after that
  /// ([`PerSourceRateLimiter`]).
  pub binding_burst: u32,
  /// See [`binding_burst`](Self::binding_burst).
  pub binding_rate: u32,
}

impl Default for ServerConfig {
  fn default() -> Self {
    Self {
      realm: DEFAULT_REALM.to_owned(),
      credentials: Credentials::new(),
      software: Some(DEFAULT_SOFTWARE.to_owned()),
      relay_ipv4: true,
      relay_ipv6: true,
      own_addresses: vec![],
      peer_policy: PeerPolicy::new(),
      default_lifetime: DEFAULT_LIFETIME,
      max_lifetime: DEFAULT_MAX_LIFETIME,
      permission_lifetime: PERMISSION_LIFETIME,
      channel_lifetime: CHANNEL_LIFETIME,
      nonce_lifetime: DEFAULT_NONCE_LIFETIME,
      user_quota: 0,
      total_quota: 0,
      max_bps: 0,
      max_permissions: DEFAULT_MAX_PERMISSIONS,
      binding_burst: PerSourceRateLimiter::DEFAULT_BURST,
      binding_rate: PerSourceRateLimiter::DEFAULT_PER_SECOND,
    }
  }
}

/// The 5-tuple that names an allocation (RFC 8656 section 2): the client's address, the
/// server's address the client reached (the listener's), and the transport between them.
/// TLS counts as TCP and DTLS as UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FiveTuple {
  /// The client's address as the server sees it.
  pub client: SocketAddr,
  /// The server's address the client sent to.
  pub server: SocketAddr,
  /// UDP (or DTLS) or TCP (or TLS).
  pub protocol: TransportProtocol,
}

impl FiveTuple {
  fn is_stream(&self) -> bool {
    self.protocol == TransportProtocol::TCP
  }
}

impl fmt::Display for FiveTuple {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{:?} {} -> {}", self.protocol, self.client, self.server)
  }
}

/// A relay socket, as the core names it to the driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayId(pub u64);

/// The address family of a relay socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFamily {
  /// IPv4.
  Ipv4,
  /// IPv6.
  Ipv6,
}

impl AddressFamily {
  fn of(ip: IpAddr) -> Self {
    if ip.is_ipv4() { Self::Ipv4 } else { Self::Ipv6 }
  }

  fn wire(self) -> RequestedAddressFamily {
    match self {
      Self::Ipv4 => REQUESTED_FAMILY_IPV4,
      Self::Ipv6 => REQUESTED_FAMILY_IPV6,
    }
  }
}

/// Transport protocol relayed by an allocation (RFC 8656 UDP or RFC 6062 TCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RelayTransport {
  /// UDP datagram relaying (RFC 8656).
  Udp,
  /// TCP connection relaying (RFC 6062).
  Tcp,
}

/// Why an allocation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeleteReason {
  /// The client refreshed it with LIFETIME 0.
  Released,
  /// Its lifetime ran out.
  Expired,
  /// Its TCP (or TLS) connection closed.
  ConnectionClosed,
  /// The driver could not open its relay socket.
  RelayFailed,
}

/// Something worth counting or logging. Usernames may name a person; the secret and
/// passwords never appear.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerEvent {
  /// An allocation was granted.
  AllocationCreated {
    /// Its 5-tuple.
    tuple: FiveTuple,
    /// Its relay socket.
    relay: RelayId,
    /// Its relayed address.
    relayed: SocketAddr,
    /// The user it belongs to.
    username: String,
  },
  /// An allocation ended.
  AllocationDeleted {
    /// Its 5-tuple.
    tuple: FiveTuple,
    /// Its relay socket.
    relay: RelayId,
    /// Why.
    reason: DeleteReason,
  },
  /// A CreatePermission or ChannelBind named a peer the policy denies (answered 403).
  PeerDenied {
    /// The client's 5-tuple.
    tuple: FiveTuple,
    /// The peer.
    peer: SocketAddr,
  },
  /// An Allocate was refused for a quota (486).
  QuotaReached {
    /// The client's 5-tuple.
    tuple: FiveTuple,
    /// The user.
    username: String,
  },
}

/// What the driver does next: [`Server::poll_output`] until `None` after every input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Output {
  /// Send `data` to the client of `tuple`, from `tuple.server` (on its TCP connection for a
  /// stream).
  ToClient {
    /// Where to.
    tuple: FiveTuple,
    /// The message.
    data: Vec<u8>,
  },
  /// Send `data` from relay socket `relay` to `peer`.
  ToPeer {
    /// The relay socket.
    relay: RelayId,
    /// Where to.
    peer: SocketAddr,
    /// The payload.
    data: Vec<u8>,
  },
  /// Send `data` from relay socket `relay` to `peer` with the IP Don't-Fragment bit set
  /// (RFC 8656 section 18.9 `DONT-FRAGMENT`).
  ToPeerDontFragment {
    /// The relay socket.
    relay: RelayId,
    /// Where to.
    peer: SocketAddr,
    /// The payload.
    data: Vec<u8>,
  },
  /// Open a UDP relay socket of `family` for the allocation of `tuple`, and answer with
  /// [`Server::relay_opened`].
  OpenRelay {
    /// The name the core gives it.
    relay: RelayId,
    /// Its address family.
    family: AddressFamily,
    /// The allocation it is for.
    tuple: FiveTuple,
  },
  /// Open a TCP relay listener of `family` for an RFC 6062 allocation of `tuple`, and answer
  /// with [`Server::relay_opened`].
  OpenTcpRelay {
    /// The name the core gives it.
    relay: RelayId,
    /// Its address family.
    family: AddressFamily,
    /// The allocation it is for.
    tuple: FiveTuple,
  },
  /// Initiate an outbound RFC 6062 TCP connection from `relay` to `peer`, then report the
  /// result via [`Server::peer_connect_result`].
  ConnectPeer {
    /// The allocation's TCP relay id.
    relay: RelayId,
    /// Connection identifier assigned by the server.
    connection_id: u32,
    /// Peer TCP endpoint to connect to.
    peer: SocketAddr,
    /// Control allocation 5-tuple.
    tuple: FiveTuple,
  },
  /// Splice client TCP connection `data_tuple` directly to the peer TCP connection identified
  /// by `(relay, connection_id)` after `ConnectionBind` succeeded (RFC 6062 section 5.4).
  BindDataConnection {
    /// The client's data TCP connection 5-tuple.
    data_tuple: FiveTuple,
    /// The allocation's control TCP connection 5-tuple.
    control_tuple: FiveTuple,
    /// The allocation's TCP relay id.
    relay: RelayId,
    /// Connection identifier.
    connection_id: u32,
    /// Peer TCP endpoint.
    peer: SocketAddr,
  },
  /// Close an RFC 6062 peer TCP connection (expired before `ConnectionBind`, or allocation ended).
  ClosePeerConnection {
    /// The allocation's TCP relay id.
    relay: RelayId,
    /// Connection identifier.
    connection_id: u32,
  },
  /// Close relay socket `relay`; its allocation is gone.
  CloseRelay {
    /// The relay socket.
    relay: RelayId,
  },
  /// An event for metrics and logs.
  Event(ServerEvent),
}

/// Running totals, for metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metrics {
  /// Allocations granted.
  pub allocations_created: u64,
  /// Allocations ended, for any reason.
  pub allocations_deleted: u64,
  /// 401 answers to requests without integrity (the normal first step).
  pub challenges: u64,
  /// 401 answers to requests with the wrong user, password or an expired REST username.
  pub auth_failures: u64,
  /// 438 answers.
  pub stale_nonces: u64,
  /// 403 answers for a denied peer.
  pub peers_denied: u64,
  /// 486 answers.
  pub quota_refusals: u64,
  /// Other error responses sent.
  pub error_responses: u64,
  /// Binding requests answered.
  pub bindings: u64,
  /// Datagrams and payloads relayed to peers.
  pub packets_to_peers: u64,
  /// Bytes relayed to peers (payload only).
  pub bytes_to_peers: u64,
  /// Datagrams relayed to clients.
  pub packets_to_clients: u64,
  /// Bytes relayed to clients (payload only).
  pub bytes_to_clients: u64,
  /// Payloads dropped by the bandwidth limit.
  pub bandwidth_drops: u64,
  /// Payloads dropped because no permission or channel covered them.
  pub permission_drops: u64,
  /// Payloads to the server's own addresses dropped.
  pub loop_drops: u64,
  /// Input dropped as malformed or unexpected.
  pub malformed: u64,
  /// RFC 6062 TCP peer connections successfully bound to client data connections.
  pub tcp_connections_created: u64,
  /// RFC 6062 TCP peer connection attempts that failed or expired before binding.
  pub tcp_connections_failed: u64,
  /// RFC 8656 ICMP Data indications forwarded to clients.
  pub icmp_indications: u64,
}

/// A token bucket of bytes.
#[derive(Debug, Clone, Copy)]
struct ByteBucket {
  capacity: f64,
  rate: f64,
  tokens: f64,
  last: Instant,
}

impl ByteBucket {
  fn new(per_second: u64, now: Instant) -> Self {
    // u64 to f64 is exact well past any real bandwidth.
    let rate = per_second as f64;
    Self {
      capacity: rate,
      rate,
      tokens: rate,
      last: now,
    }
  }

  fn take(&mut self, now: Instant, bytes: usize) -> bool {
    let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
    self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
    if now > self.last {
      self.last = now;
    }
    let bytes = bytes as f64;
    if self.tokens >= bytes {
      self.tokens -= bytes;
      true
    } else {
      false
    }
  }
}

struct Channel {
  peer: SocketAddr,
  expires: Instant,
}

#[derive(Clone)]
struct UserKeys {
  md5: SecretVec,
  sha256: Option<SecretVec>,
}

struct RelaySlot {
  relay: RelayId,
  /// `None` while the driver is opening the socket, or if opening failed.
  relayed: Option<SocketAddr>,
  /// Set if this family could not be allocated (for `ADDRESS-ERROR-CODE` in dual-stack).
  failed: Option<ErrorCode>,
}

impl RelaySlot {
  fn pending(relay: RelayId) -> Self {
    Self {
      relay,
      relayed: None,
      failed: None,
    }
  }

  fn resolved(&self) -> bool {
    self.relayed.is_some() || self.failed.is_some()
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpConnState {
  /// Waiting for driver's outbound `peer_connect_result`.
  Connecting {
    tid: TransactionId,
    integrity: IntegrityAlgorithm,
    expires: Instant,
  },
  /// Peer TCP connection established; waiting for client's `ConnectionBind` (30 s timer).
  AwaitingBind { expires: Instant },
  /// Spliced to a client data connection.
  Bound,
}

struct ExpiredTcpConn {
  cid: u32,
  relay: RelayId,
  connect_req: Option<(TransactionId, IntegrityAlgorithm, SecretVec)>,
}

struct TcpPeerConnection {
  peer: SocketAddr,
  relay: RelayId,
  state: TcpConnState,
  key: Option<SecretVec>,
}

struct Allocation {
  transport: RelayTransport,
  v4: Option<RelaySlot>,
  v6: Option<RelaySlot>,
  dual_stack: bool,
  allocate_responded: bool,
  username: String,
  quota_key: String,
  /// The Allocate's transaction, its integrity and key: a retransmission is answered again,
  /// and the deferred success response is signed with them.
  allocate_tid: TransactionId,
  integrity: IntegrityAlgorithm,
  key: SecretVec,
  lifetime: Duration,
  expires: Instant,
  permissions: HashMap<IpAddr, Instant>,
  channels: HashMap<u16, Channel>,
  channel_of_peer: HashMap<SocketAddr, u16>,
  /// Hot-path single-entry cache for the most recently bound/used channel and permission,
  /// avoiding SipHash lookups in the common single-peer relay case.
  cached_channel: Option<(u16, SocketAddr, Instant)>,
  cached_permission: Option<(IpAddr, Instant)>,
  tcp_connections: HashMap<u32, TcpPeerConnection>,
  to_peer: Option<ByteBucket>,
  to_client: Option<ByteBucket>,
}

impl Allocation {
  fn slot(&self, family: AddressFamily) -> Option<&RelaySlot> {
    match family {
      AddressFamily::Ipv4 => self.v4.as_ref(),
      AddressFamily::Ipv6 => self.v6.as_ref(),
    }
  }

  fn slot_mut(&mut self, family: AddressFamily) -> Option<&mut RelaySlot> {
    match family {
      AddressFamily::Ipv4 => self.v4.as_mut(),
      AddressFamily::Ipv6 => self.v6.as_mut(),
    }
  }

  fn any_relayed(&self) -> Option<(RelayId, SocketAddr)> {
    self
      .v4
      .as_ref()
      .and_then(|s| s.relayed.map(|a| (s.relay, a)))
      .or_else(|| {
        self
          .v6
          .as_ref()
          .and_then(|s| s.relayed.map(|a| (s.relay, a)))
      })
  }

  fn all_slots_resolved(&self) -> bool {
    self.v4.as_ref().is_none_or(RelaySlot::resolved)
      && self.v6.as_ref().is_none_or(RelaySlot::resolved)
  }

  fn has_active_family(&self, family: AddressFamily) -> bool {
    self.slot(family).is_some_and(|s| s.relayed.is_some())
  }

  fn active_relay_for(&self, family: AddressFamily) -> Option<RelayId> {
    self
      .slot(family)
      .filter(|s| s.relayed.is_some())
      .map(|s| s.relay)
  }

  fn active(&self, now: Instant) -> bool {
    self.allocate_responded
      && self.any_relayed().is_some()
      && self.expires > now
  }

  #[inline]
  fn permitted(&self, now: Instant, ip: IpAddr) -> bool {
    if let Some((cached_ip, exp)) = self.cached_permission
      && cached_ip == ip
    {
      return exp > now;
    }
    self.permissions.get(&ip).is_some_and(|e| *e > now)
  }

  #[inline]
  fn channel(&self, now: Instant, number: u16) -> Option<SocketAddr> {
    if let Some((cached_num, peer, exp)) = self.cached_channel
      && cached_num == number
    {
      return (exp > now).then_some(peer);
    }
    self
      .channels
      .get(&number)
      .filter(|c| c.expires > now)
      .map(|c| c.peer)
  }

  #[inline]
  fn channel_for(&self, now: Instant, peer: SocketAddr) -> Option<u16> {
    if let Some((cached_num, cached_peer, exp)) = self.cached_channel
      && cached_peer == peer
    {
      return (exp > now).then_some(cached_num);
    }
    let number = *self.channel_of_peer.get(&peer)?;
    self.channel(now, number).map(|_| number)
  }

  fn prune(&mut self, now: Instant) -> Vec<ExpiredTcpConn> {
    self.permissions.retain(|_, e| *e > now);
    self.channels.retain(|_, c| c.expires > now);
    let channels = &self.channels;
    self
      .channel_of_peer
      .retain(|peer, n| channels.get(n).is_some_and(|c| c.peer == *peer));
    if self.cached_permission.is_some_and(|(_, exp)| exp <= now) {
      self.cached_permission = None;
    }
    if self.cached_channel.is_some_and(|(_, _, exp)| exp <= now) {
      self.cached_channel = None;
    }
    let mut expired_tcp = Vec::new();
    self.tcp_connections.retain(|&cid, conn| match conn.state {
      TcpConnState::Connecting {
        tid,
        integrity,
        expires,
      } if expires <= now => {
        expired_tcp.push(ExpiredTcpConn {
          cid,
          relay: conn.relay,
          connect_req: conn.key.clone().map(|k| (tid, integrity, k)),
        });
        false
      }
      TcpConnState::AwaitingBind { expires } if expires <= now => {
        expired_tcp.push(ExpiredTcpConn {
          cid,
          relay: conn.relay,
          connect_req: None,
        });
        false
      }
      _ => true,
    });
    expired_tcp
  }
}

/// A request that passed the long-term credential checks.
struct Authenticated {
  request: ValidatedMessage,
  username: String,
  quota_key: String,
  key: SecretVec,
  integrity: IntegrityAlgorithm,
}

/// The sans-I/O TURN server. See the [module documentation](self).
pub struct Server {
  config: ServerConfig,
  provider: Arc<dyn RTCCryptoProvider>,
  known: Vec<AttrType>,
  user_keys: HashMap<String, UserKeys>,
  userhash_to_user: HashMap<[u8; 32], String>,
  binding: BindingServer,
  binding_limiter: PerSourceRateLimiter,
  nonce_key: SecretVec,
  start: Instant,
  unix_anchor: (Instant, SystemTime),
  allocations: HashMap<FiveTuple, Allocation>,
  relays: HashMap<RelayId, (FiveTuple, AddressFamily)>,
  tcp_conn_index: HashMap<u32, FiveTuple>,
  quota_use: HashMap<String, u32>,
  next_relay: u64,
  next_tcp_conn_id: u32,
  next_sweep: Option<Instant>,
  outputs: VecDeque<Output>,
  metrics: Metrics,
  tcp_relay_enabled: bool,
  pending_allocation_timeout: Duration,
  password_algorithms: bool,
  username_anonymity: bool,
  dont_fragment: bool,
  max_tcp_per_allocation: usize,
  max_tcp_total: usize,
}

impl fmt::Debug for Server {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Server")
      .field("realm", &self.config.realm)
      .field("allocations", &self.allocations.len())
      .field("metrics", &self.metrics)
      .finish_non_exhaustive()
  }
}

impl Server {
  /// A server with `config`, started at `now`, when the wall clock read `unix_time` (for
  /// REST credential expiry; keep it current with [`set_unix_time`](Self::set_unix_time)).
  ///
  /// # Errors
  ///
  /// Fails when the realm or SOFTWARE cannot be sent, a user's long-term key cannot be
  /// derived (a name, realm or password OpaqueString does not allow), the relay families
  /// are both off, or the provider cannot draw the nonce key.
  pub fn new(
    config: ServerConfig,
    provider: Arc<dyn RTCCryptoProvider>,
    now: Instant,
    unix_time: SystemTime,
  ) -> Result<Self> {
    if !config.relay_ipv4 && !config.relay_ipv6 {
      return Err(Error::NoRelayAddressFamilyEnabled);
    }
    let mut probe = Message::new();
    probe.write_header();
    TextAttribute::new(ATTR_REALM, config.realm.clone()).add_to(&mut probe)?;
    let binding =
      BindingServer::new().with_software(config.software.clone())?;

    let mut user_keys = HashMap::new();
    let mut userhash_to_user = HashMap::new();
    for (name, secret) in &config.credentials.users {
      let keys = match secret {
        UserSecret::Key(key) => UserKeys {
          md5: key.clone(),
          sha256: None,
        },
        UserSecret::Password(password) => {
          let password = std::str::from_utf8(password.as_ref())?;
          let md5 = SecretVec::new(long_term_key(
            PASSWORD_ALGORITHM_MD5,
            name,
            &config.realm,
            password,
            provider.crypto(),
          )?);
          let sha256 = SecretVec::new(long_term_key(
            PASSWORD_ALGORITHM_SHA256,
            name,
            &config.realm,
            password,
            provider.crypto(),
          )?);
          UserKeys {
            md5,
            sha256: Some(sha256),
          }
        }
      };
      user_keys.insert(name.clone(), keys);
      if let Ok(uh) = Userhash::new(name, &config.realm, provider.crypto()) {
        userhash_to_user.insert(uh.0, name.clone());
      }
    }

    let mut nonce_key = SecretVec::new(vec![0u8; 32]);
    provider.random().fill_secret(nonce_key.as_mut())?;

    let known = [
      &STUN_ATTRIBUTES[..],
      &[
        ATTR_CHANNEL_NUMBER,
        ATTR_LIFETIME,
        ATTR_XOR_PEER_ADDRESS,
        ATTR_DATA,
        ATTR_REQUESTED_ADDRESS_FAMILY,
        ATTR_REQUESTED_TRANSPORT,
        ATTR_ADDITIONAL_ADDRESS_FAMILY,
        ATTR_DONT_FRAGMENT,
        ATTR_CONNECTION_ID,
        ATTR_PASSWORD_ALGORITHM,
        ATTR_PASSWORD_ALGORITHMS,
        ATTR_USER_HASH,
      ],
    ]
    .concat();
    let binding_limiter = PerSourceRateLimiter::new(
      config.binding_burst,
      config.binding_rate,
      PerSourceRateLimiter::DEFAULT_MAX_SOURCES,
    );
    Ok(Self {
      config,
      provider,
      known,
      user_keys,
      userhash_to_user,
      binding,
      binding_limiter,
      nonce_key,
      start: now,
      unix_anchor: (now, unix_time),
      allocations: HashMap::new(),
      relays: HashMap::new(),
      tcp_conn_index: HashMap::new(),
      quota_use: HashMap::new(),
      next_relay: 1,
      next_tcp_conn_id: 1,
      next_sweep: None,
      outputs: VecDeque::new(),
      metrics: Metrics::default(),
      tcp_relay_enabled: false,
      pending_allocation_timeout: DEFAULT_PENDING_ALLOCATION_TIMEOUT,
      password_algorithms: true,
      username_anonymity: false,
      dont_fragment: true,
      max_tcp_per_allocation: DEFAULT_MAX_TCP_PER_ALLOCATION,
      max_tcp_total: DEFAULT_MAX_TCP_TOTAL,
    })
  }

  /// Enables or disables RFC 6062 TCP relay allocations (`REQUESTED-TRANSPORT = TCP`).
  /// Disabled by default so UDP-only drivers do not receive TCP relay outputs.
  #[must_use]
  pub fn with_tcp_relay(mut self, enabled: bool) -> Self {
    self.tcp_relay_enabled = enabled;
    self
  }

  /// Sets how long an allocation waiting for [`Server::relay_opened`] stays pending before
  /// being expired and releasing its quota (default: 10 s).
  #[must_use]
  pub fn with_pending_allocation_timeout(mut self, timeout: Duration) -> Self {
    self.pending_allocation_timeout = timeout.max(Duration::from_secs(1));
    self
  }

  /// Enables or disables advertising RFC 8489 `PASSWORD-ALGORITHMS` (SHA-256 + MD5) in
  /// challenges and nonce cookies (default: `true`).
  #[must_use]
  pub fn with_password_algorithms(mut self, enabled: bool) -> Self {
    self.password_algorithms = enabled;
    self
  }

  /// Enables or disables advertising RFC 8489 `USERNAME_ANONYMITY` (`USERHASH`) in nonce
  /// cookies (default: `false`; static users can still authenticate with `USERHASH`).
  #[must_use]
  pub fn with_username_anonymity(mut self, enabled: bool) -> Self {
    self.username_anonymity = enabled;
    self
  }

  /// Enables or disables handling RFC 8656 `DONT-FRAGMENT` on Send indications (default: `true`).
  #[must_use]
  pub fn with_dont_fragment(mut self, enabled: bool) -> Self {
    self.dont_fragment = enabled;
    self
  }

  /// Sets RFC 6062 TCP peer connection caps (`per_allocation`, `total`).
  #[must_use]
  pub fn with_max_tcp_connections(
    mut self,
    per_allocation: usize,
    total: usize,
  ) -> Self {
    self.max_tcp_per_allocation = per_allocation.max(1);
    self.max_tcp_total = total.max(1);
    self
  }

  /// The configuration.
  #[must_use]
  pub fn config(&self) -> &ServerConfig {
    &self.config
  }

  /// The running totals.
  #[must_use]
  pub fn metrics(&self) -> &Metrics {
    &self.metrics
  }

  /// How many allocations are held (pending ones included).
  #[must_use]
  pub fn allocation_count(&self) -> usize {
    self.allocations.len()
  }

  /// The relayed address of the allocation of `tuple`, once it has one (IPv4 first if
  /// dual-stack).
  #[must_use]
  pub fn relayed_address(&self, tuple: &FiveTuple) -> Option<SocketAddr> {
    self.allocations.get(tuple)?.any_relayed().map(|(_, a)| a)
  }

  /// All active relayed addresses of `tuple` (one for single-stack, up to two for dual-stack).
  #[must_use]
  pub fn relayed_addresses(&self, tuple: &FiveTuple) -> Vec<SocketAddr> {
    let Some(a) = self.allocations.get(tuple) else {
      return Vec::new();
    };
    let mut out = Vec::with_capacity(2);
    if let Some(addr) = a.v4.as_ref().and_then(|s| s.relayed) {
      out.push(addr);
    }
    if let Some(addr) = a.v6.as_ref().and_then(|s| s.relayed) {
      out.push(addr);
    }
    out
  }

  /// Tells the server that the wall clock reads `unix_time` at `now`. REST usernames expire
  /// against it; between calls it advances with `now`. A driver calls this with its timer.
  pub fn set_unix_time(&mut self, now: Instant, unix_time: SystemTime) {
    self.unix_anchor = (now, unix_time);
  }

  fn unix_now(&self, now: Instant) -> SystemTime {
    let (at, unix) = self.unix_anchor;
    if now >= at {
      unix + (now - at)
    } else {
      unix.checked_sub(at - now).unwrap_or(unix)
    }
  }

  /// The next output, if any. Drain this after every input.
  pub fn poll_output(&mut self) -> Option<Output> {
    self.outputs.pop_front()
  }

  /// When [`handle_timeout`](Self::handle_timeout) is next due, or `None` while there is
  /// nothing to expire.
  #[must_use]
  pub fn poll_timeout(&self) -> Option<Instant> {
    if self.allocations.is_empty() {
      None
    } else {
      Some(self.next_sweep.unwrap_or(self.start))
    }
  }

  /// Expires allocations, permissions, channels and pending RFC 6062 TCP connections whose
  /// time has passed by `now`.
  pub fn handle_timeout(&mut self, now: Instant) {
    if self.next_sweep.is_some_and(|at| now < at) {
      return;
    }
    let expired: Vec<FiveTuple> = self
      .allocations
      .iter()
      .filter(|(_, a)| a.expires <= now)
      .map(|(t, _)| *t)
      .collect();
    for tuple in expired {
      self.delete_allocation(tuple, DeleteReason::Expired);
    }
    let mut expired_conns = Vec::new();
    for (&tuple, allocation) in &mut self.allocations {
      for item in allocation.prune(now) {
        expired_conns.push((tuple, item));
      }
    }
    for (tuple, item) in expired_conns {
      self.tcp_conn_index.remove(&item.cid);
      self.metrics.tcp_connections_failed += 1;
      self.outputs.push_back(Output::ClosePeerConnection {
        relay: item.relay,
        connection_id: item.cid,
      });
      if let Some((tid, integrity, key)) = item.connect_req {
        let response = self.build(
          METHOD_CONNECT,
          CLASS_ERROR_RESPONSE,
          tid,
          vec![Box::new(CODE_CONN_TIMEOUT_OR_FAILURE)],
          Some((key.as_ref(), integrity)),
        );
        self.metrics.error_responses += 1;
        self.send(tuple, response);
      }
    }
    self.next_sweep = Some(now + SWEEP_INTERVAL);
  }

  /// A TCP (or TLS) client connection closed: its allocation, if any, is deleted (RFC 8656
  /// section 3.1 ties a stream allocation to its connection).
  pub fn client_closed(&mut self, tuple: FiveTuple) {
    if self.allocations.contains_key(&tuple) {
      self.delete_allocation(tuple, DeleteReason::ConnectionClosed);
    }
  }

  /// The driver opened relay socket `relay` (an [`Output::OpenRelay`] or
  /// [`Output::OpenTcpRelay`]) and peers reach it at `relayed` (the address handed to the
  /// client, the public one behind a NAT), or could not open it (`None`, answered 508 or
  /// `ADDRESS-ERROR-CODE` if the other family of a dual-stack allocation succeeded).
  pub fn relay_opened(
    &mut self,
    now: Instant,
    relay: RelayId,
    relayed: Option<SocketAddr>,
  ) {
    let Some((tuple, family)) = self.relays.get(&relay).copied() else {
      // The allocation went while the socket was being opened.
      if relayed.is_some() {
        self.outputs.push_back(Output::CloseRelay { relay });
      }
      return;
    };
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      return;
    };
    let Some(slot) = allocation.slot_mut(family) else {
      return;
    };
    if slot.relay != relay || slot.resolved() {
      return;
    }
    match relayed {
      Some(addr) => {
        slot.relayed = Some(addr);
      }
      None => {
        slot.failed = Some(CODE_INSUFFICIENT_CAPACITY);
        self.relays.remove(&relay);
      }
    }
    if !allocation.all_slots_resolved() {
      return;
    }
    let tid = allocation.allocate_tid;
    let integrity = allocation.integrity;
    let key = allocation.key.clone();
    if let Some((primary_relay, primary_addr)) = allocation.any_relayed() {
      allocation.allocate_responded = true;
      allocation.expires = now + allocation.lifetime;
      let username = allocation.username.clone();
      let response = self.allocate_success(tuple, tid, integrity, &key);
      self.metrics.allocations_created += 1;
      self.send(tuple, response);
      self
        .outputs
        .push_back(Output::Event(ServerEvent::AllocationCreated {
          tuple,
          relay: primary_relay,
          relayed: primary_addr,
          username,
        }));
    } else {
      self.delete_allocation(tuple, DeleteReason::RelayFailed);
      let response = self.build(
        METHOD_ALLOCATE,
        CLASS_ERROR_RESPONSE,
        tid,
        vec![Box::new(CODE_INSUFFICIENT_CAPACITY)],
        Some((key.as_ref(), integrity)),
      );
      self.metrics.error_responses += 1;
      self.send(tuple, response);
    }
  }

  /// Reports an ICMP error received on relay socket `relay` from `peer` (RFC 8656 section
  /// 11.5): if the allocation is active and permits `peer.ip()`, sends a `Data` indication
  /// carrying `XOR-PEER-ADDRESS` and `ICMP` (in place of `DATA`) to the client.
  pub fn handle_icmp(
    &mut self,
    now: Instant,
    relay: RelayId,
    peer: SocketAddr,
    icmp: Icmp,
  ) {
    let Some((tuple, _)) = self.relays.get(&relay).copied() else {
      return;
    };
    let Some(allocation) = self.allocations.get(&tuple) else {
      return;
    };
    if !allocation.active(now) || !allocation.permitted(now, peer.ip()) {
      self.metrics.permission_drops += 1;
      return;
    }
    let mut indication = Message::new();
    let Ok(()) = indication.build(&[
      Box::new(MessageType::new(METHOD_DATA, CLASS_INDICATION)),
      Box::new(TransactionId::new()),
      Box::new(PeerAddress {
        ip: peer.ip(),
        port: peer.port(),
      }),
      Box::new(icmp),
      Box::new(FINGERPRINT),
    ]) else {
      self.metrics.malformed += 1;
      return;
    };
    self.metrics.icmp_indications += 1;
    self.outputs.push_back(Output::ToClient {
      tuple,
      data: indication.raw,
    });
  }

  /// Reports the result of an outbound RFC 6062 [`Output::ConnectPeer`] attempt.
  pub fn peer_connect_result(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    connection_id: u32,
    ok: bool,
  ) {
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      return;
    };
    let Some(conn) = allocation.tcp_connections.get_mut(&connection_id) else {
      return;
    };
    let TcpConnState::Connecting { tid, integrity, .. } = conn.state else {
      return;
    };
    let Some(key) = conn.key.take() else {
      return;
    };
    if ok {
      conn.state = TcpConnState::AwaitingBind {
        expires: now + TCP_CONNECT_TIMEOUT,
      };
      let response = self.build(
        METHOD_CONNECT,
        CLASS_SUCCESS_RESPONSE,
        tid,
        vec![Box::new(ConnectionId(connection_id))],
        Some((key.as_ref(), integrity)),
      );
      self.send(tuple, response);
    } else {
      allocation.tcp_connections.remove(&connection_id);
      self.tcp_conn_index.remove(&connection_id);
      self.metrics.tcp_connections_failed += 1;
      let response = self.build(
        METHOD_CONNECT,
        CLASS_ERROR_RESPONSE,
        tid,
        vec![Box::new(CODE_CONN_TIMEOUT_OR_FAILURE)],
        Some((key.as_ref(), integrity)),
      );
      self.metrics.error_responses += 1;
      self.send(tuple, response);
    }
  }

  /// Reports an inbound TCP connection from `peer` accepted on RFC 6062 TCP relay socket
  /// `relay`. If permitted and within caps, emits a `ConnectionAttempt` indication to the
  /// client and returns `Some(connection_id)`; otherwise returns `None` and the driver should
  /// close the peer socket.
  pub fn peer_connected(
    &mut self,
    now: Instant,
    relay: RelayId,
    peer: SocketAddr,
  ) -> Option<u32> {
    let (tuple, _) = self.relays.get(&relay).copied()?;
    let total_tcp = self.tcp_conn_index.len();
    let max_per_alloc = self.max_tcp_per_allocation;
    let max_total = self.max_tcp_total;
    let allocation = self.allocations.get_mut(&tuple)?;
    if allocation.transport != RelayTransport::Tcp
      || !allocation.active(now)
      || !allocation.permitted(now, peer.ip())
    {
      self.metrics.permission_drops += 1;
      return None;
    }
    if allocation.tcp_connections.len() >= max_per_alloc
      || total_tcp >= max_total
    {
      self.metrics.tcp_connections_failed += 1;
      return None;
    }
    let cid = self.alloc_tcp_conn_id();
    let allocation = self.allocations.get_mut(&tuple)?;
    allocation.tcp_connections.insert(
      cid,
      TcpPeerConnection {
        peer,
        relay,
        state: TcpConnState::AwaitingBind {
          expires: now + TCP_CONNECT_TIMEOUT,
        },
        key: None,
      },
    );
    self.tcp_conn_index.insert(cid, tuple);
    let mut indication = Message::new();
    if indication
      .build(&[
        Box::new(MessageType::new(
          METHOD_CONNECTION_ATTEMPT,
          CLASS_INDICATION,
        )),
        Box::new(TransactionId::new()),
        Box::new(ConnectionId(cid)),
        Box::new(PeerAddress {
          ip: peer.ip(),
          port: peer.port(),
        }),
        Box::new(FINGERPRINT),
      ])
      .is_err()
    {
      return None;
    }
    self.outputs.push_back(Output::ToClient {
      tuple,
      data: indication.raw,
    });
    Some(cid)
  }

  /// Notifies the server that an RFC 6062 peer TCP connection closed so its slot can be freed.
  pub fn peer_connection_closed(&mut self, relay: RelayId, connection_id: u32) {
    self.tcp_conn_index.remove(&connection_id);
    if let Some((tuple, _)) = self.relays.get(&relay).copied()
      && let Some(allocation) = self.allocations.get_mut(&tuple)
    {
      allocation.tcp_connections.remove(&connection_id);
    }
  }

  fn alloc_tcp_conn_id(&mut self) -> u32 {
    loop {
      let cid = self.next_tcp_conn_id;
      self.next_tcp_conn_id = self.next_tcp_conn_id.wrapping_add(1);
      if cid != 0 && !self.tcp_conn_index.contains_key(&cid) {
        return cid;
      }
    }
  }

  /// A datagram from a client (or one message framed off its stream with
  /// [`stream_frame_len`]).
  pub fn handle_client(&mut self, now: Instant, tuple: FiveTuple, data: &[u8]) {
    match data.first().map(|b| b >> 6) {
      Some(0b00) => self.client_stun(now, tuple, data),
      Some(0b01) => self.client_channel_data(now, tuple, data),
      _ => self.metrics.malformed += 1,
    }
  }

  /// Returns `(relay, peer, valid_until)` for an active UDP channel binding on `tuple`
  /// whose peer is permitted and not in [`ServerConfig::own_addresses`], provided no
  /// per-allocation bandwidth limit (`max_bps == 0`) applies.
  ///
  /// Drivers can cache this route for zero-copy fast-path forwarding of `ChannelData`
  /// frames until `valid_until` or until the allocation is deleted.
  #[must_use]
  pub fn channel_route(
    &self,
    now: Instant,
    tuple: FiveTuple,
    channel: u16,
  ) -> Option<(RelayId, SocketAddr, Instant)> {
    if self.config.max_bps > 0 || !ChannelNumber(channel).valid() {
      return None;
    }
    let allocation = self.allocations.get(&tuple)?;
    if !allocation.active(now) || allocation.transport != RelayTransport::Udp {
      return None;
    }
    let (peer, ch_exp) = if let Some((n, p, exp)) = allocation.cached_channel
      && n == channel
    {
      if exp <= now {
        return None;
      }
      (p, exp)
    } else {
      let c = allocation.channels.get(&channel)?;
      if c.expires <= now {
        return None;
      }
      (c.peer, c.expires)
    };
    if !self.config.own_addresses.is_empty()
      && self.config.own_addresses.contains(&peer)
    {
      return None;
    }
    let relay = allocation.active_relay_for(AddressFamily::of(peer.ip()))?;
    let perm_exp = if let Some((ip, exp)) = allocation.cached_permission
      && ip == peer.ip()
    {
      if exp <= now {
        return None;
      }
      exp
    } else {
      let &exp = allocation.permissions.get(&peer.ip())?;
      if exp <= now {
        return None;
      }
      exp
    };
    let valid_until = allocation.expires.min(ch_exp).min(perm_exp);
    Some((relay, peer, valid_until))
  }

  /// Zero-copy fast path for a client `ChannelData` message (first two bits `01`).
  ///
  /// Performs the same header validation, allocation/channel/permission lookup, loop
  /// prevention, bandwidth limiting, and metrics accounting as [`handle_client`](Self::handle_client),
  /// returning `(relay, peer, payload)` borrowed directly from `data` without heap allocation
  /// or queueing an [`Output::ToPeer`].
  ///
  /// Returns `None` if the frame is dropped or if `data` does not start with `ChannelData`
  /// bits `01` (callers should route non-`ChannelData` frames to [`handle_client`](Self::handle_client)).
  pub fn relay_channel_data<'a>(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    data: &'a [u8],
  ) -> Option<(RelayId, SocketAddr, &'a [u8])> {
    if data.first().map(|b| b >> 6) != Some(0b01) {
      return None;
    }
    self.resolve_client_channel_data(now, tuple, data)
  }

  /// Zero-allocation fast path for a datagram received on relay socket `relay` from `peer`.
  ///
  /// Performs the same permission, bandwidth, and metrics checks as [`handle_peer`](Self::handle_peer),
  /// writing the encoded `ChannelData` frame (or `Data` indication) directly into `out` and
  /// returning `Some(tuple)` without queueing an [`Output::ToClient`].
  pub fn relay_peer_into(
    &mut self,
    now: Instant,
    relay: RelayId,
    peer: SocketAddr,
    data: &[u8],
    out: &mut Vec<u8>,
  ) -> Option<FiveTuple> {
    let Some((tuple, _)) = self.relays.get(&relay).copied() else {
      self.metrics.malformed += 1;
      return None;
    };
    let allocation = self.allocations.get_mut(&tuple)?;
    if !allocation.active(now) || !allocation.permitted(now, peer.ip()) {
      self.metrics.permission_drops += 1;
      return None;
    }
    if let Some(bucket) = &mut allocation.to_client
      && !bucket.take(now, data.len())
    {
      self.metrics.bandwidth_drops += 1;
      return None;
    }
    out.clear();
    let ok = match allocation.channel_for(now, peer) {
      Some(number) => {
        encode_channel_data_into(number, data, tuple.is_stream(), out)
      }
      None => {
        let mut indication = Message::new();
        if indication
          .build(&[
            Box::new(MessageType::new(METHOD_DATA, CLASS_INDICATION)),
            Box::new(TransactionId::new()),
            Box::new(PeerAddress {
              ip: peer.ip(),
              port: peer.port(),
            }),
            Box::new(Data(data.to_vec())),
            Box::new(FINGERPRINT),
          ])
          .is_ok()
        {
          out.extend_from_slice(&indication.raw);
          true
        } else {
          false
        }
      }
    };
    if !ok {
      self.metrics.malformed += 1;
      return None;
    }
    self.metrics.packets_to_clients += 1;
    self.metrics.bytes_to_clients += data.len() as u64;
    Some(tuple)
  }

  /// A datagram relay socket `relay` received from `peer`.
  pub fn handle_peer(
    &mut self,
    now: Instant,
    relay: RelayId,
    peer: SocketAddr,
    data: &[u8],
  ) {
    let mut out = Vec::with_capacity(data.len().saturating_add(8));
    if let Some(tuple) = self.relay_peer_into(now, relay, peer, data, &mut out)
    {
      self
        .outputs
        .push_back(Output::ToClient { tuple, data: out });
    }
  }

  fn resolve_client_channel_data<'a>(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    data: &'a [u8],
  ) -> Option<(RelayId, SocketAddr, &'a [u8])> {
    if data.len() < 4 {
      self.metrics.malformed += 1;
      return None;
    }
    let number = u16::from_be_bytes([data[0], data[1]]);
    if !ChannelNumber(number).valid() {
      self.metrics.malformed += 1;
      return None;
    }
    let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    if len > data.len() - 4 {
      self.metrics.malformed += 1;
      return None;
    }
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      self.metrics.permission_drops += 1;
      return None;
    };
    if !allocation.active(now) || allocation.transport != RelayTransport::Udp {
      self.metrics.permission_drops += 1;
      return None;
    }
    let Some(peer) = allocation.channel(now, number) else {
      self.metrics.permission_drops += 1;
      return None;
    };
    if !self.config.own_addresses.is_empty()
      && self.config.own_addresses.contains(&peer)
    {
      self.metrics.loop_drops += 1;
      return None;
    }
    let Some(relay) = allocation.active_relay_for(AddressFamily::of(peer.ip()))
    else {
      self.metrics.permission_drops += 1;
      return None;
    };
    if !allocation.permitted(now, peer.ip()) {
      self.metrics.permission_drops += 1;
      return None;
    }
    if let Some(bucket) = &mut allocation.to_peer
      && !bucket.take(now, len)
    {
      self.metrics.bandwidth_drops += 1;
      return None;
    }
    self.metrics.packets_to_peers += 1;
    self.metrics.bytes_to_peers += len as u64;
    Some((relay, peer, &data[4..4 + len]))
  }

  fn client_channel_data(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    data: &[u8],
  ) {
    if let Some((relay, peer, payload)) =
      self.resolve_client_channel_data(now, tuple, data)
    {
      self.outputs.push_back(Output::ToPeer {
        relay,
        peer,
        data: payload.to_vec(),
      });
    }
  }

  fn relay_to_peer(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    peer: SocketAddr,
    data: Vec<u8>,
    dont_fragment: bool,
  ) {
    if self.config.own_addresses.contains(&peer) {
      self.metrics.loop_drops += 1;
      return;
    }
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      return;
    };
    if allocation.transport != RelayTransport::Udp {
      self.metrics.permission_drops += 1;
      return;
    }
    let Some(relay) = allocation.active_relay_for(AddressFamily::of(peer.ip()))
    else {
      self.metrics.permission_drops += 1;
      return;
    };
    if !allocation.permitted(now, peer.ip()) {
      self.metrics.permission_drops += 1;
      return;
    }
    if let Some(bucket) = &mut allocation.to_peer
      && !bucket.take(now, data.len())
    {
      self.metrics.bandwidth_drops += 1;
      return;
    }
    self.metrics.packets_to_peers += 1;
    self.metrics.bytes_to_peers += data.len() as u64;
    if dont_fragment && self.dont_fragment {
      self
        .outputs
        .push_back(Output::ToPeerDontFragment { relay, peer, data });
    } else {
      self.outputs.push_back(Output::ToPeer { relay, peer, data });
    }
  }

  fn client_stun(&mut self, now: Instant, tuple: FiveTuple, data: &[u8]) {
    let mut message = Message::new();
    if data.len() < MESSAGE_HEADER_SIZE
      || message.unmarshal_binary(data).is_err()
    {
      self.metrics.malformed += 1;
      return;
    }
    let (method, class) = (message.typ.method, message.typ.class);
    match (method, class) {
      (METHOD_BINDING, CLASS_REQUEST) => {
        if let Some(response) = self.binding.handle_limited(
          data,
          tuple.client,
          now,
          &mut self.binding_limiter,
        ) {
          self.metrics.bindings += 1;
          self.send(tuple, Some(response));
        }
      }
      (METHOD_SEND, CLASS_INDICATION) => {
        self.send_indication(now, tuple, &message)
      }
      (
        METHOD_ALLOCATE
        | METHOD_REFRESH
        | METHOD_CREATE_PERMISSION
        | METHOD_CHANNEL_BIND,
        CLASS_REQUEST,
      ) => self.request(now, tuple, &message),
      (METHOD_CONNECT | METHOD_CONNECTION_BIND, CLASS_REQUEST)
        if self.tcp_relay_enabled =>
      {
        self.request(now, tuple, &message);
      }
      _ => self.metrics.malformed += 1,
    }
  }

  fn send_indication(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    message: &Message,
  ) {
    let Ok(covered) = Validator::new()
      .known_attributes(&self.known)
      .unauthenticated(message)
    else {
      self.metrics.malformed += 1;
      return;
    };
    if !self.allocations.get(&tuple).is_some_and(|a| a.active(now)) {
      self.metrics.permission_drops += 1;
      return;
    }
    let mut peer = PeerAddress::default();
    let mut data = Data::default();
    if peer.get_from(&covered).is_err() || data.get_from(&covered).is_err() {
      self.metrics.malformed += 1;
      return;
    }
    let dont_fragment = covered.contains(ATTR_DONT_FRAGMENT);
    let peer = SocketAddr::new(peer.ip, peer.port);
    self.relay_to_peer(now, tuple, peer, data.0, dont_fragment);
  }

  fn request(&mut self, now: Instant, tuple: FiveTuple, message: &Message) {
    let auth = match self.authenticate(now, tuple, message) {
      Ok(auth) => auth,
      Err(response) => {
        self.send(tuple, response);
        return;
      }
    };
    let method = message.typ.method;
    if method != METHOD_ALLOCATE
      && method != METHOD_CONNECTION_BIND
      && let Some(allocation) = self.allocations.get(&tuple)
      && allocation.username != auth.username
    {
      // RFC 8656 section 5: the allocation's user only. Unsigned: the credentials are
      // not the allocation's.
      let response = self.error(&auth.request, CODE_WRONG_CREDENTIALS, None);
      self.send(tuple, response);
      return;
    }
    match method {
      METHOD_ALLOCATE => self.allocate(now, tuple, auth),
      METHOD_REFRESH => self.refresh(now, tuple, auth),
      METHOD_CREATE_PERMISSION => self.create_permission(now, tuple, auth),
      METHOD_CHANNEL_BIND => self.channel_bind(now, tuple, auth),
      METHOD_CONNECT => self.connect(now, tuple, auth),
      METHOD_CONNECTION_BIND => self.connection_bind(now, tuple, auth),
      _ => {}
    }
  }

  // --- Authentication ---------------------------------------------------------------

  fn security_features(&self) -> SecurityFeatures {
    let mut features = SecurityFeatures::NONE;
    if self.password_algorithms && self.has_sha256_capable_credentials() {
      features = features.with(SecurityFeatures::PASSWORD_ALGORITHMS);
    }
    if self.username_anonymity {
      features = features.with(SecurityFeatures::USERNAME_ANONYMITY);
    }
    features
  }

  fn has_sha256_capable_credentials(&self) -> bool {
    self.config.credentials.has_rest_secret()
      || self.user_keys.values().any(|k| k.sha256.is_some())
  }

  /// RFC 8489 section 9.2.4, in its order. `Err` holds the answer (or `None` to drop).
  fn authenticate(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    message: &Message,
  ) -> std::result::Result<Authenticated, Option<Vec<u8>>> {
    // A wrong FINGERPRINT: not STUN, dropped.
    let covered = Validator::new().unauthenticated(message).map_err(|_| {
      self.metrics.malformed += 1;
      None
    })?;
    if !message.contains(ATTR_MESSAGE_INTEGRITY)
      && !message.contains(ATTR_MESSAGE_INTEGRITY_SHA256)
    {
      self.metrics.challenges += 1;
      return Err(self.challenge(now, tuple, message, CODE_UNAUTHORIZED));
    }
    let has_username = covered.contains(ATTR_USERNAME);
    let has_userhash = covered.contains(ATTR_USER_HASH);
    if has_username == has_userhash {
      // RFC 8489 §9.2.4: exactly one of USERNAME or USERHASH must be present.
      return Err(self.error(message, CODE_BAD_REQUEST, None));
    }
    let (Ok(realm), Ok(nonce)) = (
      TextAttribute::get_from_as(&covered, ATTR_REALM),
      TextAttribute::get_from_as(&covered, ATTR_NONCE),
    ) else {
      return Err(self.error(message, CODE_BAD_REQUEST, None));
    };
    if !self.nonce_valid(now, tuple, &nonce.text) {
      self.metrics.stale_nonces += 1;
      return Err(self.challenge(now, tuple, message, CODE_STALE_NONCE));
    }
    // RFC 8489 §9.2.4: verify REALM matches the server's configured realm.
    if realm.text != self.config.realm {
      self.metrics.auth_failures += 1;
      return Err(self.challenge(now, tuple, message, CODE_UNAUTHORIZED));
    }
    let username = if has_username {
      match TextAttribute::get_from_as(&covered, ATTR_USERNAME) {
        Ok(u) => u.text,
        Err(_) => return Err(self.error(message, CODE_BAD_REQUEST, None)),
      }
    } else {
      let mut uh = Userhash::default();
      if uh.get_from(&covered).is_err() {
        return Err(self.error(message, CODE_BAD_REQUEST, None));
      }
      match self.userhash_to_user.get(&uh.0).cloned() {
        Some(name) => name,
        None => {
          self.metrics.auth_failures += 1;
          return Err(self.challenge(now, tuple, message, CODE_UNAUTHORIZED));
        }
      }
    };
    let password_alg = if covered.contains(ATTR_PASSWORD_ALGORITHM) {
      let mut pa = PasswordAlgorithm::default();
      if pa.get_from(&covered).is_err() || !pa.parameters.is_empty() {
        return Err(self.error(message, CODE_BAD_REQUEST, None));
      }
      if pa.algorithm != PASSWORD_ALGORITHM_MD5
        && pa.algorithm != PASSWORD_ALGORITHM_SHA256
      {
        return Err(self.error(message, CODE_BAD_REQUEST, None));
      }
      pa.algorithm
    } else {
      PASSWORD_ALGORITHM_MD5
    };
    let Some((key, quota_key)) = self.key_for(now, &username, password_alg)
    else {
      self.metrics.auth_failures += 1;
      return Err(self.challenge(now, tuple, message, CODE_UNAUTHORIZED));
    };
    let crypto = self.provider.crypto();
    match Validator::new().known_attributes(&self.known).authenticate(
      message,
      key.as_ref(),
      crypto,
    ) {
      Ok(request) => {
        let integrity = request.integrity().unwrap_or(IntegrityAlgorithm::Sha1);
        Ok(Authenticated {
          request,
          username,
          quota_key,
          key,
          integrity,
        })
      }
      Err(Rejection::IntegrityMismatch | Rejection::IntegrityMissing) => {
        self.metrics.auth_failures += 1;
        Err(self.challenge(now, tuple, message, CODE_UNAUTHORIZED))
      }
      Err(Rejection::UnknownAttributes(unknown)) => {
        // RFC 8489 section 6.3.1.1: the 420 to an authenticated request is signed.
        let algorithm = if message.contains(ATTR_MESSAGE_INTEGRITY_SHA256) {
          IntegrityAlgorithm::Sha256
        } else {
          IntegrityAlgorithm::Sha1
        };
        self.metrics.error_responses += 1;
        let then = [
          integrity_setter(algorithm, key.as_ref(), self.provider.as_ref()),
          Box::new(FINGERPRINT) as Box<dyn Setter>,
        ];
        Err(
          unknown_attributes_response(message, &unknown, &then)
            .ok()
            .map(|m| m.raw),
        )
      }
      Err(_) => {
        self.metrics.malformed += 1;
        Err(None)
      }
    }
  }

  /// The long-term key of `username` for `password_alg` and the name its quota is counted under,
  /// or `None` for an unknown user, unsupported algorithm for a precomputed MD5-only key, or
  /// expired REST username.
  fn key_for(
    &self,
    now: Instant,
    username: &str,
    password_alg: u16,
  ) -> Option<(SecretVec, String)> {
    if let Some(keys) = self.user_keys.get(username) {
      let key = match password_alg {
        PASSWORD_ALGORITHM_MD5 => keys.md5.clone(),
        PASSWORD_ALGORITHM_SHA256 => keys.sha256.clone()?,
        _ => return None,
      };
      return Some((key, username.to_owned()));
    }
    let secret = self.config.credentials.rest_secret.as_ref()?;
    let separator = self.config.credentials.separator();
    let expiry = rest_username_expiry(username, separator)?;
    if expiry <= self.unix_now(now) {
      return None;
    }
    let crypto = self.provider.crypto();
    let password = rest_password(secret.as_ref(), username, crypto).ok()?;
    let password = std::str::from_utf8(password.as_ref()).ok()?;
    let key = long_term_key(
      password_alg,
      username,
      &self.config.realm,
      password,
      crypto,
    )
    .ok()?;
    let quota_key = username
      .split_once(separator)
      .map_or(username, |(_, id)| id)
      .to_owned();
    Some((SecretVec::new(key), quota_key))
  }

  /// A 401 or 438 with REALM, a fresh NONCE (carrying RFC 8489 security feature cookie when
  /// enabled), and `PASSWORD-ALGORITHMS`, unsigned (RFC 8489 section 9.2.4).
  fn challenge(
    &self,
    now: Instant,
    tuple: FiveTuple,
    request: &Message,
    code: ErrorCode,
  ) -> Option<Vec<u8>> {
    let nonce = self.new_nonce(now, tuple)?;
    let features = self.security_features();
    let mut attrs: Vec<Box<dyn Setter + '_>> = vec![
      Box::new(code),
      Box::new(TextAttribute::new(ATTR_REALM, self.config.realm.clone())),
      Box::new(TextAttribute::new(ATTR_NONCE, nonce)),
    ];
    if features.password_algorithms() {
      attrs.push(Box::new(PasswordAlgorithms(vec![
        PasswordAlgorithm::new(PASSWORD_ALGORITHM_SHA256),
        PasswordAlgorithm::new(PASSWORD_ALGORITHM_MD5),
      ])));
    }
    self.build(
      request.typ.method,
      CLASS_ERROR_RESPONSE,
      request.transaction_id,
      attrs,
      None,
    )
  }

  fn nonce_mac(
    &self,
    expiry: u64,
    tuple: FiveTuple,
  ) -> Option<[u8; NONCE_MAC_BYTES]> {
    let mut mac = self
      .provider
      .crypto()
      .new_hmac(HmacAlgorithm::Sha256, self.nonce_key.as_ref())
      .ok()?;
    let mut out = [0u8; 32];
    let out_len = mac.output_len();
    if out_len > out.len() {
      return None;
    }
    let (client_buf, client_len) = socket_addr_bytes_stack(tuple.client);
    let (server_buf, server_len) = socket_addr_bytes_stack(tuple.server);
    let protocol: u8 = if tuple.is_stream() { 6 } else { 17 };
    mac
      .sign(
        &[
          &expiry.to_be_bytes(),
          &client_buf[..client_len],
          &server_buf[..server_len],
          &[protocol],
        ],
        &mut out[..out_len],
      )
      .ok()?;
    let mut tag = [0u8; NONCE_MAC_BYTES];
    tag.copy_from_slice(out.get(..NONCE_MAC_BYTES)?);
    Some(tag)
  }

  fn new_nonce(&self, now: Instant, tuple: FiveTuple) -> Option<String> {
    use std::fmt::Write as _;
    let expiry = (now.saturating_duration_since(self.start)
      + self.config.nonce_lifetime)
      .as_secs();
    let mac = self.nonce_mac(expiry, tuple)?;
    let features = self.security_features();
    let mut nonce =
      String::with_capacity(12 + NONCE_EXPIRY_HEX + 2 * NONCE_MAC_BYTES);
    if features.bits() != 0 {
      nonce.push_str(&features.cookie());
    }
    let _ = write!(nonce, "{expiry:0width$x}", width = NONCE_EXPIRY_HEX);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in mac {
      nonce.push(HEX[usize::from(b >> 4)] as char);
      nonce.push(HEX[usize::from(b & 0x0f)] as char);
    }
    Some(nonce)
  }

  fn nonce_valid(&self, now: Instant, tuple: FiveTuple, nonce: &str) -> bool {
    if !nonce.is_ascii() {
      return false;
    }
    let features = self.security_features();
    let rest = if features.bits() != 0 {
      let cookie = features.cookie();
      let Some(rest) = nonce.strip_prefix(&cookie) else {
        return false;
      };
      rest
    } else {
      nonce
    };
    if rest.len() != NONCE_EXPIRY_HEX + 2 * NONCE_MAC_BYTES {
      return false;
    }
    let (expiry, mac) = rest.split_at(NONCE_EXPIRY_HEX);
    let Ok(expiry) = u64::from_str_radix(expiry, 16) else {
      return false;
    };
    let Some(given) = decode_hex(mac) else {
      return false;
    };
    let Some(expected) = self.nonce_mac(expiry, tuple) else {
      return false;
    };
    constant_time_eq(&given, &expected)
      && now.saturating_duration_since(self.start).as_secs() < expiry
  }

  // --- Responses ------------------------------------------------------------------------

  fn build(
    &self,
    method: Method,
    class: MessageClass,
    tid: TransactionId,
    attrs: Vec<Box<dyn Setter + '_>>,
    sign: Option<(&[u8], IntegrityAlgorithm)>,
  ) -> Option<Vec<u8>> {
    let mut setters: Vec<Box<dyn Setter + '_>> =
      vec![Box::new(MessageType::new(method, class)), Box::new(tid)];
    setters.extend(attrs);
    if let Some(software) = &self.config.software {
      setters.push(Box::new(TextAttribute::new(
        ATTR_SOFTWARE,
        software.clone(),
      )));
    }
    if let Some((key, algorithm)) = sign {
      setters.push(integrity_setter(algorithm, key, self.provider.as_ref()));
    }
    setters.push(Box::new(FINGERPRINT));
    let mut message = Message::new();
    message.build(&setters).ok().map(|()| message.raw)
  }

  /// An error response to `request` with `code`, signed when `auth` is given.
  fn error(
    &mut self,
    request: &Message,
    code: ErrorCode,
    auth: Option<&Authenticated>,
  ) -> Option<Vec<u8>> {
    self.metrics.error_responses += 1;
    self.build(
      request.typ.method,
      CLASS_ERROR_RESPONSE,
      request.transaction_id,
      vec![Box::new(code)],
      auth.map(|a| (a.key.as_ref(), a.integrity)),
    )
  }

  fn signed_error(
    &mut self,
    tuple: FiveTuple,
    auth: &Authenticated,
    code: ErrorCode,
  ) {
    let response = self.error(&auth.request, code, Some(auth));
    self.send(tuple, response);
  }

  fn success(
    &mut self,
    tuple: FiveTuple,
    auth: &Authenticated,
    attrs: Vec<Box<dyn Setter + '_>>,
  ) {
    let response = self.build(
      auth.request.typ.method,
      CLASS_SUCCESS_RESPONSE,
      auth.request.transaction_id,
      attrs,
      Some((auth.key.as_ref(), auth.integrity)),
    );
    self.send(tuple, response);
  }

  fn allocate_success(
    &self,
    tuple: FiveTuple,
    tid: TransactionId,
    integrity: IntegrityAlgorithm,
    key: &SecretVec,
  ) -> Option<Vec<u8>> {
    let allocation = self.allocations.get(&tuple)?;
    let mut attrs: Vec<Box<dyn Setter + '_>> = Vec::with_capacity(5);
    for (family, slot) in [
      (AddressFamily::Ipv4, allocation.v4.as_ref()),
      (AddressFamily::Ipv6, allocation.v6.as_ref()),
    ] {
      if let Some(slot) = slot {
        if let Some(relayed) = slot.relayed {
          attrs.push(Box::new(RelayedAddress {
            ip: relayed.ip(),
            port: relayed.port(),
          }));
        } else if allocation.dual_stack
          && let Some(code) = slot.failed
        {
          let reason = ERROR_REASONS
            .get(&code)
            .cloned()
            .unwrap_or_else(|| b"Error".to_vec());
          attrs.push(Box::new(AddressErrorCode {
            family: family.wire(),
            code,
            reason,
          }));
        }
      }
    }
    attrs.push(Box::new(Lifetime(allocation.lifetime)));
    attrs.push(Box::new(XorMappedAddress {
      ip: tuple.client.ip(),
      port: tuple.client.port(),
    }));
    self.build(
      METHOD_ALLOCATE,
      CLASS_SUCCESS_RESPONSE,
      tid,
      attrs,
      Some((key.as_ref(), integrity)),
    )
  }

  fn send(&mut self, tuple: FiveTuple, data: Option<Vec<u8>>) {
    if let Some(data) = data {
      self.outputs.push_back(Output::ToClient { tuple, data });
    }
  }

  // --- Methods --------------------------------------------------------------------------

  /// The lifetime a request asks for, clamped (RFC 8656 sections 7.2 and 7.3), or zero.
  fn requested_lifetime(&self, request: &Message) -> Duration {
    let mut lifetime = Lifetime::default();
    if lifetime.get_from(request).is_err() {
      return self.config.default_lifetime;
    }
    if lifetime.0.is_zero() {
      return Duration::ZERO;
    }
    lifetime
      .0
      .min(self.config.max_lifetime)
      .max(self.config.default_lifetime)
  }

  fn allocate(&mut self, now: Instant, tuple: FiveTuple, auth: Authenticated) {
    if let Some(existing) = self.allocations.get(&tuple) {
      if existing.allocate_tid == auth.request.transaction_id {
        // A retransmission (RFC 8656 section 7.2): the same answer, or nothing yet
        // while the relay socket(s) are being opened.
        if existing.allocate_responded {
          let response = self.allocate_success(
            tuple,
            existing.allocate_tid,
            existing.integrity,
            &existing.key.clone(),
          );
          self.send(tuple, response);
        }
      } else {
        self.signed_error(tuple, &auth, CODE_ALLOC_MISMATCH);
      }
      return;
    }
    let mut req_transport = RequestedTransport::default();
    if req_transport.get_from(&auth.request).is_err() {
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }
    let relay_transport = if req_transport.protocol == PROTO_UDP {
      RelayTransport::Udp
    } else if req_transport.protocol == PROTO_TCP {
      if !self.tcp_relay_enabled {
        return self.signed_error(tuple, &auth, CODE_UNSUPPORTED_TRANS_PROTO);
      }
      // RFC 6062 §5.1: TCP allocations require a TCP (or TLS) control connection.
      if !tuple.is_stream() {
        return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
      }
      RelayTransport::Tcp
    } else {
      return self.signed_error(tuple, &auth, CODE_UNSUPPORTED_TRANS_PROTO);
    };

    let has_req_family = auth.request.contains(ATTR_REQUESTED_ADDRESS_FAMILY);
    let has_add_family = auth.request.contains(ATTR_ADDITIONAL_ADDRESS_FAMILY);
    if has_req_family && has_add_family {
      // RFC 8656 §7.2: REQUESTED-ADDRESS-FAMILY and ADDITIONAL-ADDRESS-FAMILY are mutually exclusive.
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }

    let (want_v4, want_v6, dual_stack) = if has_add_family {
      if relay_transport == RelayTransport::Tcp {
        return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
      }
      let mut add = AdditionalAddressFamily::default();
      if add.get_from(&auth.request).is_err() || add.0 != REQUESTED_FAMILY_IPV6
      {
        return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
      }
      (true, true, true)
    } else {
      match requested_family(&auth.request) {
        RequestedFamily::Absent => (true, false, false),
        RequestedFamily::Family(AddressFamily::Ipv4) => (true, false, false),
        RequestedFamily::Family(AddressFamily::Ipv6) => (false, true, false),
        RequestedFamily::Unknown => {
          return self.signed_error(
            tuple,
            &auth,
            CODE_ADDR_FAMILY_NOT_SUPPORTED,
          );
        }
        RequestedFamily::Malformed => {
          return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
        }
      }
    };

    let can_v4 = want_v4 && self.config.relay_ipv4;
    let can_v6 = want_v6 && self.config.relay_ipv6;
    if !can_v4 && !can_v6 {
      return self.signed_error(tuple, &auth, CODE_ADDR_FAMILY_NOT_SUPPORTED);
    }

    let total_full = self.config.total_quota > 0
      && self.allocations.len() >= self.config.total_quota as usize;
    let user_full = self.config.user_quota > 0
      && self.quota_use.get(&auth.quota_key).copied().unwrap_or(0)
        >= self.config.user_quota;
    if total_full || user_full {
      self.metrics.quota_refusals += 1;
      self
        .outputs
        .push_back(Output::Event(ServerEvent::QuotaReached {
          tuple,
          username: auth.username.clone(),
        }));
      return self.signed_error(tuple, &auth, CODE_ALLOC_QUOTA_REACHED);
    }

    let lifetime = self.requested_lifetime(&auth.request);
    // An Allocate asking for LIFETIME 0 gets the default (section 7.2: the minimum is the
    // default lifetime).
    let lifetime = if lifetime.is_zero() {
      self.config.default_lifetime
    } else {
      lifetime
    };

    let mut open_outputs = Vec::with_capacity(2);
    let v4 = if want_v4 {
      let relay = RelayId(self.next_relay);
      self.next_relay += 1;
      if can_v4 {
        self.relays.insert(relay, (tuple, AddressFamily::Ipv4));
        open_outputs.push((relay, AddressFamily::Ipv4));
        Some(RelaySlot::pending(relay))
      } else {
        Some(RelaySlot {
          relay,
          relayed: None,
          failed: Some(CODE_ADDR_FAMILY_NOT_SUPPORTED),
        })
      }
    } else {
      None
    };
    let v6 = if want_v6 {
      let relay = RelayId(self.next_relay);
      self.next_relay += 1;
      if can_v6 {
        self.relays.insert(relay, (tuple, AddressFamily::Ipv6));
        open_outputs.push((relay, AddressFamily::Ipv6));
        Some(RelaySlot::pending(relay))
      } else {
        Some(RelaySlot {
          relay,
          relayed: None,
          failed: Some(CODE_ADDR_FAMILY_NOT_SUPPORTED),
        })
      }
    } else {
      None
    };

    let bucket = (self.config.max_bps > 0)
      .then(|| ByteBucket::new(self.config.max_bps, now));
    *self.quota_use.entry(auth.quota_key.clone()).or_insert(0) += 1;
    self.allocations.insert(
      tuple,
      Allocation {
        transport: relay_transport,
        v4,
        v6,
        dual_stack,
        allocate_responded: false,
        username: auth.username,
        quota_key: auth.quota_key,
        allocate_tid: auth.request.transaction_id,
        integrity: auth.integrity,
        key: auth.key,
        lifetime,
        // Pending allocation timeout until driver calls relay_opened; reset then.
        expires: now + self.pending_allocation_timeout,
        permissions: HashMap::new(),
        channels: HashMap::new(),
        channel_of_peer: HashMap::new(),
        cached_channel: None,
        cached_permission: None,
        tcp_connections: HashMap::new(),
        to_peer: bucket,
        to_client: bucket,
      },
    );
    if self.next_sweep.is_none() {
      self.next_sweep = Some(now + SWEEP_INTERVAL);
    }
    for (relay, family) in open_outputs {
      let output = match relay_transport {
        RelayTransport::Udp => Output::OpenRelay {
          relay,
          family,
          tuple,
        },
        RelayTransport::Tcp => Output::OpenTcpRelay {
          relay,
          family,
          tuple,
        },
      };
      self.outputs.push_back(output);
    }
  }

  fn refresh(&mut self, now: Instant, tuple: FiveTuple, auth: Authenticated) {
    let Some(allocation) =
      self.allocations.get(&tuple).filter(|a| a.active(now))
    else {
      return self.signed_error(tuple, &auth, CODE_ALLOC_MISMATCH);
    };
    // RFC 8656 section 8.2: a family not held by the allocation is 443.
    let target_family = match requested_family(&auth.request) {
      RequestedFamily::Absent => None,
      RequestedFamily::Family(family)
        if allocation.has_active_family(family) =>
      {
        Some(family)
      }
      RequestedFamily::Malformed => {
        return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
      }
      _ => {
        return self.signed_error(tuple, &auth, CODE_PEER_ADDR_FAMILY_MISMATCH);
      }
    };
    let lifetime = self.requested_lifetime(&auth.request);
    if lifetime.is_zero() {
      if let Some(family) = target_family {
        let delete_whole = self.allocations.get(&tuple).is_some_and(|a| {
          let other = match family {
            AddressFamily::Ipv4 => AddressFamily::Ipv6,
            AddressFamily::Ipv6 => AddressFamily::Ipv4,
          };
          !a.has_active_family(other)
        });
        if delete_whole {
          self.delete_allocation(tuple, DeleteReason::Released);
        } else if let Some(allocation) = self.allocations.get_mut(&tuple) {
          let removed = match family {
            AddressFamily::Ipv4 => allocation.v4.take(),
            AddressFamily::Ipv6 => allocation.v6.take(),
          };
          if let Some(slot) = removed {
            self.relays.remove(&slot.relay);
            self
              .outputs
              .push_back(Output::CloseRelay { relay: slot.relay });
          }
        }
      } else {
        self.delete_allocation(tuple, DeleteReason::Released);
      }
    } else if let Some(allocation) = self.allocations.get_mut(&tuple) {
      allocation.lifetime = lifetime;
      allocation.expires = now + lifetime;
    }
    self.success(tuple, &auth, vec![Box::new(Lifetime(lifetime))]);
  }

  /// The XOR-PEER-ADDRESS attributes of `request`, in order; `None` when one does not
  /// decode.
  fn peers(request: &Message) -> Option<Vec<SocketAddr>> {
    request
      .attributes
      .0
      .iter()
      .filter(|a| a.typ == ATTR_XOR_PEER_ADDRESS)
      .map(|a| {
        let mut one = Message::new();
        one.transaction_id = request.transaction_id;
        one.add(a.typ, &a.value);
        let mut peer = PeerAddress::default();
        peer.get_from(&one).ok()?;
        Some(SocketAddr::new(peer.ip, peer.port))
      })
      .collect()
  }

  /// The answer to a peer an allocation may not use: 443 for a family not held by the
  /// allocation, 403 for a denied address.
  fn check_peer(
    &mut self,
    tuple: FiveTuple,
    has_v4: bool,
    has_v6: bool,
    peer: SocketAddr,
  ) -> Option<ErrorCode> {
    let family_ok = match AddressFamily::of(peer.ip()) {
      AddressFamily::Ipv4 => has_v4,
      AddressFamily::Ipv6 => has_v6,
    };
    if !family_ok {
      return Some(CODE_PEER_ADDR_FAMILY_MISMATCH);
    }
    if !self.config.peer_policy.is_allowed(peer.ip()) {
      self.metrics.peers_denied += 1;
      self
        .outputs
        .push_back(Output::Event(ServerEvent::PeerDenied { tuple, peer }));
      return Some(CODE_FORBIDDEN);
    }
    None
  }

  fn create_permission(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    auth: Authenticated,
  ) {
    let Some((has_v4, has_v6)) = self
      .allocations
      .get(&tuple)
      .filter(|a| a.active(now))
      .map(|a| {
        (
          a.has_active_family(AddressFamily::Ipv4),
          a.has_active_family(AddressFamily::Ipv6),
        )
      })
    else {
      return self.signed_error(tuple, &auth, CODE_ALLOC_MISMATCH);
    };
    let peers = match Self::peers(&auth.request) {
      Some(peers) if !peers.is_empty() => peers,
      _ => return self.signed_error(tuple, &auth, CODE_BAD_REQUEST),
    };
    for peer in &peers {
      if let Some(code) = self.check_peer(tuple, has_v4, has_v6, *peer) {
        return self.signed_error(tuple, &auth, code);
      }
    }
    let lifetime = self.config.permission_lifetime;
    let max = self.config.max_permissions;
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      return;
    };
    allocation.permissions.retain(|_, e| *e > now);
    let new = peers
      .iter()
      .map(SocketAddr::ip)
      .filter(|ip| !allocation.permissions.contains_key(ip))
      .collect::<std::collections::HashSet<_>>()
      .len();
    if allocation.permissions.len() + new > max {
      return self.signed_error(tuple, &auth, CODE_INSUFFICIENT_CAPACITY);
    }
    for peer in &peers {
      let exp = now + lifetime;
      allocation.permissions.insert(peer.ip(), exp);
      allocation.cached_permission = Some((peer.ip(), exp));
    }
    self.success(tuple, &auth, vec![]);
  }

  fn channel_bind(
    &mut self,
    now: Instant,
    tuple: FiveTuple,
    auth: Authenticated,
  ) {
    let Some((has_v4, has_v6, transport)) = self
      .allocations
      .get(&tuple)
      .filter(|a| a.active(now))
      .map(|a| {
        (
          a.has_active_family(AddressFamily::Ipv4),
          a.has_active_family(AddressFamily::Ipv6),
          a.transport,
        )
      })
    else {
      return self.signed_error(tuple, &auth, CODE_ALLOC_MISMATCH);
    };
    if transport != RelayTransport::Udp {
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }
    let mut number = ChannelNumber::default();
    let mut peer = PeerAddress::default();
    if number.get_from(&auth.request).is_err()
      || !number.valid()
      || peer.get_from(&auth.request).is_err()
    {
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }
    let peer = SocketAddr::new(peer.ip, peer.port);
    if let Some(code) = self.check_peer(tuple, has_v4, has_v6, peer) {
      return self.signed_error(tuple, &auth, code);
    }
    if self.config.own_addresses.contains(&peer) {
      self.metrics.peers_denied += 1;
      self
        .outputs
        .push_back(Output::Event(ServerEvent::PeerDenied { tuple, peer }));
      return self.signed_error(tuple, &auth, CODE_FORBIDDEN);
    }
    let (channel_lifetime, permission_lifetime) = (
      self.config.channel_lifetime,
      self.config.permission_lifetime,
    );
    let max = self.config.max_permissions;
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      return;
    };
    // RFC 8656 section 11.2: the channel is unbound or bound to this peer, and the peer
    // is unbound or bound to this channel.
    let channel_peer = allocation.channel(now, number.0);
    let peer_channel = allocation.channel_for(now, peer);
    if channel_peer.is_some_and(|p| p != peer)
      || peer_channel.is_some_and(|n| n != number.0)
    {
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }
    if !allocation.permitted(now, peer.ip()) {
      allocation.permissions.retain(|_, e| *e > now);
      if allocation.permissions.len() >= max {
        return self.signed_error(tuple, &auth, CODE_INSUFFICIENT_CAPACITY);
      }
    }
    let ch_exp = now + channel_lifetime;
    let perm_exp = now + permission_lifetime;
    allocation.channels.insert(
      number.0,
      Channel {
        peer,
        expires: ch_exp,
      },
    );
    allocation.channel_of_peer.insert(peer, number.0);
    allocation.permissions.insert(peer.ip(), perm_exp);
    allocation.cached_channel = Some((number.0, peer, ch_exp));
    allocation.cached_permission = Some((peer.ip(), perm_exp));
    self.success(tuple, &auth, vec![]);
  }

  /// RFC 6062 §5.2: `Connect` request on an active TCP allocation.
  fn connect(&mut self, now: Instant, tuple: FiveTuple, auth: Authenticated) {
    let Some((has_v4, has_v6, transport, relay_v4, relay_v6, existing_count)) =
      self
        .allocations
        .get(&tuple)
        .filter(|a| a.active(now))
        .map(|a| {
          (
            a.has_active_family(AddressFamily::Ipv4),
            a.has_active_family(AddressFamily::Ipv6),
            a.transport,
            a.active_relay_for(AddressFamily::Ipv4),
            a.active_relay_for(AddressFamily::Ipv6),
            a.tcp_connections.len(),
          )
        })
    else {
      return self.signed_error(tuple, &auth, CODE_ALLOC_MISMATCH);
    };
    if transport != RelayTransport::Tcp {
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }
    let mut peer = PeerAddress::default();
    if peer.get_from(&auth.request).is_err() {
      return self.signed_error(tuple, &auth, CODE_BAD_REQUEST);
    }
    let peer = SocketAddr::new(peer.ip, peer.port);
    if let Some(code) = self.check_peer(tuple, has_v4, has_v6, peer) {
      return self.signed_error(tuple, &auth, code);
    }
    if self.config.own_addresses.contains(&peer) {
      self.metrics.peers_denied += 1;
      self
        .outputs
        .push_back(Output::Event(ServerEvent::PeerDenied { tuple, peer }));
      return self.signed_error(tuple, &auth, CODE_FORBIDDEN);
    }
    let already_exists = self
      .allocations
      .get(&tuple)
      .is_some_and(|a| a.tcp_connections.values().any(|c| c.peer == peer));
    if already_exists {
      return self.signed_error(tuple, &auth, CODE_CONN_ALREADY_EXISTS);
    }
    if existing_count >= self.max_tcp_per_allocation
      || self.tcp_conn_index.len() >= self.max_tcp_total
    {
      return self.signed_error(tuple, &auth, CODE_INSUFFICIENT_CAPACITY);
    }
    let Some(relay) = (match AddressFamily::of(peer.ip()) {
      AddressFamily::Ipv4 => relay_v4,
      AddressFamily::Ipv6 => relay_v6,
    }) else {
      return self.signed_error(tuple, &auth, CODE_PEER_ADDR_FAMILY_MISMATCH);
    };
    let cid = self.alloc_tcp_conn_id();
    let Some(allocation) = self.allocations.get_mut(&tuple) else {
      return;
    };
    allocation.tcp_connections.insert(
      cid,
      TcpPeerConnection {
        peer,
        relay,
        state: TcpConnState::Connecting {
          tid: auth.request.transaction_id,
          integrity: auth.integrity,
          expires: now + TCP_CONNECT_TIMEOUT,
        },
        key: Some(auth.key),
      },
    );
    self.tcp_conn_index.insert(cid, tuple);
    self.outputs.push_back(Output::ConnectPeer {
      relay,
      connection_id: cid,
      peer,
      tuple,
    });
  }

  /// RFC 6062 §5.4: `ConnectionBind` on a new TCP client data connection.
  fn connection_bind(
    &mut self,
    now: Instant,
    data_tuple: FiveTuple,
    auth: Authenticated,
  ) {
    if !data_tuple.is_stream() {
      return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST);
    }
    let mut cid = ConnectionId::default();
    if cid.get_from(&auth.request).is_err() {
      return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST);
    }
    let Some(&control_tuple) = self.tcp_conn_index.get(&cid.0) else {
      return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST);
    };
    let Some(allocation) = self.allocations.get_mut(&control_tuple) else {
      return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST);
    };
    if !allocation.active(now) || allocation.username != auth.username {
      return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST);
    }
    let Some(conn) = allocation.tcp_connections.get_mut(&cid.0) else {
      return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST);
    };
    match conn.state {
      TcpConnState::AwaitingBind { expires } if expires > now => {
        conn.state = TcpConnState::Bound;
      }
      _ => return self.signed_error(data_tuple, &auth, CODE_BAD_REQUEST),
    }
    let relay = conn.relay;
    let peer = conn.peer;
    self.metrics.tcp_connections_created += 1;
    self.success(data_tuple, &auth, vec![]);
    self.outputs.push_back(Output::BindDataConnection {
      data_tuple,
      control_tuple,
      relay,
      connection_id: cid.0,
      peer,
    });
  }

  fn delete_allocation(&mut self, tuple: FiveTuple, reason: DeleteReason) {
    let Some(allocation) = self.allocations.remove(&tuple) else {
      return;
    };
    let mut relays_to_close = Vec::with_capacity(2);
    if let Some(slot) = &allocation.v4 {
      self.relays.remove(&slot.relay);
      if slot.failed.is_none() {
        relays_to_close.push(slot.relay);
      }
    }
    if let Some(slot) = &allocation.v6 {
      self.relays.remove(&slot.relay);
      if slot.failed.is_none() {
        relays_to_close.push(slot.relay);
      }
    }
    for (cid, conn) in allocation.tcp_connections {
      self.tcp_conn_index.remove(&cid);
      self.outputs.push_back(Output::ClosePeerConnection {
        relay: conn.relay,
        connection_id: cid,
      });
    }
    if let Some(count) = self.quota_use.get_mut(&allocation.quota_key) {
      *count = count.saturating_sub(1);
      if *count == 0 {
        self.quota_use.remove(&allocation.quota_key);
      }
    }
    if allocation.allocate_responded {
      self.metrics.allocations_deleted += 1;
    }
    if self.allocations.is_empty() {
      self.next_sweep = None;
    }
    let primary_relay = relays_to_close
      .first()
      .copied()
      .or_else(|| allocation.v4.as_ref().map(|s| s.relay))
      .or_else(|| allocation.v6.as_ref().map(|s| s.relay))
      .unwrap_or(RelayId(0));
    for relay in relays_to_close {
      self.outputs.push_back(Output::CloseRelay { relay });
    }
    self
      .outputs
      .push_back(Output::Event(ServerEvent::AllocationDeleted {
        tuple,
        relay: primary_relay,
        reason,
      }));
  }
}

/// What REQUESTED-ADDRESS-FAMILY says.
enum RequestedFamily {
  Absent,
  Family(AddressFamily),
  /// A value other than IPv4 and IPv6: a family the server does not support (440).
  Unknown,
  /// Not four bytes.
  Malformed,
}

fn requested_family(request: &Message) -> RequestedFamily {
  let Ok(value) = request.get(ATTR_REQUESTED_ADDRESS_FAMILY) else {
    return RequestedFamily::Absent;
  };
  if value.len() != 4 {
    return RequestedFamily::Malformed;
  }
  match value[0] {
    v if v == REQUESTED_FAMILY_IPV4.0 => {
      RequestedFamily::Family(AddressFamily::Ipv4)
    }
    v if v == REQUESTED_FAMILY_IPV6.0 => {
      RequestedFamily::Family(AddressFamily::Ipv6)
    }
    _ => RequestedFamily::Unknown,
  }
}

fn integrity_setter<'a>(
  algorithm: IntegrityAlgorithm,
  key: &[u8],
  provider: &'a dyn RTCCryptoProvider,
) -> Box<dyn Setter + 'a> {
  let crypto = provider.crypto();
  match algorithm {
    IntegrityAlgorithm::Sha1 => Box::new(
      MessageIntegrity::new_raw_integrity_with_provider(key.to_vec(), crypto),
    ),
    IntegrityAlgorithm::Sha256 => {
      Box::new(MessageIntegritySha256::new_raw(key.to_vec(), crypto))
    }
    other => unreachable!("unsupported STUN integrity algorithm: {other:?}"),
  }
}

fn encode_channel_data_into(
  number: u16,
  data: &[u8],
  padded: bool,
  out: &mut Vec<u8>,
) -> bool {
  let Ok(length) = u16::try_from(data.len()) else {
    return false;
  };
  let pad = if padded {
    (4 - (data.len() % 4)) % 4
  } else {
    0
  };
  out.reserve(4 + data.len() + pad);
  out.extend_from_slice(&number.to_be_bytes());
  out.extend_from_slice(&length.to_be_bytes());
  out.extend_from_slice(data);
  if pad > 0 {
    const ZEROS: [u8; 3] = [0; 3];
    out.extend_from_slice(&ZEROS[..pad]);
  }
  true
}

fn socket_addr_bytes_stack(addr: SocketAddr) -> ([u8; 18], usize) {
  let mut out = [0u8; 18];
  let ip_len = match addr.ip() {
    IpAddr::V4(v4) => {
      out[..4].copy_from_slice(&v4.octets());
      4
    }
    IpAddr::V6(v6) => {
      out[..16].copy_from_slice(&v6.octets());
      16
    }
  };
  out[ip_len..ip_len + 2].copy_from_slice(&addr.port().to_be_bytes());
  (out, ip_len + 2)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
  if !s.len().is_multiple_of(2) {
    return None;
  }
  (0..s.len())
    .step_by(2)
    .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
    .collect()
}
