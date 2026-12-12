//! TURN over TCP and over TLS built into the engine (RFC 8656 section 3.1; `turns:` and
//! `turn:...?transport=tcp` servers of the configuration), through the stream interface.
//!
//! For each such server the engine asks its driver to resolve the name
//! ([`StreamCommand::Resolve`](shared::stream::StreamCommand::Resolve)) unless it is an
//! address, orders the addresses by Happy Eyeballs (RFC 8305) and connects to them staggered
//! by the Connection Attempt Delay, keeping the first that connects. Over TLS (rustls,
//! sans-I/O, ALPN `stun.turn`) it verifies the server with the roots or verifier the
//! application gave. It then runs the TURN client over the connection (TURN's own framing,
//! RFC 8656 section 12.5), allocates, announces the relayed candidate with its
//! `relayProtocol` (`tcp` or `tls`), creates permissions as the agent sends, and relays the
//! agent's datagrams both ways. The relayed transport itself is UDP (RFC 8656).
//!
//! A `turns:...?transport=udp` server is reached over DTLS (RFC 7350): a client-role
//! `rtci-dtls` association from a UDP host candidate's base, on the application's socket. Its
//! records leave through `poll_write` and are taken out of `handle_read` before ICE sees them
//! (by the server's address on that base); the server's certificate is checked against the
//! URI's host with the same roots or verifier as TLS. The TURN client runs over it with UDP's
//! retransmissions (RFC 7350 section 4), and the relayed candidate's `relayProtocol` is
//! `dtls`.
//!
//! A plain `turn:` server over UDP (`turn:...?transport=udp`, the default transport) is run
//! the same way on the application's socket unless the application gathers its relayed
//! candidates itself (`SettingEngineBuilder::with_relay_gathering`): from each transport's
//! first UDP host candidate's base of the server's family, the engine sends the Allocate
//! through `poll_write` and takes the server's answers out of `handle_read` (by the
//! transactions it has open, and Data indications and ChannelData on its allocation). The
//! server's addresses race as RFC 8656 section 3.9 says for UDP: an unauthenticated Allocate
//! to each, staggered by the Connection Attempt Delay; the first answered keeps going, a later
//! 401 is dropped, and an allocation a later answer made is deleted with a Refresh of LIFETIME
//! 0. Permissions, channel bindings, refreshes and the 401 / 438 paths are the TURN client's
//! (`rtci_turn::client`); the relayed candidate's `relayProtocol` is `udp`.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::BytesMut;
use ice::url::ProtoType;
use ice::url::SchemeType;
use ice::url::Url;
use log::debug;
use sansio::Protocol;
use shared::TaggedBytesMut;
use shared::TransportContext;
use shared::TransportProtocol;
use shared::stream::Framing;
use shared::stream::StreamId;
use shared::stream::StreamLayer;
use shared::stream::happy_eyeballs::AddressRank;
use shared::stream::happy_eyeballs::CONNECTION_ATTEMPT_DELAY;
use shared::stream::happy_eyeballs::HappyEyeballs;
use shared::stream::happy_eyeballs::sort_addresses_ranked;

use super::RTCPeerConnection;
use super::streams::TURN;
use super::streams::tcp_context;
use super::turn_tls::TlsLayer;
use super::turn_tls::TurnTlsConfig;
use crate::peer_connection::handler::transport_set::TransportId;
use crate::peer_connection::servers_in_force::ServersInForce;
use crate::peer_connection::servers_in_force::same_url;
use crate::peer_connection::state::RTCIceGatheringState;
use crate::peer_connection::transport::ice::candidate::RTCIceServerTransportProtocol;

mod tcp_relay;

/// ALTERNATE-SERVER redirects followed per resolution.
const MAX_REDIRECTS: u8 = 3;

/// How long an Allocate that lost a UDP race (RFC 8656 section 3.9) is waited on past its
/// client's next timer, for an answer that would leave an allocation to delete.
const LOSER_GRACE: Duration = Duration::from_secs(40);

/// Datagrams held per peer address while their permission is being created.
const MAX_HELD_PER_PEER: usize = 32;

/// RFC 8656 section 3.7: "the application MUST assume a Path MTU (PMTU) of 1280 bytes". A Send
/// indication to an IPv6 peer adds 56 bytes (header, XOR-PEER-ADDRESS, DATA, FINGERPRINT) and
/// UDP / IPv6 48 more: 1176 bytes of payload fit, fewer than the engine's DTLS records (1200)
/// and SRTP packets (1216) take; as ChannelData (4 bytes) they fit. So once the relayed pair is
/// selected, data waits for the channel (at most this many datagrams per link) instead of
/// going as Send indications; checks still go at once.
const MAX_HELD_FOR_CHANNEL: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkState {
  /// Not started.
  Pending,
  /// The driver is looking up the server's NAPTR or SRV records (RFC 5928 section 3).
  Discovering(u64),
  /// The driver is resolving the host name.
  Resolving(u64),
  /// Connection attempts are racing.
  Connecting,
  /// Connected; the TURN client runs on it.
  Open(StreamId),
  /// The DTLS association is up (`TurnLink::dtls`); the TURN client runs on it.
  OpenDtls,
  /// Over UDP: an address answered first (`TurnLink::client` runs from `link_local` to
  /// `server` on the application's socket).
  OpenUdp,
  /// Given up: no address connected, TLS failed, the allocation failed or the connection
  /// ended.
  Failed,
  /// Closed once ICE had completed without its relayed candidate (RFC 6544 section 11.2);
  /// a new ICE generation allocates again.
  Released,
}

/// What carries a link's TURN messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carrier {
  /// TCP (`turn:...?transport=tcp`).
  Tcp,
  /// TLS over TCP (`turns:`).
  Tls,
  /// DTLS over the application's UDP socket (`turns:...?transport=udp`, RFC 7350).
  Dtls,
  /// Plain UDP on the application's socket (`turn:`, `turn:...?transport=udp`).
  Udp,
}

/// An unauthenticated Allocate racing to one address of a `turn:` server over UDP (RFC 8656
/// section 3.9), from a UDP base of the transport.
pub(crate) struct UdpAttempt {
  /// The link's URL (`TurnLink::url_string`).
  url: String,
  remote: SocketAddr,
  base: SocketAddr,
  client: turn::client::Client,
  /// Its Allocate has gone out. Not yet while the engine is deleting an allocation of the
  /// same 5-tuple (`EngineTurn::five_tuple_in_release`): the request waits for that release
  /// to end.
  sent: bool,
}

/// Who gathers relayed candidates from `turn:` servers over UDP. See
/// `SettingEngineBuilder::with_relay_gathering`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RelayGathering {
  /// The engine, on the application's UDP socket, for each transport and each `turn:` server
  /// over UDP of the configuration (as browsers do). A server for which the application adds
  /// a relayed candidate itself is left to it.
  #[default]
  Engine,
  /// The application: the engine sends nothing to a `turn:` server over UDP.
  ///
  /// The application runs the TURN client and adds the relayed candidate
  /// (`add_local_candidate`, with `url` set to the server). The engine then treats the
  /// relayed address as a local address of its own, and the application carries datagrams
  /// between it and the allocation, as the engine does for an allocation it runs itself:
  ///
  /// - **In**: a datagram the allocation relayed (the payload of a Data indication or of
  ///   ChannelData) goes to `handle_read` with `local_addr` = the relayed address (the relay
  ///   candidate's address, the XOR-RELAYED-ADDRESS of the Allocate response) and
  ///   `peer_addr` = the peer (XOR-PEER-ADDRESS, or the channel's peer). Not the address of
  ///   the socket that talks to the TURN server: the ICE agent matches `local_addr` exactly
  ///   against its local candidates (RFC 8445 section 7.3.1.4), and a datagram on any other
  ///   address is discarded ("Discarded message, not a valid local candidate").
  /// - **Out**: a datagram from `poll_write` whose `transport.local_addr` is the relayed
  ///   address leaves through the allocation (a Send indication, or ChannelData on a bound
  ///   channel, to `transport.peer_addr`; RFC 8656 sections 11 and 12), not from a socket.
  ///
  /// ```text
  /// // in: what the TURN client unwrapped
  /// pc.handle_read(TaggedBytesMut { now, message: payload, transport: TransportContext {
  ///     local_addr: relayed_addr,  // the relay candidate's address
  ///     peer_addr: peer,           // XOR-PEER-ADDRESS / the channel's peer
  ///     transport_protocol: TransportProtocol::UDP, ecn: None } })?;
  /// // out
  /// while let Some(msg) = pc.poll_write() {
  ///     if msg.transport.local_addr == relayed_addr {
  ///         turn.send_to(&msg.message, msg.transport.peer_addr)?;  // Send / ChannelData
  ///     } else {
  ///         socket_for(msg.transport.local_addr).send_to(&msg.message, msg.transport.peer_addr)?;
  ///     }
  /// }
  /// ```
  Application,
}

/// An allocation over UDP the engine is letting go, or an Allocate still under way when it
/// stopped needing it: its client runs on until the transaction is done (RFC 8656 sections 8.1
/// and 8.3 with RFC 8489 section 6.2.1: the Refresh of LIFETIME 0 is retransmitted, a 438 answered with
/// the new nonce), after `close()` too.
pub(crate) struct UdpRelease {
  url: String,
  base: SocketAddr,
  server: SocketAddr,
  client: turn::client::Client,
  /// The allocation being deleted; `None` while an Allocate is under way.
  relay: Option<SocketAddr>,
  /// The Allocate under way carries the credential (its success is an allocation, which is
  /// deleted at once); otherwise it is the first, unauthenticated one: a 401 to it ends it,
  /// and the request it asks for is not sent.
  signed: bool,
  done: bool,
}

/// A DTLS association to one address of a `turns:...?transport=udp` server, from a UDP base.
pub(crate) struct DtlsAttempt {
  remote: SocketAddr,
  base: SocketAddr,
  endpoint: dtls::endpoint::Endpoint,
}

impl DtlsAttempt {
  /// Moves the association's records onto the application's socket (`poll_write`).
  fn flush(&mut self, out: &mut std::collections::VecDeque<TaggedBytesMut>) {
    while let Some(t) = self.endpoint.poll_transmit() {
      out.push_back(t);
    }
  }
}

pub(crate) struct TurnLink {
  /// The transport the relayed candidate is gathered for: each transport allocates on its
  /// own (RFC 9429 section 5.2.1).
  transport: TransportId,
  url: Url,
  carrier: Carrier,
  /// Over DTLS: the handshakes racing, one per server address.
  dtls_attempts: Vec<DtlsAttempt>,
  /// Over DTLS: the association that won.
  dtls: Option<DtlsAttempt>,
  /// Over UDP: the Allocates racing, one per server address.
  udp_attempts: Vec<UdpAttempt>,
  /// A TCP allocation (RFC 6062): relayed TCP candidates, peers on data connections.
  relay_tcp: bool,
  /// Its peers' data connections.
  data: Vec<tcp_relay::DataConn>,
  /// The peer addresses it has created a permission for.
  permitted: BTreeSet<IpAddr>,
  state: LinkState,
  race: Option<HappyEyeballs>,
  attempts: Vec<StreamId>,
  client: Option<turn::client::Client>,
  server: Option<SocketAddr>,
  link_local: Option<SocketAddr>,
  relay: Option<SocketAddr>,
  /// The other relayed address of a dual allocation (ADDITIONAL-ADDRESS-FAMILY, RFC 8656
  /// section 7.1): the IPv6 one beside `relay`, when the server gave both.
  relay_more: Vec<SocketAddr>,
  /// The ICE generation (local ufrag) the relayed candidate was last announced for.
  announced_ufrag: Option<String>,
  /// The name's query, while its per-family answers may still come.
  query: Option<u64>,
  /// The NAPTR / SRV discovery of a server whose URI gives no port.
  discovery: Option<crate::peer_connection::dns_discovery::Discovery>,
  held: BTreeMap<IpAddr, Vec<(SocketAddr, Vec<u8>)>>,
  /// The ICE generation (local ufrag) the link last started for: a failed or released link
  /// starts over, from the resolution, for a new one (RFC 5928 section 3).
  generation: Option<String>,
  /// ALTERNATE-SERVER redirects followed in this resolution (RFC 8489 section 10: at most
  /// a few, against loops).
  redirects: u8,
  /// The servers this resolution's Allocate went to, against a redirection back to one of
  /// them (RFC 8489 section 10).
  redirect_guard: stun::alternate::RedirectGuard,
  /// Data (not checks) for a peer whose channel is being bound, after ICE selected the pair
  /// through this relay: it goes as ChannelData once the channel is bound, so that it fits a
  /// 1280-byte path MTU (RFC 8656 section 3.7, [`MAX_HELD_FOR_CHANNEL`]).
  channel_held: Vec<(SocketAddr, Vec<u8>)>,
  /// A `turn:` link over UDP made for one more UDP base of its transport (RFC 8828 section
  /// 5.2, Mode 1: every interface reaches the TURN server): it allocates only from a base no
  /// other link to the server uses, and fails when there is none.
  extra_base: bool,
  /// The ALTERNATE-DOMAIN of the (authenticated) 300 this link followed: the name the
  /// alternate server's certificate is checked against over TLS or DTLS (RFC 8489 section
  /// 10). `None`: the URI's host.
  alternate_domain: Option<String>,
  /// A link whose server left the list a new ICE generation took (new credentials, say)
  /// while its relayed candidate carried the data: kept, refreshed and relaying, until the
  /// agent no longer uses that path (RFC 8445 section 9: "during the restart, data can
  /// continue to be sent using existing data sessions"; section 5.1.1.4), then released.
  retiring: bool,
  /// The ICE generation (local ufrag) whose start retired the link: a rollback of that
  /// generation's local offer brings the link back (RFC 9429 section 5.7).
  retired_for: Option<String>,
  /// The ICE generation a link was made for when it replaced a link kept retiring (a new
  /// DTLS association): a rollback of that generation's local offer drops it.
  created_for: Option<String>,
  /// Retired by the answer that set up a new DTLS association (`apply_ice_restart`: the
  /// restart is committed as it is applied, "once the answerer has performed
  /// setLocalDescription with its answer, this cannot be rolled back", RFC 9429 section
  /// 5.7). Its 5-tuple is held while its relayed candidate carries the data and the
  /// application's gathering for the new generation may still give a base for the new
  /// association ([`RTCPeerConnection::five_tuple_kept_for_data`]), as the offerer's is
  /// held for a possible rollback while its offer is unanswered.
  retired_at_answer: bool,
}

impl TurnLink {
  fn new(
    transport: TransportId,
    url: Url,
    carrier: Carrier,
    relay_tcp: bool,
  ) -> Self {
    Self {
      transport,
      url,
      carrier,
      dtls_attempts: vec![],
      dtls: None,
      udp_attempts: vec![],
      relay_tcp,
      data: vec![],
      permitted: BTreeSet::new(),
      state: LinkState::Pending,
      race: None,
      attempts: vec![],
      client: None,
      server: None,
      link_local: None,
      relay: None,
      relay_more: vec![],
      announced_ufrag: None,
      query: None,
      discovery: None,
      held: BTreeMap::new(),
      generation: None,
      redirects: 0,
      redirect_guard: stun::alternate::RedirectGuard::new(),
      extra_base: false,
      channel_held: vec![],
      alternate_domain: None,
      retiring: false,
      retired_for: None,
      created_for: None,
      retired_at_answer: false,
    }
  }

  /// A link not started yet, to `url` over `carrier` for `transport`.
  fn pending(
    transport: TransportId,
    url: Url,
    carrier: Carrier,
    relay_tcp: bool,
  ) -> Self {
    Self::new(transport, url, carrier, relay_tcp)
  }

  /// The relayed addresses of the allocation: `relay`, and the second of a dual one.
  fn relays(&self) -> impl Iterator<Item = SocketAddr> + '_ {
    self
      .relay
      .into_iter()
      .chain(self.relay_more.iter().copied())
  }

  /// Whether `addr` is a relayed address of the allocation.
  fn is_relay(&self, addr: SocketAddr) -> bool {
    self.relays().any(|r| r == addr)
  }

  fn settled(&self) -> bool {
    matches!(self.state, LinkState::Failed | LinkState::Released)
      || self.relay.is_some()
  }

  /// The name the server's certificate is checked against (RFC 8489 sections 6.2.3 and
  /// 10): the ALTERNATE-DOMAIN of a redirect when there was one, else the URI's host.
  fn certificate_name(&self) -> &str {
    self.alternate_domain.as_deref().unwrap_or(&self.url.host)
  }

  fn url_string(&self) -> String {
    let (scheme, transport) = match self.carrier {
      Carrier::Tcp => ("turn", "tcp"),
      Carrier::Tls => ("turns", "tcp"),
      Carrier::Dtls => ("turns", "udp"),
      Carrier::Udp => ("turn", "udp"),
    };
    format!(
      "{scheme}:{}:{}?transport={transport}",
      host_for_url(&self.url.host),
      self.url.port
    )
  }

  fn protocol(&self) -> RTCIceServerTransportProtocol {
    match self.carrier {
      Carrier::Tcp => RTCIceServerTransportProtocol::Tcp,
      Carrier::Tls => RTCIceServerTransportProtocol::Tls,
      Carrier::Dtls => RTCIceServerTransportProtocol::Dtls,
      Carrier::Udp => RTCIceServerTransportProtocol::Udp,
    }
  }

  /// Whether the link runs on the application's UDP socket (DTLS or plain UDP).
  fn on_datagrams(&self) -> bool {
    matches!(self.carrier, Carrier::Dtls | Carrier::Udp)
  }

  fn tls(&self) -> bool {
    self.carrier == Carrier::Tls
  }

  /// The DTLS association (racing or won) to `remote` from `base`.
  fn dtls_to(
    &mut self,
    base: SocketAddr,
    remote: SocketAddr,
  ) -> Option<&mut DtlsAttempt> {
    self
      .dtls
      .iter_mut()
      .chain(self.dtls_attempts.iter_mut())
      .find(|a| a.base == base && a.remote == remote)
  }
}

/// Whether the URL an application gave a relayed candidate names `server` (scheme, host and
/// port; `turn:host` without a port is 3478).
/// The `turn:` / `turns:` URLs of `urls`: `turns:` over UDP is DTLS (RFC 7350 section 4);
/// `turn:` over UDP runs unless the application gathers its relayed candidates itself
/// (`relay_gathering`).
fn turn_servers(urls: &[Url]) -> Vec<Url> {
  urls
    .iter()
    .filter(|u| matches!(u.scheme, SchemeType::Turn | SchemeType::Turns))
    .cloned()
    .collect()
}

fn same_server(url: &str, server: &Url) -> bool {
  Url::parse_url(url).is_ok_and(|u| {
    u.scheme == server.scheme
      && u.proto == server.proto
      && u.host.eq_ignore_ascii_case(&server.host)
      && u.port == server.port
  })
}

fn host_for_url(host: &str) -> String {
  if host.contains(':') {
    format!("[{host}]")
  } else {
    host.to_owned()
  }
}

/// The engine's TURN-over-stream links.
pub(crate) struct EngineTurn {
  /// The servers each transport allocates on: `turn:...?transport=tcp` and `turns:` URLs
  /// (`turns:...?transport=udp` over DTLS), and `turn:` over UDP; as each ICE generation of
  /// each transport took them (`RTCPeerConnection::set_configuration` gives the next
  /// generations a new list).
  servers: ServersInForce,
  /// The bases of the UDP host candidates of each transport: where a DTLS link starts.
  udp_bases: Vec<(TransportId, SocketAddr)>,
  /// Relayed UDP addresses of allocations that were lost (`turn_allocation_lost`): the
  /// agent may still write from their candidate (the selected pair until the restart selects
  /// another); those writes go nowhere rather than out of the application's socket from an
  /// address that is not its own. An allocation that gets such an address again takes it
  /// back.
  dead_relays: BTreeSet<SocketAddr>,
  /// The transports whose links were made (once each, failed ones are not made again).
  made_for: BTreeSet<TransportId>,
  links: Vec<TurnLink>,
  pub(crate) enabled: bool,
  tls: TurnTlsConfig,
  tls_config: Option<std::sync::Arc<rustls::ClientConfig>>,
  /// Relayed TCP candidates from a TCP allocation beside the UDP one, for each server over
  /// TCP or TLS (RFC 6544 section 5.5).
  pub(crate) tcp_relay: bool,
  /// The addresses of the remote TCP candidates signalled per transport (for the
  /// permissions of the TCP allocations).
  remote_tcp_ips: Vec<(TransportId, IpAddr)>,
  /// Server addresses not to be used before an instant: an Allocate answered 486 or 508
  /// (one minute) or 437 (two minutes), RFC 8656 section 7.4 with RFC 5928 section 3 ("MUST
  /// NOT be used for the specified duration, even if returned by a subsequent resolution").
  held_back: Vec<(SocketAddr, Instant)>,
  /// Who gathers from `turn:` servers over UDP.
  pub(crate) relay_gathering: RelayGathering,
  /// Allocates that lost a UDP race (RFC 8656 section 3.9), kept until their answer: a 401
  /// drops them, a success has the allocation deleted.
  udp_losers: Vec<UdpAttempt>,
  /// The relayed candidates the application added itself over UDP: the transport and the
  /// `url` it gave (`None`: any server).
  application_relays: Vec<(TransportId, Option<String>)>,
  /// Allocations being let go and Allocates nobody needs any more (`UdpRelease`).
  releases: Vec<UdpRelease>,
  /// 5-tuples an Allocate was refused with 437 on (RFC 8656 section 7.4): (base, server,
  /// until). A link does not allocate from such a base to that server again for two
  /// minutes.
  mismatched: Vec<(SocketAddr, SocketAddr, Instant)>,
  /// 5-tuples whose release ended: (base, server, the instant a new Allocate may leave from
  /// it: the end plus `SettingEngine::turn_reallocation_delay`).
  freed: Vec<(SocketAddr, SocketAddr, Instant)>,
  /// Servers an Allocate was refused by in a way RFC 8656 section 7.4 (and 7.3) says not to
  /// retry "until it believes the problem has been fixed": no link allocates on them again,
  /// in any later ICE generation, from any new client ([`TurnRefusal`]).
  refused: Vec<TurnRefusal>,
  /// The credentials servers accepted an allocation with (realm, nonce, password
  /// algorithm, per server address and login): RFC 8489 section 9.2.3.2, "The client
  /// SHOULD cache the username, password, realm, and nonce for subsequent communications
  /// with the server". A later allocation to the same server with the same login starts
  /// with them (`seed_turn_client`), one round trip less than the first request's 401.
  accepted_credentials: Vec<turn::client::CachedCredential>,
}

/// A server the engine does not ask for an allocation again (RFC 8656 sections 7.3 and 7.4).
/// A refusal of the credentials (401 after they were sent, 441) lasts while the configuration
/// gives that server the same user name and password (RFC 8489 section 9.2.5: no retry
/// "without changing the username, realm, or password"); the others (400, 403, 440, 442, an
/// allocation of a family that was not asked for) last until the application sets a
/// configuration again (`set_servers`), which is its way of saying the problem is fixed.
struct TurnRefusal {
  server: SocketAddr,
  username: String,
  password: String,
  of_credentials: bool,
}

/// Most credentials `EngineTurn::accepted_credentials` keeps (one per server and login).
const MAX_CACHED_CREDENTIALS: usize = 16;

impl EngineTurn {
  /// The links of the `turn:...?transport=tcp` and `turns:` URLs among `urls`; TLS prefers
  /// SecP384r1MLKEM1024 with `prefer_post_quantum_1024`
  /// (`SettingEngineBuilder::with_prefer_post_quantum_1024`) and takes nothing but a hybrid
  /// post-quantum key exchange with `require_post_quantum`
  /// (`SettingEngineBuilder::with_require_post_quantum_key_exchange`).
  pub(crate) fn new(
    urls: &[Url],
    enabled: bool,
    tls: TurnTlsConfig,
    prefer_post_quantum_1024: bool,
    require_post_quantum: bool,
  ) -> Self {
    let servers = ServersInForce::new(turn_servers(urls));
    let tls_config = tls
      .client_config_with(prefer_post_quantum_1024, require_post_quantum)
      .ok()
      .flatten();
    Self {
      servers,
      udp_bases: vec![],
      dead_relays: BTreeSet::new(),
      made_for: BTreeSet::new(),
      links: vec![],
      enabled,
      tls,
      tls_config,
      tcp_relay: true,
      remote_tcp_ips: vec![],
      held_back: vec![],
      relay_gathering: RelayGathering::Engine,
      udp_losers: vec![],
      application_relays: vec![],
      releases: vec![],
      mismatched: vec![],
      freed: vec![],
      refused: vec![],
      accepted_credentials: vec![],
    }
  }

  /// Has `client` start its Allocate with the credential its server accepted an earlier
  /// allocation of this connection with, when one with its login is cached (RFC 8489
  /// section 9.2.3.2); the client checks the server and the login itself.
  pub(crate) fn seed_turn_client(&self, client: &mut turn::client::Client) {
    for cached in self.accepted_credentials.iter().rev() {
      if client.use_cached_credential(cached) {
        debug!(
          "TURN {}: the Allocate carries the cached realm and nonce",
          cached.server()
        );
        return;
      }
    }
  }

  /// Caches the credential a server accepted an allocation with, replacing the one of the
  /// same server and login.
  pub(crate) fn remember_turn_credential(
    &mut self,
    cached: turn::client::CachedCredential,
  ) {
    self
      .accepted_credentials
      .retain(|c| !c.is_for_same_server_and_login(&cached));
    if self.accepted_credentials.len() >= MAX_CACHED_CREDENTIALS {
      self.accepted_credentials.remove(0);
    }
    self.accepted_credentials.push(cached);
  }

  /// Whether the engine runs links over `carrier`: over UDP when it gathers relayed
  /// candidates itself, over the others when it runs TURN over streams and DTLS.
  fn runs(&self, carrier: Carrier) -> bool {
    match carrier {
      Carrier::Udp => self.relay_gathering == RelayGathering::Engine,
      _ => self.enabled,
    }
  }

  /// Whether the application added a relayed candidate itself for `link`'s server on its
  /// transport (by the candidate's `url`, or any relayed candidate without one).
  fn left_to_application(&self, link: &TurnLink) -> bool {
    link.carrier == Carrier::Udp
      && self.application_relays.iter().any(|(t, url)| {
        *t == link.transport
          && url.as_deref().is_none_or(|u| same_server(u, &link.url))
      })
  }

  /// Whether an Allocate from `base` to `server` was refused with 437 less than two minutes
  /// before `now`.
  fn is_mismatched(
    &self,
    base: SocketAddr,
    server: SocketAddr,
    now: Instant,
  ) -> bool {
    self
      .mismatched
      .iter()
      .any(|(b, s, until)| *b == base && *s == server && now < *until)
  }

  /// Whether an allocation of the 5-tuple (`base`, `server`) is being deleted at `now`: a
  /// release of it is under way (`UdpRelease`), or ended less than the reallocation delay
  /// before. Until the server has answered the Refresh of LIFETIME 0 the allocation is the
  /// 5-tuple's, and an Allocate on it would be refused with 437 (RFC 8656 section 7.2, step
  /// 2), after which the client leaves the server alone for two minutes (section 7.4).
  fn five_tuple_in_release(
    &self,
    base: SocketAddr,
    server: SocketAddr,
    now: Instant,
  ) -> bool {
    self
      .releases
      .iter()
      .any(|r| !r.done && r.base == base && r.server == server)
      || self
        .freed
        .iter()
        .any(|(b, s, at)| *b == base && *s == server && now < *at)
  }

  /// Whether a retiring link still holds its allocation on the 5-tuple (`base`, `server`):
  /// kept for the data or for a rollback of the restart (`turn_free_udp_base`).
  fn five_tuple_held(&self, base: SocketAddr, server: SocketAddr) -> bool {
    self.links.iter().any(|l| {
      l.retiring
        && l.client.is_some()
        && l.carrier == Carrier::Udp
        && l.link_local == Some(base)
        && l.server == Some(server)
    })
  }

  /// Whether a link on datagrams uses, or is trying, the 5-tuple (`base`, `server`).
  fn five_tuple_used(&self, base: SocketAddr, server: SocketAddr) -> bool {
    self.links.iter().any(|l| {
      l.on_datagrams()
        && ((l.link_local == Some(base) && l.server == Some(server))
          || l
            .udp_attempts
            .iter()
            .any(|a| a.base == base && a.remote == server)
          || l
            .dtls_attempts
            .iter()
            .any(|a| a.base == base && a.remote == server))
    })
  }

  /// How many links there are (RFC 8445 section 14.3, `gathering_rto`).
  pub(crate) fn link_count(&self) -> usize {
    self.links.len()
  }

  /// Whether `server` is held back at `now`.
  fn is_held_back(&self, server: SocketAddr, now: Instant) -> bool {
    self
      .held_back
      .iter()
      .any(|(a, until)| *a == server && now < *until)
  }

  /// The configuration's new servers: the ICE generations that begin from now on allocate
  /// on them (W3C webrtc-pc "set the configuration", RFC 9429 section 4.1.18).
  pub(crate) fn set_servers(&mut self, urls: &[Url]) {
    self.servers.set(turn_servers(urls));
    self.refused.retain(|r| r.of_credentials);
  }

  /// Whether `server` refused an allocation to `url`'s credentials for good
  /// ([`TurnRefusal`]).
  fn is_refused(&self, server: SocketAddr, url: &Url) -> bool {
    self.refused.iter().any(|r| {
      r.server == server
        && (!r.of_credentials
          || (r.username == url.username && r.password == url.password))
    })
  }

  /// The links of `transport` for its generation `ufrag`, one per server of the list that
  /// generation takes: made once per transport, and when a later generation takes another
  /// list, the links of servers no longer in it are returned (to be closed) and links for
  /// the new servers are made.
  fn make_links(
    &mut self,
    transport: TransportId,
    ufrag: &str,
  ) -> Vec<TurnLink> {
    let (servers, new_phase) = self.servers.for_generation(transport, ufrag);
    let first = self.made_for.insert(transport);
    if !first && !new_phase {
      return vec![];
    }
    let mut dropped = vec![];
    if !first {
      let mut i = 0;
      while i < self.links.len() {
        if self.links[i].transport == transport
          && !self.links[i].retiring
          && !servers.iter().any(|u| same_url(u, &self.links[i].url))
        {
          dropped.push(self.links.remove(i));
        } else {
          i += 1;
        }
      }
    }
    for url in &servers {
      if !first
        && self.links.iter().any(|l| {
          l.transport == transport && !l.retiring && same_url(&l.url, url)
        })
      {
        continue;
      }
      let carrier = match (url.scheme, url.proto) {
        (SchemeType::Turns, ProtoType::Udp) => Carrier::Dtls,
        (SchemeType::Turns, _) => Carrier::Tls,
        (_, ProtoType::Udp) => Carrier::Udp,
        _ => Carrier::Tcp,
      };
      if !self.runs(carrier) {
        continue;
      }
      // Over TCP and TLS also a TCP allocation, on a control connection of its own (an
      // allocation is its 5-tuple's, RFC 8656 section 3.2), for relayed TCP candidates.
      let kinds: &[bool] =
        if self.tcp_relay && matches!(carrier, Carrier::Tcp | Carrier::Tls) {
          &[false, true]
        } else {
          &[false]
        };
      for &relay_tcp in kinds {
        self.links.push(TurnLink::new(
          transport,
          url.clone(),
          carrier,
          relay_tcp,
        ));
      }
    }
    dropped
  }

  /// RFC 8828 section 5.2, Mode 1: "WebRTC MUST use all network interfaces to attempt
  /// communication with STUN servers, TURN servers, or peers." Each `turn:` server over UDP
  /// or DTLS of `transport` gets a link per usable UDP base (`usable`), one allocation from
  /// each
  /// interface the application gave a host candidate on; the links beyond the first are
  /// `extra_base`.
  fn add_links_for_bases(&mut self, transport: TransportId, usable: usize) {
    let mut urls: Vec<(Url, Carrier)> = vec![];
    for l in self.links.iter().filter(|l| {
      l.transport == transport
        && l.on_datagrams()
        && !l.retiring
        && !l.extra_base
    }) {
      if !urls.iter().any(|(u, _)| same_url(u, &l.url)) {
        urls.push((l.url.clone(), l.carrier));
      }
    }
    for (url, carrier) in urls {
      let have = self
        .links
        .iter()
        .filter(|l| {
          l.transport == transport
            && l.carrier == carrier
            && !l.retiring
            && same_url(&l.url, &url)
        })
        .count();
      for _ in have..usable {
        let mut link = TurnLink::new(transport, url.clone(), carrier, false);
        link.extra_base = true;
        self.links.push(link);
      }
    }
  }

  /// Whether a link of `transport` is still on its way to a relayed candidate. A link over
  /// a stream waits for the driver (`driver`: one serves the stream interface); a DTLS link
  /// needs it only to resolve a name.
  pub(crate) fn pending(&self, transport: TransportId, driver: bool) -> bool {
    self.links.iter().any(|l| {
      self.runs(l.carrier)
        && l.transport == transport
        && l.state != LinkState::Pending
        && !l.settled()
        && (driver
          || (l.on_datagrams()
            && !matches!(
              l.state,
              LinkState::Resolving(_) | LinkState::Discovering(_)
            )))
    })
  }

  /// A UDP host candidate's base of `transport`: DTLS links of the transport can start.
  pub(crate) fn note_udp_base(
    &mut self,
    transport: TransportId,
    base: SocketAddr,
  ) {
    if !self.udp_bases.contains(&(transport, base)) {
      self.udp_bases.push((transport, base));
    }
  }

  /// The Allocate of a link of `transport` (UDP relaying; a TCP allocation takes
  /// `tcp_relay::tcp_allocation`). RFC 6544 section 5: "If the local network or host does
  /// not support IPv6 addressing, then clients SHOULD make use of other techniques, e.g.,
  /// TURN-IPv6 [RFC6156] ... for obtaining IPv6 candidates." When the host candidates the
  /// application gave for the transport are all IPv4, the Allocate also asks for an IPv6
  /// relayed address (ADDITIONAL-ADDRESS-FAMILY, RFC 8656 section 7.1); a server that has
  /// none gives the IPv4 one alone. With no host candidate yet nothing is known of the
  /// host's families, and the Allocate asks for the IPv4 address only.
  fn allocate_options(
    &self,
    transport: TransportId,
  ) -> turn::client::AllocateOptions {
    let mut bases = self
      .udp_bases
      .iter()
      .filter(|(t, _)| *t == transport)
      .map(|(_, b)| b);
    let ipv4_only =
      bases.clone().next().is_some() && !bases.any(SocketAddr::is_ipv6);
    turn::client::AllocateOptions {
      additional_ipv6: ipv4_only,
      ..Default::default()
    }
  }

  /// The first UDP base of `transport` of the family of `server` that is `usable`.
  fn udp_base(
    &self,
    transport: TransportId,
    server: SocketAddr,
    usable: impl Fn(SocketAddr) -> bool,
  ) -> Option<SocketAddr> {
    self
      .udp_bases
      .iter()
      .find(|(t, b)| {
        *t == transport && b.is_ipv4() == server.is_ipv4() && usable(*b)
      })
      .map(|(_, b)| *b)
  }

  /// The UDP link whose client runs, or one of whose Allocates races, from `base` to
  /// `remote`.
  fn link_of_udp(&self, base: SocketAddr, remote: SocketAddr) -> Option<usize> {
    self.links.iter().position(|l| {
      l.carrier == Carrier::Udp
        && ((l.state == LinkState::OpenUdp
          && l.link_local == Some(base)
          && l.server == Some(remote))
          || l
            .udp_attempts
            .iter()
            .any(|a| a.base == base && a.remote == remote))
    })
  }

  /// The DTLS link (and whether its association has won) that `(base, remote)` is one of.
  fn link_of_dtls(
    &self,
    base: SocketAddr,
    remote: SocketAddr,
  ) -> Option<usize> {
    self.links.iter().position(|l| {
      l.dtls
        .iter()
        .chain(l.dtls_attempts.iter())
        .any(|a| a.base == base && a.remote == remote)
    })
  }

  fn link_of_stream(&self, id: StreamId) -> Option<usize> {
    self
      .links
      .iter()
      .position(|l| l.state == LinkState::Open(id) || l.attempts.contains(&id))
  }

  /// Whether a TCP allocation has its relayed address.
  pub(crate) fn has_tcp_relay(&self) -> bool {
    self.links.iter().any(|l| l.relay_tcp && l.relay.is_some())
  }

  /// Whether `addr` is the relayed UDP address of an allocation that was lost.
  pub(crate) fn is_dead_relay(&self, addr: SocketAddr) -> bool {
    self.dead_relays.contains(&addr)
  }

  /// The link whose relayed UDP address is `addr`.
  pub(crate) fn link_of_relay(&self, addr: SocketAddr) -> Option<usize> {
    self
      .links
      .iter()
      .position(|l| !l.relay_tcp && l.is_relay(addr))
  }

  /// The links and their relayed addresses, for diagnostics.
  pub(crate) fn relays(&self) -> Vec<SocketAddr> {
    self.links.iter().flat_map(TurnLink::relays).collect()
  }

  /// Whether any link has a relayed address ([`Self::relays`] not empty), without
  /// collecting them.
  pub(crate) fn has_relays(&self) -> bool {
    self.links.iter().any(|link| link.relays().next().is_some())
  }

  pub(crate) fn tls_config(&self) -> &TurnTlsConfig {
    &self.tls
  }
}

/// Lets go of what a UDP link holds: its allocation is deleted with a Refresh of LIFETIME 0
/// (RFC 8656 section 8.1), run as a transaction of its own (`UdpRelease`), and an Allocate still
/// under way (one racing, or the request with the credential) is followed to its answer, a
/// success deleted. The link keeps no client.
fn release_udp_allocation(
  link: &mut TurnLink,
  now: Instant,
  out: &mut std::collections::VecDeque<TaggedBytesMut>,
  releases: &mut Vec<UdpRelease>,
) {
  if link.carrier != Carrier::Udp {
    return;
  }
  let url = link.url_string();
  // An Allocate that never left (it waited for a release of its 5-tuple) has nothing to
  // follow.
  for a in link.udp_attempts.drain(..).filter(|a| a.sent) {
    releases.push(UdpRelease {
      url: a.url,
      base: a.base,
      server: a.remote,
      client: a.client,
      relay: None,
      signed: false,
      done: false,
    });
  }
  if link.state != LinkState::OpenUdp {
    return;
  }
  let (Some(base), Some(server)) = (link.link_local, link.server) else {
    return;
  };
  let Some(mut client) = link.client.take() else {
    return;
  };
  let relay = link.relay;
  if let Some(relay) = relay
    && let Ok(mut r) = client.relay(relay)
  {
    let _ = r.close(now);
  }
  while let Some(t) = client.poll_write() {
    out.push_back(TaggedBytesMut {
      now,
      transport: udp_context(base, server),
      message: t.message,
    });
  }
  releases.push(UdpRelease {
    url,
    base,
    server,
    client,
    relay,
    signed: true,
    done: false,
  });
}

fn udp_context(local: SocketAddr, peer: SocketAddr) -> TransportContext {
  TransportContext {
    local_addr: local,
    peer_addr: peer,
    transport_protocol: TransportProtocol::UDP,
    ecn: None,
  }
}

/// The STUN class of a datagram that is a STUN message (RFC 8489 section 5): 0 request, 1
/// indication, 2 success response, 3 error response.
fn stun_class(datagram: &[u8]) -> Option<u8> {
  if datagram.len() < 20
    || datagram[0] & 0xc0 != 0
    || datagram[4..8] != [0x21, 0x12, 0xa4, 0x42]
  {
    return None;
  }
  let t = u16::from_be_bytes([datagram[0], datagram[1]]);
  Some((((t >> 7) & 0x2) | ((t >> 4) & 0x1)) as u8)
}

fn any_of_family(addr: SocketAddr) -> SocketAddr {
  if addr.is_ipv4() {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
  } else {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
  }
}

impl RTCPeerConnection {
  /// Starts the links not started yet, once there is a local description (before one, the
  /// pooled transport's while the ICE candidate pool is open: `candidate_pool`), and
  /// announces the relayed candidates again for a new ICE generation.
  pub(crate) fn start_turn_links(&mut self) {
    // Fast path: nothing to start or retire when no TURN servers or links exist.
    if self
      .streams
      .inner()
      .is_none_or(|s| s.turn.servers.is_empty() && s.turn.links.is_empty())
    {
      return;
    }
    // Called on every timer (`turn_handle_timeout`): whether there is a local description
    // is read without building it (`has_local_description`).
    let pre_gathering = self.pre_gathering();
    let described = self.has_local_description();
    if !(self.streams.settings.turn
      || self.streams.settings.relay == RelayGathering::Engine)
      || self.is_closed()
      || (!described && !pre_gathering)
    {
      return;
    }
    // RFC 9429 section 4.1.1: before a local description the engine allocates only for
    // the pool the application asked for.
    let only = (!described).then_some(self.candidate_pool.transport);
    self.release_retired_turn_links();
    // Again for the links already retiring: an ICE restart taken back
    // (`Agent::revert_restart`) restores a session as it was before the withdrawal.
    let retiring: Vec<(TransportId, SocketAddr, bool)> = self
      .streams
      .inner()
      .expect("streams inner initialized")
      .turn
      .links
      .iter()
      .filter(|l| l.retiring)
      .flat_map(|l| l.relays().map(|r| (l.transport, r, l.relay_tcp)))
      .collect();
    for (transport, relay, tcp) in retiring {
      self.withdraw_relay_candidate(transport, relay, tcp);
    }
    let mut dropped = vec![];
    for transport in self.pipeline_context.transports.ids() {
      if only.is_some_and(|pooled| pooled != transport) {
        continue;
      }
      let ufrag = self
        .ice_transport_of(transport)
        .agent
        .get_local_credentials()
        .ufrag
        .clone();
      dropped.extend(
        self
          .streams
          .inner_mut()
          .expect("streams inner initialized")
          .turn
          .make_links(transport, &ufrag),
      );
    }
    // A dropped link whose relayed candidate carries the data stays until the restart has
    // its own path (RFC 8445 section 9); so does every dropped link while the local offer
    // that restarted ICE is not answered: a rollback of the offer brings its session back,
    // allocations included (RFC 9429 section 5.7, `revert_turn_generation`). The others
    // close.
    let mut closed = vec![];
    for mut link in dropped {
      let uncommitted = self.restart_uncommitted(link.transport);
      if self.turn_relay_carries_data(&link)
        || (uncommitted && link.client.is_some())
      {
        debug!(
          "{}: kept while its relayed candidate carries the data or the restart is not answered",
          link.url
        );
        // Its relayed candidate is the previous path's only: a restart that keeps the
        // local candidates would carry it into the new session, which would pair (and
        // nominate) it, and the allocation of the credentials just replaced would never
        // be let go (`Agent::withdraw_local_candidate`).
        for relay in link.relays().collect::<Vec<_>>() {
          self.withdraw_relay_candidate(link.transport, relay, link.relay_tcp);
        }
        link.retiring = true;
        link.retired_for = Some(
          self
            .ice_transport_of(link.transport)
            .agent
            .get_local_credentials()
            .ufrag
            .clone(),
        );
        self
          .streams
          .inner_mut()
          .expect("streams inner initialized")
          .turn
          .links
          .push(link);
      } else {
        closed.push(link);
      }
    }
    self.close_turn_links(closed);
    let now = self.pipeline_context.now;
    let driver = self.streams.driver_seen;
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for index in 0..link_len {
      let skip = {
        let inner = self.streams.inner().expect("streams inner initialized");
        let link = &inner.turn.links[index];
        // A link over a stream starts for a driver that serves the stream interface; a
        // DTLS or UDP link from a UDP host candidate's base, once the transport has one (of
        // the server's family, for a server given by address: a link started on a base of
        // the other family would fail for good, and the application may add its host
        // candidates in any order).
        // A UDP link for a server the application gathers from itself never starts.
        // An IPv4 address on an IPv6-only host waits for the NAT64 prefix, and with one
        // is reached from an IPv6 base (RFC 8305 section 7.1).
        let literal = link.url.host.parse::<IpAddr>().ok();
        let nat64 = &inner.nat64;
        let v4_literal = literal.is_some_and(|ip| ip.is_ipv4());
        link.state != LinkState::Pending
          || inner.turn.left_to_application(link)
          || (!link.on_datagrams() && !driver)
          || (v4_literal && nat64.waiting())
          || (link.on_datagrams()
            && !inner.turn.udp_bases.iter().any(|(t, b)| {
              *t == link.transport
                && self.turn_base_usable(*t, *b)
                && literal.is_none_or(|ip| {
                  ip.is_ipv6() == b.is_ipv6()
                    || (ip.is_ipv4() && b.is_ipv6() && nat64.synthesizes())
                })
            }))
      };
      if skip {
        continue;
      }
      let transport = self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .links[index]
        .transport;
      let generation = self
        .ice_transport_of(transport)
        .agent
        .get_local_credentials()
        .ufrag
        .clone();
      let discovery_next = {
        let inner =
          self.streams.inner_mut().expect("streams inner initialized");
        let link = &mut inner.turn.links[index];
        link.generation = Some(generation);
        link.redirects = 0;
        link.alternate_domain = None;
        link.redirect_guard = stun::alternate::RedirectGuard::new();
        // A link for one more interface takes its server's address from the first link
        // (`drive_turn_races`): it resolves nothing itself.
        if link.extra_base {
          link.race = None;
          link.state = LinkState::Connecting;
          continue;
        }
        match link.url.host.parse::<IpAddr>() {
          Ok(ip) => {
            // With a NAT64 prefix, the synthesized IPv6 addresses first (RFC 8305
            // section 7.1).
            let addresses = inner
              .nat64
              .addresses_for(SocketAddr::new(ip, link.url.port));
            link.race = Some(HappyEyeballs::new(
              sort_addresses_ranked(&addresses, true, |_| {
                AddressRank::default()
              }),
              CONNECTION_ATTEMPT_DELAY,
            ));
            link.state = LinkState::Connecting;
            None
          }
          // RFC 5928 section 3: without a port, S-NAPTR and SRV find the server.
          Err(_) if !link.url.explicit_port => {
            // RFC 5928 section 3 and RFC 7350 section 4.2: the S-NAPTR tag and SRV
            // service of the transport.
            let (tag, srv) = match link.carrier {
              Carrier::Tcp => ("turn.tcp", "_turn._tcp"),
              Carrier::Tls => ("turn.tls", "_turns._tcp"),
              Carrier::Dtls => ("turn.dtls", "_turns._udp"),
              Carrier::Udp => ("turn.udp", "_turn._udp"),
            };
            let discovery =
              crate::peer_connection::dns_discovery::Discovery::new(
                &link.url.host,
                link.url.port,
                Some(tag),
                srv,
              );
            let first = discovery.start();
            link.discovery = Some(discovery);
            Some(first)
          }
          Err(_) => {
            let query =
              inner.table.resolve(link.url.host.clone(), link.url.port);
            link.state = LinkState::Resolving(query);
            link.query = Some(query);
            None
          }
        }
      };
      if let Some(first) = discovery_next {
        self.turn_discovery_next(index, first, now);
      }
    }
    // A link released once ICE had completed allocates again for a new ICE generation.
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for i in 0..link_len {
      let transport = {
        let l = &self
          .streams
          .inner()
          .expect("streams inner initialized")
          .turn
          .links[i];
        if l.retiring
          || !matches!(l.state, LinkState::Released | LinkState::Failed)
        {
          continue;
        }
        l.transport
      };
      let ufrag = self
        .ice_transport_of(transport)
        .agent
        .get_local_credentials()
        .ufrag
        .clone();
      let l = &mut self
        .streams
        .inner_mut()
        .expect("streams inner initialized")
        .turn
        .links[i];
      // RFC 5928 section 3: "After an allocation succeeds or all the allocations fail,
      // the resolution context MUST be discarded, and the resolution algorithm MUST be
      // restarted from the beginning for any subsequent allocation."
      let last = if l.state == LinkState::Released {
        l.announced_ufrag.as_ref()
      } else {
        l.generation.as_ref()
      };
      if last.is_some_and(|g| *g != ufrag) {
        l.state = LinkState::Pending;
        l.race = None;
        l.query = None;
        l.discovery = None;
        l.announced_ufrag = None;
      }
    }
    self.drive_turn_races(now);
    let again: Vec<usize> = self
      .streams
      .inner()
      .expect("streams inner initialized")
      .turn
      .links
      .iter()
      .enumerate()
      .filter(|(_, l)| {
        let ufrag = &self
          .ice_transport_of(l.transport)
          .agent
          .get_local_credentials()
          .ufrag;
        !l.retiring
          && l.relay.is_some()
          && l.announced_ufrag.as_ref() != Some(ufrag)
      })
      .map(|(i, _)| i)
      .collect();
    for index in again {
      self.announce_relay_candidate(index);
    }
  }

  /// Starts the connection attempts that are due.
  pub(crate) fn drive_turn_races(&mut self, now: Instant) {
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for index in 0..link_len {
      if self
        .streams
        .inner()
        .is_none_or(|s| s.turn.links[index].state != LinkState::Connecting)
      {
        continue;
      }
      // A link for one more interface (`extra_base`) waits for its server's first link:
      // once that has its allocation, it allocates on the same server address from
      // another base of that family; if that failed, so has this one.
      if self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .links[index]
        .extra_base
      {
        let action = {
          let turn = &self
            .streams
            .inner()
            .expect("streams inner initialized")
            .turn;
          let link = &turn.links[index];
          let primary = turn.links.iter().find(|l| {
            l.transport == link.transport
              && l.carrier == link.carrier
              && !l.extra_base
              && !l.retiring
              && same_url(&l.url, &link.url)
          });
          match primary.map(|p| (p.state, p.server)) {
            Some((LinkState::OpenUdp | LinkState::OpenDtls, Some(server))) => {
              let transport = link.transport;
              let free = turn.udp_base(transport, server, |b| {
                self.turn_base_usable(transport, b)
                  && !turn.five_tuple_used(b, server)
              });
              let idle = link.udp_attempts.is_empty()
                && link.dtls_attempts.is_empty()
                && link.dtls.is_none()
                && link.client.is_none();
              if free.is_none() && idle {
                Some(None)
              } else if idle {
                Some(Some(server))
              } else {
                None
              }
            }
            Some((LinkState::Failed | LinkState::Released, _)) | None => {
              Some(None)
            }
            _ => continue,
          }
        };
        match action {
          Some(None) => {
            self
              .streams
              .inner_mut()
              .expect("streams inner initialized")
              .turn
              .links[index]
              .state = LinkState::Failed;
            continue;
          }
          Some(Some(server)) => {
            self
              .streams
              .inner_mut()
              .expect("streams inner initialized")
              .turn
              .links[index]
              .race =
              Some(HappyEyeballs::new(vec![server], CONNECTION_ATTEMPT_DELAY));
          }
          None => {}
        }
      }
      // An address skipped before anything was sent to it (address policy, held back,
      // refused for good) generated no transaction: the next one is still the first.
      let mut first_skipped = false;
      loop {
        // RFC 8445 section 5.1.1.2: "the agent SHOULD NOT generate transactions more
        // frequently than one every Ta milliseconds", shared with the server-reflexive
        // Binding requests (`srflx.rs`). A server's first attempt waits for the gate;
        // the attempts after it within one race are paced by Happy Eyeballs (250 ms), and
        // one that follows a failed attempt starts at once (RFC 8305 section 5): "first"
        // is the race's first start, not an empty list of attempts after a failure.
        // Only an attempt that sends takes the Ta slot: a server skipped unasked does
        // not hold back the next transaction.
        let (first, addr) = {
          let inner =
            self.streams.inner_mut().expect("streams inner initialized");
          let first = first_skipped || {
            let l = &inner.turn.links[index];
            !l.race.as_ref().is_some_and(HappyEyeballs::started)
              && l.client.is_none()
              && l.redirects == 0
          };
          if first && inner.srflx.ta_gate_closed(now) {
            break;
          }
          let Some(addr) = inner.turn.links[index]
            .race
            .as_mut()
            .and_then(|r| r.next_attempt(now))
          else {
            break;
          };
          (first, addr)
        };
        if !self.address_allowed(addr, ice::AddressPurpose::StunTurnServer) {
          debug!("TURN server {addr}: the address policy refuses it, not used");
          if let Some(r) = self
            .streams
            .inner_mut()
            .and_then(|s| s.turn.links[index].race.as_mut())
          {
            r.failed();
          }
          first_skipped = first;
          continue;
        }
        let skipped_reason = {
          let inner =
            self.streams.inner_mut().expect("streams inner initialized");
          if inner.turn.is_held_back(addr, now) {
            debug!("TURN server {addr} is held back: not used");
            if let Some(r) = inner.turn.links[index].race.as_mut() {
              r.failed();
            }
            true
          } else if inner.turn.is_refused(addr, &inner.turn.links[index].url) {
            debug!(
              "TURN server {addr} refused this allocation for good: not asked again"
            );
            if let Some(r) = inner.turn.links[index].race.as_mut() {
              r.failed();
            }
            true
          } else {
            if first {
              inner.srflx.transaction_started(now);
            }
            false
          }
        };
        if skipped_reason {
          first_skipped = first;
          continue;
        }
        first_skipped = false;
        let carrier = self
          .streams
          .inner()
          .expect("streams inner initialized")
          .turn
          .links[index]
          .carrier;
        if carrier == Carrier::Udp {
          if !self.start_udp_attempt(now, index, addr)
            && let Some(r) = self
              .streams
              .inner_mut()
              .and_then(|s| s.turn.links[index].race.as_mut())
          {
            r.failed();
          }
          if self
            .streams
            .inner()
            .is_some_and(|s| s.turn.links[index].state == LinkState::Failed)
          {
            break;
          }
          continue;
        }
        if carrier == Carrier::Dtls {
          if !self.start_dtls_attempt(now, index, addr)
            && let Some(r) = self
              .streams
              .inner_mut()
              .and_then(|s| s.turn.links[index].race.as_mut())
          {
            r.failed();
          }
          if self
            .streams
            .inner()
            .is_some_and(|s| s.turn.links[index].state == LinkState::Failed)
          {
            break;
          }
          continue;
        }
        let inner =
          self.streams.inner_mut().expect("streams inner initialized");
        let tls = inner.turn.links[index].tls();
        let layer: Option<Box<dyn StreamLayer>> = if tls {
          let Some(config) = inner.turn.tls_config.clone() else {
            debug!(
              "turns: server without roots or a verifier to check it: not used"
            );
            inner.turn.links[index].state = LinkState::Failed;
            break;
          };
          match TlsLayer::new(
            config,
            inner.turn.links[index].certificate_name(),
          ) {
            Ok(layer) => Some(Box::new(layer)),
            Err(err) => {
              debug!("TURN TLS: {err}");
              inner.turn.links[index].state = LinkState::Failed;
              break;
            }
          }
        } else {
          None
        };
        match inner.table.connect(
          any_of_family(addr),
          addr,
          Framing::Turn,
          TURN,
          false,
          layer,
        ) {
          Ok(id) => inner.turn.links[index].attempts.push(id),
          Err(_) => {
            if let Some(r) = inner.turn.links[index].race.as_mut() {
              r.failed();
            }
          }
        }
      }
      let exhausted = self.streams.inner_mut().and_then(|inner| {
        let link = &mut inner.turn.links[index];
        if !link.race.as_ref().is_some_and(HappyEyeballs::exhausted) {
          return None;
        }
        // RFC 5928 section 3: the next SRV target, when there is one.
        if let Some(next) = link.discovery.as_mut().map(|d| d.next_target()) {
          return Some(Ok(next));
        }
        debug!("TURN server {}: no address connected", link.url);
        link.state = LinkState::Failed;
        Some(Err((link.transport, link.url_string())))
      });
      match exhausted {
        Some(Ok(next)) => self.turn_discovery_next(index, next, now),
        Some(Err((transport, url))) => {
          // W3C webrtc-pc 4.8.3: "If no host candidate can reach the server,
          // errorCode will be set to the value 701".
          self.report_engine_gathering_error(
            transport,
            None,
            url,
            crate::peer_connection::event::ICE_SERVER_UNREACHABLE,
            "no address of the server answered".to_owned(),
          );
        }
        None => {}
      }
    }
  }

  /// Acts on the next step of a link's discovery.
  fn turn_discovery_next(
    &mut self,
    index: usize,
    next: crate::peer_connection::dns_discovery::Next,
    now: Instant,
  ) {
    use crate::peer_connection::dns_discovery::Next;
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    match next {
      Next::Records { name, kind } => {
        let query = inner.table.resolve_records(name, kind);
        let link = &mut inner.turn.links[index];
        link.state = LinkState::Discovering(query);
        if let Some(d) = link.discovery.as_mut() {
          d.asked(query, now);
        }
      }
      Next::Address { host, port } => match host.parse::<IpAddr>() {
        Ok(ip) => {
          let link = &mut inner.turn.links[index];
          link.race = Some(HappyEyeballs::new(
            vec![SocketAddr::new(ip, port)],
            CONNECTION_ATTEMPT_DELAY,
          ));
          link.state = LinkState::Connecting;
        }
        Err(_) => {
          let query = inner.table.resolve(host, port);
          let link = &mut inner.turn.links[index];
          link.state = LinkState::Resolving(query);
          link.query = Some(query);
          link.race = None;
        }
      },
      Next::Exhausted => {
        let link = &mut inner.turn.links[index];
        debug!("TURN server {}: no target connected", link.url);
        link.state = LinkState::Failed;
      }
    }
  }

  /// The NAPTR or SRV records the driver looked up for a link (`None`: the query timed out).
  /// Returns whether the query was a link's.
  pub(crate) fn turn_records(
    &mut self,
    query: u64,
    records: &[shared::stream::DnsRecord],
  ) -> bool {
    let Some(inner) = self.streams.inner_mut() else {
      return false;
    };
    let now = self.pipeline_context.now;
    let Some(index) = inner
      .turn
      .links
      .iter()
      .position(|l| l.state == LinkState::Discovering(query))
    else {
      return false;
    };
    let Some(next) = inner.turn.links[index]
      .discovery
      .as_mut()
      .map(|d| d.on_records(records))
    else {
      return false;
    };
    self.turn_discovery_next(index, next, now);
    self.drive_turn_races(now);
    true
  }

  /// A name the driver resolved: every address at once (`ipv6` `None`), or one family's
  /// as it arrived (RFC 8305 section 3: the race starts on the first answer, and a late one
  /// joins it).
  pub(crate) fn turn_resolved(
    &mut self,
    query: u64,
    ipv6: Option<bool>,
    addresses: &[SocketAddr],
  ) {
    let Some(index) = self.streams.inner().and_then(|s| {
      s.turn.links.iter().position(|l| {
        l.query == Some(query)
          && (l.state == LinkState::Resolving(query)
            || (l.state == LinkState::Connecting
              && l.race.as_ref().is_some_and(HappyEyeballs::awaiting)))
      })
    }) else {
      return;
    };
    let now = self.pipeline_context.now;
    let ranks = self.turn_address_ranks(index, addresses);
    let rank = |a: &SocketAddr| {
      ranks
        .iter()
        .find(|(r, _)| r == a)
        .map_or_else(AddressRank::default, |(_, rank)| *rank)
    };
    let link = &mut self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .links[index];
    match ipv6 {
      None => {
        link.query = None;
        // No address: an exhausted race, which moves on to the next SRV target
        // or fails the link (`drive_turn_races`).
        let sorted = sort_addresses_ranked(addresses, true, rank);
        link.race = Some(HappyEyeballs::new(sorted, CONNECTION_ATTEMPT_DELAY));
        link.state = LinkState::Connecting;
      }
      Some(ipv6) => {
        link
          .race
          .get_or_insert_with(|| {
            HappyEyeballs::awaiting_answers(CONNECTION_ATTEMPT_DELAY)
          })
          .answer_ranked(now, ipv6, addresses, true, rank);
        link.state = LinkState::Connecting;
      }
    }
    self.drive_turn_races(now);
  }

  /// RFC 8305 section 4: the history's rank of each of `addresses` for link `index`, from
  /// the UDP base an attempt on that address would leave from. A link over TCP or TLS keeps
  /// the resolver's order: the interface of its connection is the operating system's choice,
  /// unknown before it connects, and the history "MUST NOT be used across different network
  /// interfaces".
  fn turn_address_ranks(
    &self,
    index: usize,
    addresses: &[SocketAddr],
  ) -> Vec<(SocketAddr, AddressRank)> {
    let Some(inner) = self.streams.inner() else {
      return vec![];
    };
    let link = &inner.turn.links[index];
    if !link.on_datagrams() {
      return vec![];
    }
    let transport = link.transport;
    addresses
      .iter()
      .filter_map(|a| {
        let base = self.turn_udp_base(transport, *a)?;
        Some((*a, inner.history.rank(base.ip(), *a)))
      })
      .collect()
  }

  /// The time from the start of the attempt on `remote` of link `index` to now.
  fn turn_attempt_rtt(
    &self,
    index: usize,
    remote: SocketAddr,
    now: Instant,
  ) -> Duration {
    self
      .streams
      .inner()
      .and_then(|s| s.turn.links[index].race.as_ref())
      .and_then(|r| r.started_at(remote))
      .map_or(Duration::ZERO, |at| now.saturating_duration_since(at))
  }

  /// A TURN connection attempt connected: the race is won, the client starts.
  pub(crate) fn turn_connected(
    &mut self,
    now: Instant,
    id: StreamId,
    local: SocketAddr,
    remote: SocketAddr,
  ) {
    let Some(index) =
      self.streams.inner().and_then(|s| s.turn.link_of_stream(id))
    else {
      return;
    };
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    if inner.turn.links[index].state != LinkState::Connecting {
      return;
    }
    let losers: Vec<StreamId> = inner.turn.links[index]
      .attempts
      .iter()
      .copied()
      .filter(|a| *a != id)
      .collect();
    for loser in losers {
      inner.table.reset(loser);
    }
    let Some(provider) = self.setting_engine.crypto_provider.clone() else {
      inner.turn.links[index].state = LinkState::Failed;
      return;
    };
    let options = inner
      .turn
      .allocate_options(inner.turn.links[index].transport);
    let link = &mut inner.turn.links[index];
    if let Some(race) = link.race.as_mut() {
      race.succeeded();
    }
    link.attempts = vec![id];
    link.state = LinkState::Open(id);
    link.server = Some(remote);
    link.link_local = Some(local);
    let config = turn::client::ClientConfig {
      stun_serv_addr: remote.to_string(),
      turn_serv_addr: remote.to_string(),
      local_addr: local,
      transport_protocol: TransportProtocol::TCP,
      username: link.url.username.clone(),
      password: link.url.password.clone(),
      realm: String::new(),
      rto_in_ms: 0,
      allocation_refresh_interval_cap: self
        .setting_engine
        .turn_allocation_refresh_interval_cap,
      software: self.setting_engine.turn_software(),
      // RFC 8656 section 21.1.6: over TCP, not over TLS.
      username_anonymity_required: self
        .setting_engine
        .turn_username_identifies_user
        && !link.tls(),
      ..Default::default()
    };
    let tcp = link.relay_tcp;
    let resends = self.setting_engine.stun_server_error_resends;
    let unauthenticated = self.setting_engine.turn_unauthenticated_allocations;
    let engine_turn = &inner.turn;
    let made =
      turn::client::Client::new(config, provider).and_then(|mut client| {
        client.set_server_error_resends(resends);
        client.set_unauthenticated_allocations(unauthenticated);
        engine_turn.seed_turn_client(&mut client);
        if tcp {
          // RFC 6062 section 4.1: REQUESTED-TRANSPORT TCP.
          client.allocate_with(now, tcp_relay::tcp_allocation())?;
        } else {
          client.allocate_with(now, options)?;
        }
        Ok(client)
      });
    let link = &mut inner.turn.links[index];
    match made {
      Ok(client) => link.client = Some(client),
      Err(err) => {
        debug!("TURN client for {}: {err}", link.url);
        link.state = LinkState::Failed;
      }
    }
    self.pump_turn(now);
  }

  /// A TURN connection attempt failed, or a TURN connection ended.
  pub(crate) fn turn_connection_ended(&mut self, now: Instant, id: StreamId) {
    let Some(index) =
      self.streams.inner().and_then(|s| s.turn.link_of_stream(id))
    else {
      return;
    };
    let link = &mut self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .links[index];
    link.attempts.retain(|a| *a != id);
    match link.state {
      LinkState::Connecting => {
        if let Some(race) = link.race.as_mut() {
          race.failed();
        }
        self.drive_turn_races(now);
      }
      LinkState::Open(open) if open == id => {
        // RFC 8656 section 3.1: the allocation lives as long as its connection.
        debug!(
          "TURN connection to {} ended: its allocation is gone",
          link.url
        );
        self.turn_allocation_lost(now, index);
      }
      _ => {}
    }
  }

  /// A link's allocation is gone with its connection (or DTLS association). RFC 6544 section
  /// 11.2: when the session uses an address that server allocated, the client "SHOULD
  /// reconnect to the TURN server, obtain a new allocation, and restart ICE": the link starts
  /// over and ICE is restarted (`restart_ice`: the next offer has new credentials, and the
  /// new generation announces the new relayed candidate). A link whose candidate is not in
  /// use has failed.
  pub(crate) fn turn_allocation_lost(&mut self, now: Instant, index: usize) {
    if self.streams.inner.is_none() {
      return;
    }
    let in_use = self.relay_in_use(index);
    // The relayed candidates of the lost allocation leave the agent (they are not carried
    // into the restart's session), and what the agent still writes from them goes nowhere.
    let (transport, tcp, gone) = {
      let l = &self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .links[index];
      (l.transport, l.relay_tcp, l.relays().collect::<Vec<_>>())
    };
    for relay in gone {
      self.withdraw_relay_candidate(transport, relay, tcp);
      if !tcp && let Some(inner) = self.streams.inner_mut() {
        inner.turn.dead_relays.insert(relay);
      }
    }
    {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      let link = &mut inner.turn.links[index];
      // The client of a UDP link may still be deleting the allocation (a Refresh of
      // LIFETIME 0 after a 400 to a ChannelBind, RFC 8656 section 12.3): it finishes as a
      // release.
      if link.carrier == Carrier::Udp
        && let (Some(base), Some(server)) = (link.link_local, link.server)
        && link
          .client
          .as_mut()
          .is_some_and(|c| c.poll_timeout().is_some())
        && let Some(client) = link.client.take()
      {
        let url = link.url_string();
        inner.turn.releases.push(UdpRelease {
          url,
          base,
          server,
          client,
          relay: None,
          signed: true,
          done: false,
        });
      }
      let link = &mut inner.turn.links[index];
      for conn in std::mem::take(&mut link.data) {
        if let Some(id) = conn.stream() {
          inner.table.close(id);
        }
      }
      link.client = None;
      link.relay = None;
      link.relay_more.clear();
      link.dtls = None;
      link.udp_attempts.clear();
      link.permitted.clear();
      link.attempts.clear();
      if in_use {
        debug!(
          "{}: reconnecting for a new allocation; ICE restarts",
          link.url
        );
        link.state = LinkState::Pending;
        link.race = None;
        link.query = None;
        link.discovery = None;
        link.announced_ufrag = None;
      } else {
        link.state = LinkState::Failed;
      }
    }
    if in_use {
      self.restart_ice();
      self.start_turn_links();
    }
    let _ = now;
  }

  /// An Allocate of link `index` was refused (RFC 8656 section 7.4). A 300 (Try Alternate)
  /// is followed: the ALTERNATE-SERVER is tried before any other (7.4-3). A 486 or 508 holds
  /// the server back for a minute, a 437 for two (RFC 5928 section 3: also against later
  /// resolutions). Any refusal is the failure of that server: the resolution goes on with
  /// its next SRV target, and when there is none the link has failed until a new ICE
  /// generation restarts the resolution.
  fn turn_allocate_refused(
    &mut self,
    now: Instant,
    index: usize,
    err: turn::client::RequestError,
  ) {
    use stun::error_code::ErrorCode;
    let (server, base, url, carrier, transport) = {
      let link = &self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .links[index];
      (
        link.server,
        link.link_local,
        link.url_string(),
        link.carrier,
        link.transport,
      )
    };
    let code = err.code();
    if let Some(ErrorCode(c)) = code {
      self.pipeline_context.event_outs.push_back(
                crate::peer_connection::event::RTCPeerConnectionEvent::OnTurnRequestRejected {
                    url: url.clone(),
                    relay: None,
                    method: "Allocate",
                    error_code: c,
                },
            );
      // W3C webrtc-pc 4.8.3: gathering from the server failed with its error code.
      let reason = match &err {
        turn::client::RequestError::Rejected(r) => r.reason.clone(),
        other => format!("{other:?}"),
      };
      self.report_engine_gathering_error(transport, base, url, c, reason);
    }
    // RFC 8656 section 7.4, 437: "The client SHOULD pick another client transport address
    // and retry the Allocate request [...] The client SHOULD try three different client
    // transport addresses before giving up on this server." Over UDP the engine has the
    // application's sockets only: another UDP base of the transport, if there is one.
    if code == Some(ErrorCode(437))
      && carrier == Carrier::Udp
      && let (Some(base), Some(server)) = (base, server)
    {
      let tried = {
        let inner =
          self.streams.inner_mut().expect("streams inner initialized");
        inner.turn.mismatched.retain(|(_, _, until)| now < *until);
        inner.turn.mismatched.push((
          base,
          server,
          now + Duration::from_secs(120),
        ));
        inner
          .turn
          .mismatched
          .iter()
          .filter(|(_, s, _)| *s == server)
          .count()
      };
      let other = self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .udp_base(transport, server, |b| {
          self.turn_base_usable(transport, b)
            && !self
              .streams
              .inner()
              .expect("streams inner initialized")
              .turn
              .is_mismatched(b, server, now)
        })
        .is_some();
      if other && tried < 3 {
        debug!("{server}: 437 on {base}; allocating from another base");
        let link = &mut self
          .streams
          .inner_mut()
          .expect("streams inner initialized")
          .turn
          .links[index];
        link.client = None;
        link.server = None;
        link.link_local = None;
        link.race =
          Some(HappyEyeballs::new(vec![server], CONNECTION_ATTEMPT_DELAY));
        link.state = LinkState::Connecting;
        self.drive_turn_races(now);
        return;
      }
    }
    // RFC 8656 section 7.4: after a 400, 403, 441 or 442 "the client SHOULD NOT retry the
    // request with this server until it believes the problem has been fixed"; after a 401
    // to the credentials "the client SHOULD NOT send any further requests to this server
    // until it believes the problem has been fixed"; after a 440 "the client MUST NOT
    // retry"; and section 7.3, after an allocation of a family it did not ask for, "the
    // client MUST NOT ... retry" on that server "until it believes the mismatch has been
    // fixed". The client that saw it is dropped below and a later ICE generation makes a
    // new one, so the engine remembers the server itself.
    {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      let link = &inner.turn.links[index];
      let of_credentials =
        matches!(code, Some(ErrorCode(401)) | Some(ErrorCode(441)));
      let for_good = of_credentials
        || matches!(
          code,
          Some(ErrorCode(400))
            | Some(ErrorCode(403))
            | Some(ErrorCode(440))
            | Some(ErrorCode(442))
        )
        || link
          .client
          .as_ref()
          .is_some_and(turn::client::Client::answered_another_family);
      if for_good && let Some(server) = server {
        debug!(
          "TURN server {server} refused the allocation ({code:?}): not asked again"
        );
        let (username, password) =
          (link.url.username.clone(), link.url.password.clone());
        inner.turn.refused.push(TurnRefusal {
          server,
          username,
          password,
          of_credentials,
        });
      }
      // RFC 8656 section 7.3: an allocation the client cannot use is deleted with a Refresh
      // of LIFETIME 0, which the client sent; over UDP it is a transaction with
      // retransmissions, followed to its end as a release (`UdpRelease`) rather than dropped
      // with the client.
      let link = &mut inner.turn.links[index];
      if link.carrier == Carrier::Udp
        && code.is_none()
        && let (Some(base), Some(server)) = (link.link_local, server)
        && let Some(mut client) = link.client.take()
      {
        if client.poll_timeout().is_some() {
          let url = link.url_string();
          inner.turn.releases.push(UdpRelease {
            url,
            base,
            server,
            client,
            relay: None,
            signed: true,
            done: false,
          });
        } else {
          link.client = Some(client);
        }
      }
      // The connection (or association) to the refusing server is of no further use.
      let link = &mut inner.turn.links[index];
      if let LinkState::Open(id) = link.state {
        inner.table.close(id);
      }
      if let Some(mut dtls) = link.dtls.take() {
        let r = dtls.remote;
        let _ = dtls.endpoint.stop(now, r);
        dtls.flush(&mut self.pipeline_context.write_outs);
      }
      link.client = None;
      link.attempts.clear();
      for conn in std::mem::take(&mut link.data) {
        if let Some(id) = conn.stream() {
          inner.table.close(id);
        }
      }
    }
    let hold = match code {
      Some(ErrorCode(486)) | Some(ErrorCode(508)) => {
        Some(Duration::from_secs(60))
      }
      Some(ErrorCode(437)) => Some(Duration::from_secs(120)),
      _ => None,
    };
    if matches!(code, Some(ErrorCode(486)) | Some(ErrorCode(508)))
      && carrier == Carrier::Udp
      && let (Some(base), Some(server)) = (base, server)
    {
      self.fall_back_to_binding(now, transport, base, server);
    }
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    if let (Some(hold), Some(server)) = (hold, server) {
      debug!("TURN server {server} held back for {hold:?}");
      inner
        .turn
        .held_back
        .retain(|(a, until)| *a != server && now < *until);
      inner.turn.held_back.push((server, now + hold));
    }
    let link = &mut inner.turn.links[index];
    // RFC 8489 section 14.15: the ALTERNATE-SERVER names "a different STUN server"; one
    // that can be none (port 0, an unspecified, multicast, broadcast or IPv4-mapped
    // address, a loopback address from a server elsewhere) is not followed, and the link
    // goes on as after any other refusal.
    let original = server
      .map(|s| s.ip())
      .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    // RFC 8489 section 10: "If the client has been redirected to a server to which it has
    // already sent this request within the last five minutes, it MUST ignore the
    // redirection and consider the transaction to have failed."
    if code == Some(ErrorCode(300))
      && let Some(server) = server
    {
      link.redirect_guard.sent_to(server, now);
    }
    if code == Some(ErrorCode(300))
      && link.redirects < MAX_REDIRECTS
      && let turn::client::RequestError::Rejected(response) = &err
      && let Some(alternate) = response.alternate_server
      && stun::alternate::is_usable_alternate(alternate, original)
      && link.redirect_guard.follow(alternate, now)
    {
      debug!("{}: trying the alternate server {alternate}", link.url);
      link.redirects += 1;
      // RFC 8489 section 10: over TLS or DTLS, "If the attribute is found, the domain
      // MUST be used to validate the certificate ... If the attribute is not found, the
      // same domain that was used for the original request MUST be used." Only an
      // authenticated 300 gives one (`try_alternate`, section 14.8).
      if let Some(domain) = response
        .try_alternate
        .as_ref()
        .and_then(|t| t.domain.clone())
      {
        link.alternate_domain = Some(domain);
      }
      link.race = Some(HappyEyeballs::new(
        vec![alternate],
        CONNECTION_ATTEMPT_DELAY,
      ));
      link.state = LinkState::Connecting;
      self.drive_turn_races(now);
      return;
    }
    if let Some(next) = link.discovery.as_mut().map(|d| d.next_target()) {
      link.state = LinkState::Connecting;
      self.turn_discovery_next(index, next, now);
      self.drive_turn_races(now);
    } else {
      link.state = LinkState::Failed;
    }
  }

  /// Whether the selected pair of the link's transport has its relayed candidate as the
  /// local one.
  fn relay_in_use(&self, index: usize) -> bool {
    let Some(inner) = self.streams.inner() else {
      return false;
    };
    let link = &inner.turn.links[index];
    let Some(relay) = link.relay else {
      return false;
    };
    self
      .ice_transport_of(link.transport)
      .agent
      .get_selected_candidate_pair()
      .is_some_and(|(local, _)| {
        let addr = local.addr();
        link.is_relay(addr)
          || (link.relay_tcp && addr.ip() == relay.ip() && addr.port() == 9)
      })
  }

  /// RFC 6544 section 11.2: once ICE of a transport has completed, the connection to a TURN
  /// server whose relayed candidate the selected pair does not use is closed (it "MUST be
  /// kept open ... if a relayed candidate from the TURN server was selected"). Its
  /// allocation goes with it; a later ICE generation allocates again.
  pub(crate) fn close_settled_turn_links(&mut self) {
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for index in 0..link_len {
      let (id, transport) = {
        let link = &self
          .streams
          .inner()
          .expect("streams inner initialized")
          .turn
          .links[index];
        let LinkState::Open(id) = link.state else {
          continue;
        };
        if link.retiring {
          continue;
        }
        (id, link.transport)
      };
      // RFC 8445 section 8.3.1: three seconds after the pair was selected.
      let completed = self.ice_settled(transport);
      let (relay, relay_tcp) = {
        let link = &self
          .streams
          .inner()
          .expect("streams inner initialized")
          .turn
          .links[index];
        if !completed || link.relay.is_none() || self.relay_in_use(index) {
          continue;
        }
        (link.relay, link.relay_tcp)
      };
      // webrtc-extensions 7: freeing the relayed candidate removes its pairs first, as a
      // cancelable proposal under `with_candidate_pair_proposals` (`pair_removal`); a
      // cancelled one keeps the link.
      let carries = |local: &ice::candidate::Candidate,
                     _: &ice::candidate::Candidate| {
        relay.is_some_and(|relay| {
          let addr = local.addr();
          addr == relay
            || (relay_tcp && addr.ip() == relay.ip() && addr.port() == 9)
        })
      };
      if !self.remove_freed_pairs(transport, carries) {
        continue;
      }
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      let link = &mut inner.turn.links[index];
      debug!(
        "{}: ICE completed without its relayed candidate: closed",
        link.url
      );
      for conn in std::mem::take(&mut link.data) {
        if let Some(id) = conn.stream() {
          inner.table.close(id);
        }
      }
      link.state = LinkState::Released;
      link.client = None;
      link.relay = None;
      link.relay_more.clear();
      link.attempts.clear();
      link.permitted.clear();
      inner.table.close(id);
    }
  }

  /// TURN messages read from a link.
  pub(crate) fn turn_messages(
    &mut self,
    now: Instant,
    id: StreamId,
    messages: Vec<Vec<u8>>,
  ) {
    let Some(index) =
      self.streams.inner().and_then(|s| s.turn.link_of_stream(id))
    else {
      return;
    };
    let link = &mut self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .links[index];
    let (Some(server), Some(local)) = (link.server, link.link_local) else {
      return;
    };
    if let Some(client) = link.client.as_mut() {
      for message in messages {
        if let Err(err) = client.handle_read(TaggedBytesMut {
          now,
          transport: tcp_context(local, server),
          message: BytesMut::from(&message[..]),
        }) {
          debug!("TURN message from {server}: {err}");
        }
      }
    }
    self.pump_turn(now);
  }

  /// Moves what the TURN clients have to send onto their connections and acts on their
  /// events.
  pub(crate) fn pump_turn(&mut self, now: Instant) {
    if self.streams.inner.is_none() {
      return;
    }
    self.pump_udp_attempts(now);
    let mut inbound = vec![];
    let mut announce = vec![];
    let mut peers_ready = vec![];
    let mut failed_peers = vec![];
    let mut refused = vec![];
    let mut lost: Vec<usize> = vec![];
    let mut rejected = vec![];
    let mut accepted = vec![];
    {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      for index in 0..inner.turn.links.len() {
        let link = &mut inner.turn.links[index];
        let id = match link.state {
          LinkState::Open(id) => Some(id),
          LinkState::OpenDtls | LinkState::OpenUdp => None,
          _ => continue,
        };
        let link_url = link.url_string();
        let Some(client) = link.client.as_mut() else {
          continue;
        };
        let mut granted = vec![];
        let mut bind_failed: Vec<SocketAddr> = vec![];
        while let Some(event) = client.poll_event() {
          match event {
            turn::client::Event::AllocateResponse(_, relayed) => {
              link.relay = Some(relayed);
              announce.push(index);
              // RFC 8489 section 9.2.3.2: what the server accepted is cached for
              // the connection's later allocations to it.
              if let Some(cached) = client.cached_credential() {
                accepted.push(cached);
              }
            }
            turn::client::Event::AllocateError(_, err) => {
              debug!("TURN allocation on {} refused: {err:?}", link.url);
              refused.push((index, err));
            }
            // Before the allocation the only request out is the Allocate: one that
            // timed out (a silent server, or one whose only answer was an unsigned
            // 400, RFC 8489 section 9.2.5) is that server's failure, as a refusal is.
            turn::client::Event::TransactionTimeout(_)
              if link.relay.is_none() =>
            {
              debug!("TURN allocation on {} timed out", link.url);
              refused.push((
                index,
                turn::client::RequestError::Failed(
                  shared::error::Error::ErrTimeout,
                ),
              ));
            }
            turn::client::Event::AllocationLost(_, err) => {
              debug!("TURN allocation on {} lost: {err:?}", link.url);
              rejected.push((
                link_url.clone(),
                link.relay,
                "Refresh",
                err.code(),
              ));
              // RFC 8656 section 12.3 (a 400 to a ChannelBind: "delete the allocation
              // and start afresh with a new allocation"), and any allocation lost:
              // `turn_allocation_lost` starts the link over when its relayed
              // candidate carries the session.
              lost.push(index);
            }
            turn::client::Event::RefreshError(relay, err) => {
              debug!("TURN Refresh on {} refused: {err:?}", link.url);
              rejected.push((
                link_url.clone(),
                Some(relay),
                "Refresh",
                err.code(),
              ));
            }
            turn::client::Event::PermissionLost(relay, _, err) => {
              rejected.push((
                link_url.clone(),
                Some(relay),
                "CreatePermission",
                err.code(),
              ));
            }
            turn::client::Event::ChannelBindError(relay, peer, err) => {
              rejected.push((
                link_url.clone(),
                Some(relay),
                "ChannelBind",
                err.code(),
              ));
              bind_failed.push(peer);
            }
            turn::client::Event::CreatePermissionResponse(_, peer) => {
              granted.push(peer.ip());
            }
            turn::client::Event::CreatePermissionError(_, err) => {
              debug!("TURN permission refused: {err:?}");
              rejected.push((
                link_url.clone(),
                link.relay,
                "CreatePermission",
                err.code(),
              ));
            }
            turn::client::Event::DataIndicationOrChannelData(_, peer, data) => {
              // On the relayed address of the peer's family.
              let relay = link
                .relay_more
                .iter()
                .copied()
                .find(|r| r.is_ipv6() == peer.is_ipv6())
                .or(link.relay);
              if let Some(relay) = relay {
                inbound.push((link.transport, relay, peer, data));
              }
            }
            turn::client::Event::ConnectResponse(_, peer, connection_id) => {
              peers_ready.push((index, peer, connection_id, false));
            }
            turn::client::Event::ConnectionAttempt(_, peer, connection_id) => {
              peers_ready.push((index, peer, connection_id, true));
            }
            turn::client::Event::ConnectError(_, peer, err) => {
              debug!("TURN Connect to {peer}: {err:?}");
              failed_peers.push((index, peer));
            }
            _ => {}
          }
        }
        // A dual allocation (`EngineTurn::allocate_options`): its second relayed address.
        if announce.last() == Some(&index)
          && let (Some(relay), Some(client)) =
            (link.relay, link.client.as_mut())
          && let Ok(r) = client.relay(relay)
        {
          link.relay_more = r
            .relayed_addrs()
            .into_iter()
            .filter(|a| *a != relay)
            .collect();
        }
        // Data held for its channel: as ChannelData once the channel is bound; as Send
        // indications when the server refused the channel (RFC 8656 section 12: a channel
        // is optional).
        if let (Some(relay), Some(client)) = (link.relay, link.client.as_mut())
          && !link.channel_held.is_empty()
        {
          for (peer, data) in std::mem::take(&mut link.channel_held) {
            let Ok(mut r) = client.relay(relay) else {
              continue;
            };
            if r.channel_ready(now, peer) {
              let _ = r.send_to(now, &data, peer);
            } else if bind_failed.contains(&peer) {
              let _ = r.send_indication_to(now, &data, peer);
            } else {
              link.channel_held.push((peer, data));
            }
          }
        }
        if let (Some(relay), Some(client)) = (link.relay, link.client.as_mut())
        {
          for ip in granted {
            for (peer, data) in link.held.remove(&ip).unwrap_or_default() {
              // Held for the permission: sent before a pair through the relay
              // can be selected, so as a Send indication (`turn_channel_wanted`).
              if let Ok(mut r) = client.relay(relay) {
                let _ = r.send_indication_to(now, &data, peer);
              }
            }
          }
        }
        if let Some(client) = link.client.as_mut() {
          while let Some(transmit) = client.poll_write() {
            match (id, link.dtls.as_mut()) {
              (Some(id), _) => {
                let _ = inner.table.send(id, &transmit.message);
              }
              (None, Some(dtls)) => {
                let remote = dtls.remote;
                if let Err(err) =
                  dtls.endpoint.write(now, remote, &transmit.message)
                {
                  debug!("TURN over DTLS to {remote}: {err}");
                }
                dtls.flush(&mut self.pipeline_context.write_outs);
              }
              (None, None) if link.carrier == Carrier::Udp => {
                if let (Some(base), Some(server)) =
                  (link.link_local, link.server)
                {
                  self.pipeline_context.write_outs.push_back(TaggedBytesMut {
                    now,
                    transport: udp_context(base, server),
                    message: transmit.message,
                  });
                }
              }
              (None, None) => {}
            }
          }
        }
      }
      for cached in accepted {
        inner.turn.remember_turn_credential(cached);
      }
    }
    let announced = !announce.is_empty();
    for index in announce {
      self.announce_relay_candidate(index);
    }
    // A link waiting for its server's first allocation (`extra_base`) can go on.
    if announced {
      self.drive_turn_races(now);
    }
    for (index, peer, connection_id, attempt) in peers_ready {
      self.turn_tcp_peer_ready(index, peer, connection_id, attempt);
    }
    for (index, peer) in failed_peers {
      self.turn_tcp_connect_failed(now, index, peer);
    }
    // A request the server finally refused (the client retried a 401 / 438 already):
    // the application hears of it, a REST credential that expired, say.
    for (url, relay, method, code) in rejected {
      if let Some(code) = code {
        self.pipeline_context.event_outs.push_back(
                    crate::peer_connection::event::RTCPeerConnectionEvent::OnTurnRequestRejected {
                        url,
                        relay,
                        method,
                        error_code: code.0,
                    },
                );
      }
    }
    for (index, err) in refused {
      self.turn_allocate_refused(now, index, err);
    }
    for index in lost {
      // The control connection, still open, is of no further use.
      if let Some(inner) = self.streams.inner_mut()
        && let LinkState::Open(id) = inner.turn.links[index].state
      {
        inner.table.close(id);
      }
      self.turn_allocation_lost(now, index);
    }
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for index in 0..link_len {
      self.pump_turn_data(now, index);
    }
    for (transport, relay, peer, data) in inbound {
      // On the transport the relayed candidate is of.
      self.pipeline_context.observe(now);
      self.read_on_transport(
        transport,
        TaggedBytesMut {
          now,
          transport: TransportContext {
            local_addr: relay,
            peer_addr: peer,
            transport_protocol: TransportProtocol::UDP,
            ecn: None,
          },
          message: data,
        },
      );
    }
    self.finish_deferred_gathering();
  }

  /// Announces again the relayed candidates of `transport`'s links that have an allocation
  /// (a pool filtered by a new candidate policy: the candidate is made under the policy in
  /// force, its related address hidden under `relay`).
  pub(crate) fn announce_relay_candidates_of(
    &mut self,
    transport: TransportId,
  ) {
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for index in 0..link_len {
      let ready = self.streams.inner().is_some_and(|s| {
        let link = &s.turn.links[index];
        link.transport == transport && link.relay.is_some() && !link.retiring
      });
      if ready {
        self.announce_relay_candidate(index);
      }
    }
  }

  /// The relayed address(es) of `transport`'s links that have an allocation, with whether
  /// each is a TCP allocation's.
  pub(crate) fn relays_of(
    &self,
    transport: TransportId,
  ) -> Vec<(SocketAddr, bool)> {
    let Some(inner) = self.streams.inner() else {
      return vec![];
    };
    inner
      .turn
      .links
      .iter()
      .filter(|l| l.transport == transport && !l.retiring)
      .filter_map(|l| l.relay.map(|r| (r, l.relay_tcp)))
      .collect()
  }

  fn announce_relay_candidate(&mut self, index: usize) {
    let (relay, local, url, protocol, transport, kinds) = {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      let link = &inner.turn.links[index];
      let (Some(relay), Some(local)) = (link.relay, link.link_local) else {
        return;
      };
      let (url, protocol, transport) =
        (link.url_string(), link.protocol(), link.transport);
      let relays: Vec<SocketAddr> = link.relays().collect();
      let relay_tcp = link.relay_tcp;
      // A TCP allocation: a passive relayed candidate, and on port 9 an active one (RFC
      // 6544 sections 4.5 and 5.5). A UDP allocation: one per relayed address (two of a dual
      // allocation, `EngineTurn::allocate_options`).
      let kinds: Vec<(IpAddr, &str, u16, Option<ice::tcp_type::TcpType>)> =
        if relay_tcp {
          vec![
            (
              relay.ip(),
              "tcp",
              relay.port(),
              Some(ice::tcp_type::TcpType::Passive),
            ),
            (relay.ip(), "tcp", 9, Some(ice::tcp_type::TcpType::Active)),
          ]
        } else {
          link
            .relays()
            .map(|r| (r.ip(), "udp", r.port(), None))
            .collect()
        };
      if !relay_tcp {
        for r in &relays {
          inner.turn.dead_relays.remove(r);
        }
      }
      // A relayed address given again is a live candidate, not one of a lost address.
      inner.lost_relays.retain(|(a, _)| {
        !relays
          .iter()
          .any(|r| r.ip() == a.ip() && (r.port() == a.port() || a.port() == 9))
      });
      (relay, local, url, protocol, transport, kinds)
    };
    for (ip, network, port, tcp_type) in kinds {
      let candidate = ice::candidate::candidate_relay::CandidateRelayConfig {
        base_config: ice::candidate::CandidateConfig {
          network: network.to_owned(),
          address: ip.to_string(),
          port,
          component: 1,
          ..Default::default()
        },
        rel_addr: local.ip().to_string(),
        rel_port: local.port(),
        ..Default::default()
      }
      .new_candidate_relay()
      .and_then(|mut c| {
        if let Some(tcp_type) = tcp_type {
          c.set_tcp_type(tcp_type);
        }
        crate::peer_connection::transport::RTCIceCandidate::from(&c).to_json()
      });
      match candidate {
        Ok(init) => {
          let value = init
            .candidate
            .strip_prefix("candidate:")
            .unwrap_or(&init.candidate)
            .to_owned();
          if let Err(err) = self.add_engine_local_candidate(
            transport,
            &value,
            Some(&url),
            Some(protocol),
          ) {
            debug!("relayed candidate {relay} not added: {err}");
          }
          let ufrag = self
            .ice_transport_of(transport)
            .agent
            .get_local_credentials()
            .ufrag
            .clone();
          self
            .streams
            .inner_mut()
            .expect("streams inner initialized")
            .turn
            .links[index]
            .announced_ufrag = Some(ufrag);
        }
        Err(err) => debug!("relayed candidate {relay} not made: {err}"),
      }
    }
  }

  /// Sends a datagram the agent wrote from a relayed candidate through its TURN link: at
  /// once with a permission for the peer, else after one is created (RFC 8656 section 9).
  pub(crate) fn send_via_turn(&mut self, index: usize, msg: TaggedBytesMut) {
    if self.streams.inner.is_none() {
      return;
    }
    let now = msg.now.max(self.pipeline_context.now);
    let peer = msg.transport.peer_addr;
    let channel = self.turn_channel_wanted(index, peer);
    let link = &mut self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .links[index];
    let (Some(relay), Some(client)) = (link.relay, link.client.as_mut()) else {
      return;
    };
    let Ok(mut r) = client.relay(relay) else {
      return;
    };
    // Data, not a STUN check (RFC 7983: 0 to 3), for a peer whose channel is not bound yet.
    let wait_for_channel = channel
      && msg.message.first().is_some_and(|b| *b > 3)
      && !r.channel_ready(now, peer);
    let sent = if wait_for_channel {
      r.bind_channel(now, peer)
    } else if channel {
      r.send_to(now, &msg.message, peer)
    } else {
      r.send_indication_to(now, &msg.message, peer)
    };
    if wait_for_channel
      && sent.is_ok()
      && link.channel_held.len() < MAX_HELD_FOR_CHANNEL
    {
      link.channel_held.push((peer, msg.message.to_vec()));
    }
    match sent {
      Ok(()) => {}
      Err(shared::error::Error::ErrNoPermission) => {
        let first = !link.held.contains_key(&peer.ip());
        let held = link.held.entry(peer.ip()).or_default();
        if held.len() < MAX_HELD_PER_PEER {
          held.push((peer, msg.message.to_vec()));
        }
        if first && let Ok(mut r) = client.relay(relay) {
          let _ = r.create_permission(now, peer);
        }
      }
      Err(err) => debug!("TURN send to {peer}: {err}"),
    }
    self.pump_turn(now);
  }

  /// Whether what link `index` relays to `peer` may go on a TURN channel: only once ICE of
  /// its transport has selected the pair from the link's relayed candidate to `peer`. RFC
  /// 8445 section 7.2.1: "it is RECOMMENDED that the agent defer creation of a TURN channel
  /// until ICE completes", and section 12.1 (RECOMMENDED) then binds one to the remote
  /// candidate of the selected pair. Until then the checks, and anything else relayed, go
  /// as Send indications, which need a permission only.
  fn turn_channel_wanted(&self, index: usize, peer: SocketAddr) -> bool {
    let Some(inner) = self.streams.inner() else {
      return false;
    };
    let link = &inner.turn.links[index];
    if link.relay.is_none() {
      return false;
    }
    self
      .ice_transport_of(link.transport)
      .agent
      .get_selected_candidate_pair()
      .is_some_and(|(local, remote)| {
        link.is_relay(local.addr()) && remote.addr() == peer
      })
  }

  /// A new DTLS association needs a new 3-tuple (RFC 8842 section 5.1), the relayed one
  /// included: each link of the active transport that holds an allocation is kept retiring
  /// and a fresh link allocates for the new ICE generation, which announces the relayed
  /// candidate of the new allocation (make before break, from a base the new association
  /// needs). The retiring link's allocation still carries the data of the path the restart
  /// replaces (RFC 8445 section 9: "during the restart, data can continue to be sent using
  /// existing data sessions"; RFC 8842 section 5.5: "each endpoint needs to be prepared to
  /// receive data on both the new and old DTLS associations as long as both are alive") and
  /// is refreshed (RFC 8445 section 5.1.1.4) until the new generation's pair has taken the
  /// data over, then released (`release_retired_turn_links`: over UDP a Refresh of LIFETIME
  /// 0, RFC 8656 section 8.2; over TCP, TLS and DTLS its connection closes).
  ///
  /// On the offerer the restart is a local offer's, not answered yet: a rollback would take
  /// it back, and "Any resources or candidates that were allocated by the abandoned local
  /// description are discarded" (RFC 9429 section 5.7) while the session before it goes on,
  /// so the retiring allocations are also held for that (`restart_uncommitted`); the answer
  /// commits the restart, and a rollback drops the fresh links and brings the retiring ones
  /// back (`revert_turn_generation`). On the answerer the restart is the answer's, committed
  /// as it is applied (RFC 9429 section 5.7: "once the answerer has performed
  /// setLocalDescription with its answer, this cannot be rolled back"): the retiring link is
  /// marked `retired_at_answer`, and its 5-tuple is held for the data it carries while the
  /// application may still gather a base for the new association
  /// (`five_tuple_kept_for_data`). Before, the answerer deleted its allocation here and
  /// allocated again on the same link, dropping the relayed path the data still ran on
  /// before the new generation had a pair (break before make), and a link made for the base
  /// the application then gathered allocated too: two new allocations on that side.
  pub(crate) fn reallocate_turn_links_of_active_transport(&mut self) {
    if self.streams.inner.is_none() {
      return;
    }
    let transport = self.pipeline_context.transports.active_id();
    let retired_at_answer = !self.restart_uncommitted(transport);
    let ufrag = self
      .ice_transport_of(transport)
      .agent
      .get_local_credentials()
      .ufrag
      .clone();
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    let mut fresh = vec![];
    for l in
      inner.turn.links.iter_mut().filter(|l| {
        l.transport == transport && l.relay.is_some() && !l.retiring
      })
    {
      debug!(
        "{}: a new DTLS association: kept retiring, allocating anew",
        l.url
      );
      l.retiring = true;
      l.retired_for = Some(ufrag.clone());
      l.retired_at_answer = retired_at_answer;
      let mut link =
        TurnLink::pending(transport, l.url.clone(), l.carrier, l.relay_tcp);
      link.created_for = Some(ufrag.clone());
      fresh.push(link);
    }
    inner.turn.links.extend(fresh);
  }

  /// Closes links taken out of the engine (their server left the list a new generation
  /// took): their connections end, a DTLS association says close_notify, an allocation
  /// over UDP is deleted.
  fn close_turn_links(&mut self, mut links: Vec<TurnLink>) {
    if links.is_empty() {
      return;
    }
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let now = self.pipeline_context.now;
    let out = &mut self.pipeline_context.write_outs;
    let releases = &mut inner.turn.releases;
    let mut ended = vec![];
    for l in links.iter_mut() {
      ended.extend(l.attempts.iter().copied());
      ended.extend(l.data.iter().filter_map(|c| c.stream()));
      for a in l.dtls.iter_mut().chain(l.dtls_attempts.iter_mut()) {
        let _ = a.endpoint.close(now);
        a.flush(out);
      }
      release_udp_allocation(l, now, out, releases);
    }
    for id in ended {
      inner.table.close(id);
    }
  }

  /// Takes the links of `transport` out of the engine and closes them (allocations over UDP
  /// deleted with a Refresh of LIFETIME 0, RFC 8656 section 8.1), and forgets the servers its
  /// generation took when `regather`, so that its links are made again from the
  /// configuration's list (otherwise none is made again for the generation): a discarded
  /// candidate pool (`candidate_pool`). Returns the relayed addresses the links had, and
  /// whether each was a TCP allocation's.
  pub(crate) fn forget_turn_links_of(
    &mut self,
    transport: TransportId,
    regather: bool,
  ) -> Vec<(SocketAddr, bool)> {
    let Some(inner) = self.streams.inner_mut() else {
      return vec![];
    };
    let mut gone = vec![];
    let mut i = 0;
    while i < inner.turn.links.len() {
      if inner.turn.links[i].transport == transport
        && !inner.turn.links[i].retiring
      {
        gone.push(inner.turn.links.remove(i));
      } else {
        i += 1;
      }
    }
    let relays = gone
      .iter()
      .filter_map(|l| l.relay.map(|r| (r, l.relay_tcp)))
      .collect();
    self.close_turn_links(gone);
    if regather && let Some(inner) = self.streams.inner_mut() {
      // The UDP bases stay: they are the application's host candidates, which the pool
      // gathers from again.
      inner.turn.made_for.remove(&transport);
      inner.turn.servers.forget(transport);
    }
    let now = self.pipeline_context.now;
    self.pump_turn_releases(now);
    relays
  }

  /// Releases every link of `on` (a Refresh of LIFETIME 0 over UDP, RFC 8656 section 8.1;
  /// the connection's end otherwise) and forgets the servers its generation took: the
  /// gathering of a rolled-back first local offer is discarded (RFC 9429 section 5.7), and
  /// the next local description makes its links anew.
  pub(crate) fn release_turn_links_of(&mut self, on: TransportId) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let mut gone = vec![];
    let mut i = 0;
    while i < inner.turn.links.len() {
      if inner.turn.links[i].transport == on {
        gone.push(inner.turn.links.remove(i));
      } else {
        i += 1;
      }
    }
    self.close_turn_links(gone);
    if let Some(inner) = self.streams.inner_mut() {
      inner.turn.made_for.remove(&on);
      inner.turn.udp_bases.retain(|(t, _)| *t != on);
      inner.turn.servers.forget(on);
    }
  }

  /// Drops the links of transports a description removed, and their connections.
  pub(crate) fn release_removed_turn_links(&mut self) {
    if self.streams.inner.is_none() {
      return;
    }
    let ids = self.pipeline_context.transports.ids();
    let mut ended = vec![];
    let now = self.pipeline_context.now;
    let out = &mut self.pipeline_context.write_outs;
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    let releases = &mut inner.turn.releases;
    inner.turn.links.retain_mut(|l| {
      let kept = ids.contains(&l.transport);
      if !kept {
        ended.extend(l.attempts.iter().copied());
        ended.extend(l.data.iter().filter_map(|c| c.stream()));
        // A DTLS association says close_notify; an allocation over UDP is deleted.
        for a in l.dtls.iter_mut().chain(l.dtls_attempts.iter_mut()) {
          let _ = a.endpoint.close(now);
          a.flush(out);
        }
        release_udp_allocation(l, now, out, releases);
      }
      kept
    });
    inner.turn.made_for.retain(|t| ids.contains(t));
    inner.turn.servers.retain_transports(&ids);
    inner.turn.udp_bases.retain(|(t, _)| ids.contains(t));
    for id in ended {
      inner.table.close(id);
    }
  }

  /// The TURN clients' and races' next timer.
  pub(crate) fn turn_poll_timeout(&mut self) -> Option<Instant> {
    let now = self.pipeline_context.now;
    let mut next: Option<Instant> = {
      let inner = self.streams.inner_mut()?;
      // A first attempt held by the Ta gate is due when the gate opens.
      let mut next: Option<Instant> = inner.srflx.ta_gate().filter(|gate| {
        *gate > now
          && inner.turn.links.iter().any(|l| {
            l.state == LinkState::Connecting
              && l.attempts.is_empty()
              && l.udp_attempts.is_empty()
              && l.dtls_attempts.is_empty()
              && l.client.is_none()
          })
      });
      for link in inner.turn.links.iter_mut() {
        let t = match link.state {
          LinkState::Discovering(_) => {
            link.discovery.as_ref().and_then(|d| d.poll_timeout())
          }
          LinkState::Connecting => link
            .race
            .as_ref()
            .and_then(HappyEyeballs::poll_timeout)
            .into_iter()
            .chain(
              link
                .dtls_attempts
                .iter()
                .filter_map(|a| a.endpoint.poll_timeout(&a.remote)),
            )
            .chain(
              link
                .udp_attempts
                .iter_mut()
                .filter_map(|a| a.client.poll_timeout()),
            )
            .min(),
          LinkState::Open(_) | LinkState::OpenUdp => {
            link.client.as_mut().and_then(|c| c.poll_timeout())
          }
          LinkState::OpenDtls => link
            .client
            .as_mut()
            .and_then(|c| c.poll_timeout())
            .into_iter()
            .chain(
              link
                .dtls
                .as_ref()
                .and_then(|a| a.endpoint.poll_timeout(&a.remote)),
            )
            .min(),
          _ => None,
        };
        if let Some(t) = t {
          next = Some(next.map_or(t, |n| n.min(t)));
        }
      }
      next
    };
    if let Some(t) = self.turn_data_poll_timeout() {
      next = Some(next.map_or(t, |n| n.min(t)));
    }
    if let Some(t) = self.turn_releases_poll_timeout() {
      next = Some(next.map_or(t, |n| n.min(t)));
    }
    // The end of a reallocation delay an Allocate waits for.
    if let Some(inner) = self.streams.inner() {
      let turn = &inner.turn;
      let waits = |base: SocketAddr, server: SocketAddr| {
        turn.links.iter().any(|l| {
          l.udp_attempts
            .iter()
            .any(|a| !a.sent && a.base == base && a.remote == server)
        })
      };
      if let Some(t) = turn
        .freed
        .iter()
        .filter(|(b, s, _)| waits(*b, *s))
        .map(|(_, _, at)| *at)
        .min()
      {
        next = Some(next.map_or(t, |n| n.min(t)));
      }
    }
    next
  }

  /// Fires the TURN clients' and races' timers.
  pub(crate) fn turn_handle_timeout(&mut self, now: Instant) {
    if self.streams.inner.is_none() {
      return;
    }
    // A DTLS link whose base was added before the local description starts now.
    self.start_turn_links();
    self.turn_releases_handle_timeout(now);
    self.start_waiting_udp_attempts(now);
    if self.streams.inner().is_none_or(|s| s.turn.links.is_empty()) {
      return;
    }
    {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      for link in inner.turn.links.iter_mut() {
        if let (
          LinkState::Open(_) | LinkState::OpenDtls | LinkState::OpenUdp,
          Some(client),
        ) = (link.state, link.client.as_mut())
          && let Err(err) = client.handle_timeout(now)
        {
          debug!("TURN client timer: {err}");
        }
        for a in link.udp_attempts.iter_mut() {
          if a.client.poll_timeout().is_some_and(|t| t <= now)
            && let Err(err) = a.client.handle_timeout(now)
          {
            debug!("TURN Allocate to {}: {err}", a.remote);
          }
        }
      }
      // An Allocate that lost its race and was never answered is forgotten.
      inner.turn.udp_losers.retain_mut(|l| {
        l.client
          .poll_timeout()
          .is_some_and(|t| t + LOSER_GRACE > now)
      });
    }
    self.turn_dtls_timeouts(now);
    self.turn_data_handle_timeout(now);
    // A records query the driver did not answer counts as empty.
    let unanswered: Vec<u64> = self
      .streams
      .inner()
      .map(|s| {
        s.turn
          .links
          .iter()
          .filter_map(|l| match l.state {
            LinkState::Discovering(q)
              if l.discovery.as_ref().is_some_and(|d| d.timed_out(now)) =>
            {
              Some(q)
            }
            _ => None,
          })
          .collect()
      })
      .unwrap_or_default();
    for query in unanswered {
      self.turn_records(query, &[]);
    }
    self.drive_turn_races(now);
    self.pump_turn(now);
    self.release_retired_turn_links();
  }

  /// Raises `icecandidateerror` (W3C webrtc-pc 4.8.3) for a server the engine gathers from
  /// itself: `base`, the local address it used (left out when no candidate exposes it),
  /// the server's URL, its STUN error code or 701.
  pub(crate) fn report_engine_gathering_error(
    &mut self,
    transport: TransportId,
    base: Option<SocketAddr>,
    url: String,
    error_code: u16,
    error_text: String,
  ) {
    let error = crate::peer_connection::event::RTCPeerConnectionIceErrorEvent {
      address: base.map(|b| b.ip().to_string()).unwrap_or_default(),
      port: base.map_or(0, |b| b.port()),
      url,
      error_code,
      error_text,
      ice_transport: Some(self.ice_transport_of(transport).id),
    };
    if let Err(err) = self.report_ice_candidate_error(error) {
      debug!("icecandidateerror not raised: {err}");
    }
  }

  /// Whether the relayed candidate of `link` is the local end of the path the agent of its
  /// transport sends data on, or still takes data on (the path an ICE restart replaced, for
  /// `RETIRED_MEDIA_PATH_GRACE` after the restart selected its pair).
  /// Whether `transport` has an ICE restart a local offer applied and no answer has
  /// committed yet: a rollback of the offer would take it back (RFC 9429 section 5.7).
  fn restart_uncommitted(&self, transport: TransportId) -> bool {
    self
      .ice_transport_of(transport)
      .gathering_before_local_restart
      .is_some()
  }

  /// RFC 9429 section 5.7: "Any resources or candidates that were allocated by the abandoned
  /// local description are discarded". The local offer that began generation `abandoned` of
  /// `transport` was rolled back and `restored` is its generation again. Its servers are the
  /// ones `restored` took; the links that generation retired gather again for it as before;
  /// the allocations made for the abandoned generation are released (a Refresh of LIFETIME
  /// 0 over UDP, RFC 8656 section 8.1; the connection's end over TCP / TLS; close_notify over
  /// DTLS): the links made for it, the links of a server the restored list does not take,
  /// and a link that allocated again for it (one released once ICE had completed). Their
  /// relayed candidates are not announced for the restored generation.
  pub(crate) fn revert_turn_generation(
    &mut self,
    transport: TransportId,
    abandoned: &str,
    restored: &str,
  ) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    inner.turn.servers.revert(transport, abandoned, restored);
    let servers: Vec<Url> = inner
      .turn
      .servers
      .taken_by(transport)
      .map(<[Url]>::to_vec)
      .unwrap_or_default();
    let mut dropped = vec![];
    let mut again = vec![];
    let mut i = 0;
    while i < inner.turn.links.len() {
      let l = &mut inner.turn.links[i];
      if l.transport != transport {
        i += 1;
        continue;
      }
      if l.retiring {
        if l.retired_for.as_deref() == Some(abandoned) {
          l.retiring = false;
          l.retired_for = None;
        }
        i += 1;
        continue;
      }
      let made_for_abandoned = l.created_for.as_deref() == Some(abandoned);
      let listed = servers.iter().any(|u| same_url(u, &l.url));
      if made_for_abandoned || !listed {
        dropped.push(inner.turn.links.remove(i));
        continue;
      }
      if l.generation.as_deref() == Some(abandoned) {
        again.push(i);
      } else if l.announced_ufrag.as_deref() == Some(abandoned) {
        // Announced again for the abandoned generation: the restored session holds
        // the candidate already (`Agent::revert_restart`).
        l.announced_ufrag = Some(restored.to_owned());
      }
      i += 1;
    }
    if !dropped.is_empty() {
      debug!(
        "{} TURN link(s) of a rolled-back ICE generation released",
        dropped.len()
      );
    }
    self.close_turn_links(dropped);
    for i in again {
      debug!(
        "{}: allocated for a rolled-back ICE generation: released",
        self
          .streams
          .inner()
          .expect("streams inner initialized")
          .turn
          .links[i]
          .url
      );
      self.release_turn_link_in_place(i);
      let l = &mut self
        .streams
        .inner_mut()
        .expect("streams inner initialized")
        .turn
        .links[i];
      // Released as it was for the restored generation; a later one allocates again.
      l.announced_ufrag = Some(restored.to_owned());
      l.generation = Some(restored.to_owned());
    }
  }

  fn turn_relay_carries_data(&self, link: &TurnLink) -> bool {
    let Some(relay) = link.relay else {
      return false;
    };
    let agent = &self.ice_transport_of(link.transport).agent;
    [agent.media_path(), agent.retired_media_path()]
      .into_iter()
      .flatten()
      .any(|p| {
        link.is_relay(p.local_addr)
          || (link.relay_tcp
            && p.local_addr.ip() == relay.ip()
            && p.local_addr.port() == 9)
      })
  }

  /// `base` is a local address the host no longer has (`withdraw_local_candidates_of_base`).
  /// The links whose allocation was made through it (from `base` over UDP or DTLS, or, on
  /// the transports in `address_gone`, over a TCP or TLS connection from its IP address) are
  /// let go as `release_turn_link_in_place` does (one Refresh of LIFETIME 0 over UDP,
  /// close_notify over DTLS, the connection's end over TCP or TLS), their relayed candidates
  /// are withdrawn and what the agent still writes from them goes nowhere; Allocates under
  /// way from `base` are dropped. Nothing is retransmitted from an address the host no longer
  /// has (libwebrtc's `TurnPort` sends its Refresh of LIFETIME 0 once when its port goes): the
  /// releases from `base` end at once (`OnTurnAllocationReleased`), and `base` is no longer a
  /// base links start from, so a later ICE generation allocates from another one. Returns how
  /// many relayed candidates were withdrawn.
  pub(crate) fn let_go_of_turn_through(
    &mut self,
    base: SocketAddr,
    address_gone: &[TransportId],
  ) -> usize {
    if self.streams.inner.is_none() {
      return 0;
    }
    let now = self.pipeline_context.now;
    let through = |l: &TurnLink| {
      if l.on_datagrams() {
        (l.link_local == Some(base) && (l.client.is_some() || l.dtls.is_some()))
          || l.udp_attempts.iter().any(|a| a.base == base)
          || l.dtls_attempts.iter().any(|a| a.base == base)
      } else {
        address_gone.contains(&l.transport)
          && l.link_local.is_some_and(|local| local.ip() == base.ip())
          && (l.client.is_some() || matches!(l.state, LinkState::Open(_)))
      }
    };
    let mut withdrawn = 0;
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for i in 0..link_len {
      let Some((transport, tcp, relays)) = self.streams.inner().and_then(|s| {
        let l = &s.turn.links[i];
        if !through(l) {
          return None;
        }
        debug!(
          "{}: made through {base}, which the host no longer has: released",
          l.url
        );
        Some((l.transport, l.relay_tcp, l.relays().collect::<Vec<_>>()))
      }) else {
        continue;
      };
      for relay in relays {
        let targets = if tcp {
          vec![
            (relay, TransportProtocol::TCP),
            (SocketAddr::new(relay.ip(), 9), TransportProtocol::TCP),
          ]
        } else {
          if let Some(inner) = self.streams.inner_mut() {
            inner.turn.dead_relays.insert(relay);
          }
          vec![(relay, TransportProtocol::UDP)]
        };
        for (addr, protocol) in targets {
          if let Some(inner) = self.streams.inner_mut()
            && !inner.lost_relays.contains(&(addr, protocol))
          {
            inner.lost_relays.push((addr, protocol));
          }
          withdrawn += usize::from(self.with_transport(transport, |pc| {
            pc.ice_transport_mut()
              .agent
              .withdraw_local_candidate(now, addr, protocol)
          }));
        }
      }
      self.release_turn_link_in_place(i);
      let l = &mut self
        .streams
        .inner_mut()
        .expect("streams inner initialized")
        .turn
        .links[i];
      // Not brought back by a rollback (`revert_turn_generation`): its allocation is gone.
      l.retired_for = None;
    }
    if let Some(inner) = self.streams.inner_mut() {
      inner
        .turn
        .links
        .retain(|l| !(l.retiring && l.state == LinkState::Released));
      inner.turn.udp_losers.retain(|a| a.base != base);
      inner.turn.udp_bases.retain(|(_, b)| *b != base);
      for r in inner.turn.releases.iter_mut() {
        if r.base == base {
          r.done = true;
        }
      }
    }
    self.pump_turn_releases(now);
    withdrawn
  }

  /// Withdraws the relayed candidate(s) of `relay` from the agent of `transport` (UDP, or
  /// the passive and active TCP candidates of a TCP allocation).
  fn withdraw_relay_candidate(
    &mut self,
    transport: TransportId,
    relay: SocketAddr,
    tcp: bool,
  ) {
    let now = self.pipeline_context.now;
    let targets: Vec<(SocketAddr, TransportProtocol)> = if tcp {
      vec![
        (relay, TransportProtocol::TCP),
        (SocketAddr::new(relay.ip(), 9), TransportProtocol::TCP),
      ]
    } else {
      vec![(relay, TransportProtocol::UDP)]
    };
    self.with_transport(transport, |pc| {
      for (addr, protocol) in targets {
        pc.ice_transport_mut()
          .agent
          .withdraw_local_candidate(now, addr, protocol);
      }
    });
  }

  /// Releases the retiring links whose relayed candidate no longer carries data (the
  /// restart's pair is selected and the previous path's grace is over) or whose allocation is
  /// gone: an allocation over UDP is deleted with a Refresh of LIFETIME 0 (RFC 8656 section
  /// 7), a DTLS association says close_notify, a connection closes. The links are dropped.
  pub(crate) fn release_retired_turn_links(&mut self) {
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for i in 0..link_len {
      let release = self.streams.inner().is_some_and(|s| {
        let link = &s.turn.links[i];
        if link.retiring
          && link.client.is_some()
          && link.state != LinkState::Failed
          && !self.turn_relay_carries_data(link)
          && !self.restart_uncommitted(link.transport)
        {
          debug!(
            "{}: the data left its relayed candidate: released",
            link.url
          );
          true
        } else {
          false
        }
      });
      if release {
        self.release_turn_link_in_place(i);
      }
    }
    if let Some(inner) = self.streams.inner_mut() {
      inner.turn.links.retain(|l| {
        !(l.retiring && (l.client.is_none() || l.state == LinkState::Failed))
      });
    }
  }

  /// Releases link `i` where it is (its index stays valid): its connections end, a DTLS
  /// association says close_notify, an allocation over UDP is deleted with a Refresh of
  /// LIFETIME 0; it holds no client or relayed address afterwards.
  fn release_turn_link_in_place(&mut self, i: usize) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let now = self.pipeline_context.now;
    let out = &mut self.pipeline_context.write_outs;
    let link = &mut inner.turn.links[i];
    let mut ended: Vec<StreamId> = std::mem::take(&mut link.attempts);
    ended.extend(
      std::mem::take(&mut link.data)
        .iter()
        .filter_map(|c| c.stream()),
    );
    if let LinkState::Open(id) = link.state {
      ended.push(id);
    }
    for a in link.dtls.iter_mut().chain(link.dtls_attempts.iter_mut()) {
      let _ = a.endpoint.close(now);
      a.flush(out);
    }
    release_udp_allocation(link, now, out, &mut inner.turn.releases);
    link.client = None;
    link.relay = None;
    link.relay_more.clear();
    link.dtls = None;
    link.dtls_attempts.clear();
    link.udp_attempts.clear();
    link.permitted.clear();
    link.held.clear();
    link.state = LinkState::Released;
    for id in ended {
      inner.table.close(id);
    }
  }

  /// The UDP base of `transport` a new link to `server` starts from: one no other link holds
  /// an allocation or a DTLS association from to that address, since an allocation is its
  /// 5-tuple's (RFC 8656 section 3.2: a second allocation "must" use "a different 5-tuple";
  /// an Allocate on one in use is answered 437, section 7.2). When every base is taken by a
  /// retiring link (one socket, the same server), that link is released first and its base
  /// is used: break before make. With several sockets (an allocation per base, RFC 8828
  /// section 5.2) the base of a retiring link whose relayed candidate does not carry the data
  /// is preferred. While the local offer that restarted ICE is not answered, nothing is
  /// released (a rollback brings those allocations back, RFC 9429 section 5.7): with
  /// `wait`, a UDP Allocate from that base waits for the link to be let go
  /// ([`EngineTurn::five_tuple_held`], `release_retired_turn_links` at the answer). Nor is
  /// the allocation the answer to a new DTLS association retired released while it carries
  /// the data and the application may still gather a base for the new association
  /// ([`Self::five_tuple_kept_for_data`]): with `wait`, the Allocate waits for that base
  /// (`start_waiting_udp_attempts` moves it there), make before break.
  fn turn_free_udp_base(
    &mut self,
    transport: TransportId,
    server: SocketAddr,
    wait: bool,
  ) -> Option<SocketAddr> {
    if let Some(base) = self.turn_unused_udp_base(transport, server) {
      return Some(base);
    }
    let holder = |l: &TurnLink, base: SocketAddr| {
      l.retiring
        && l.client.is_some()
        && l.link_local == Some(base)
        && l.server == Some(server)
    };
    let idle_retiring =
      self
        .streams
        .inner()?
        .turn
        .udp_base(transport, server, |base| {
          self.turn_base_usable(transport, base)
            && self
              .streams
              .inner()
              .expect("streams inner initialized")
              .turn
              .links
              .iter()
              .any(|l| holder(l, base) && !self.turn_relay_carries_data(l))
        });
    let base = match idle_retiring {
      Some(base) => base,
      None => self.turn_udp_base(transport, server)?,
    };
    if wait && self.restart_uncommitted(transport) {
      debug!(
        "TURN to {server}: the 5-tuple from {base} is held for a possible rollback; the Allocate waits"
      );
      return Some(base);
    }
    if wait && self.five_tuple_kept_for_data(transport, base, server) {
      debug!(
        "TURN to {server}: the 5-tuple from {base} carries the data of the path the new DTLS association replaces; the Allocate waits for a base of the new one"
      );
      return Some(base);
    }
    self.release_retiring_holder(base, server);
    Some(base)
  }

  /// Whether the retiring link holding the 5-tuple (`base`, `server`) is kept for the data it
  /// carries: the answer to a new DTLS association retired it (`TurnLink::retired_at_answer`),
  /// its relayed candidate is the path the agent still sends on, or took data on until a
  /// moment ago (RFC 8445 section 9: "during the restart, data can continue to be sent using
  /// existing data sessions"; `turn_relay_carries_data`), and the application's gathering for
  /// the new generation is not over, so a base of the new association may yet come
  /// (`OnLocalCandidatesNeeded` asked for one). A new Allocate then waits for that base
  /// rather than delete the allocation the data runs on (make before break). Once the
  /// application has given its end of candidates (held back for the engine's links,
  /// `end_of_gathering_deferred`, or the generation's gathering complete) without one, the
  /// held 5-tuple is the only one: the holder is released first (break before make,
  /// `OnTurnAllocationReplacedInPlace`), as with one socket. The offerer's retiring links
  /// are held for a possible rollback instead (`restart_uncommitted`), until the answer.
  fn five_tuple_kept_for_data(
    &self,
    transport: TransportId,
    base: SocketAddr,
    server: SocketAddr,
  ) -> bool {
    let Some(inner) = self.streams.inner() else {
      return false;
    };
    inner.turn.links.iter().any(|l| {
      l.retiring
        && l.retired_at_answer
        && l.client.is_some()
        && l.carrier == Carrier::Udp
        && l.link_local == Some(base)
        && l.server == Some(server)
        && self.turn_relay_carries_data(l)
    }) && !self.application_gathering_ended(transport)
  }

  /// Whether the application has given the end of its candidates for the current ICE
  /// generation of `transport`: the gathering is complete, or its end waits for the engine's
  /// links (`defer_end_of_gathering`).
  fn application_gathering_ended(&self, transport: TransportId) -> bool {
    self
      .streams
      .inner()
      .is_some_and(|s| s.end_of_gathering_deferred.contains(&transport))
      || self.ice_transport_of(transport).gathering_state()
        == RTCIceGatheringState::Complete
  }

  /// A UDP base of `transport` from which no link holds an allocation, or tries one, to
  /// `server` (and no 437 was answered on that 5-tuple lately).
  fn turn_unused_udp_base(
    &self,
    transport: TransportId,
    server: SocketAddr,
  ) -> Option<SocketAddr> {
    let inner = self.streams.inner()?;
    let taken = |links: &[TurnLink], base: SocketAddr| {
      links.iter().any(|l| {
        l.on_datagrams()
          && ((l.client.is_some()
            && l.link_local == Some(base)
            && l.server == Some(server))
            || l
              .udp_attempts
              .iter()
              .any(|a| a.base == base && a.remote == server))
      })
    };
    let now = self.pipeline_context.now;
    inner.turn.udp_base(transport, server, |base| {
      self.turn_base_usable(transport, base)
        && !taken(&inner.turn.links, base)
        && !inner.turn.is_mismatched(base, server, now)
    })
  }

  /// Releases the retiring link holding the 5-tuple (`base`, `server`): a new allocation
  /// needs it (break before make, `OnTurnAllocationReplacedInPlace`).
  fn release_retiring_holder(&mut self, base: SocketAddr, server: SocketAddr) {
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for i in 0..link_len {
      let url = self.streams.inner().and_then(|s| {
                let l = &s.turn.links[i];
                if l.retiring
                    && l.client.is_some()
                    && l.link_local == Some(base)
                    && l.server == Some(server)
                {
                    debug!(
                        "{}: its 5-tuple ({base} to {server}) is needed by a new allocation: released first",
                        l.url
                    );
                    Some(l.url_string())
                } else {
                    None
                }
            });
      if let Some(url) = url {
        self.release_turn_link_in_place(i);
        self.pipeline_context.event_outs.push_back(
                    crate::peer_connection::event::RTCPeerConnectionEvent::OnTurnAllocationReplacedInPlace {
                        url,
                        local_address: base,
                    },
                );
      }
    }
  }
}

impl RTCPeerConnection {
  /// The local addresses (UDP host candidates' bases) the engine's own TURN client still
  /// sends from or waits on: allocations over UDP or DTLS in use or retiring, Allocates and
  /// DTLS handshakes under way, Allocates that lost a race and wait for their answer, and
  /// releases (Refresh of LIFETIME 0, RFC 8656 section 8.1) not yet answered or timed out. A
  /// driver keeps the socket of such an address open, even once ICE no longer uses it, so
  /// that what the engine sends from it leaves and its answers arrive; once an address is no
  /// longer listed (`OnTurnAllocationReleased` tells when a release ended) the engine sends
  /// nothing more from it to a TURN server. Each address once, in no particular order. Not a
  /// W3C API: a fork addition.
  pub fn turn_local_addresses_in_use(&self) -> Vec<SocketAddr> {
    let Some(inner) = self.streams.inner() else {
      return Vec::new();
    };
    let turn = &inner.turn;
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut add = |a: SocketAddr| {
      if !out.contains(&a) {
        out.push(a);
      }
    };
    for link in &turn.links {
      if matches!(link.carrier, Carrier::Udp | Carrier::Dtls)
        && (link.client.is_some() || link.dtls.is_some())
        && let Some(base) = link.link_local
      {
        add(base);
      }
      link.udp_attempts.iter().for_each(|a| add(a.base));
      link.dtls_attempts.iter().for_each(|a| add(a.base));
      if let Some(dtls) = &link.dtls {
        add(dtls.base);
      }
    }
    turn.udp_losers.iter().for_each(|a| add(a.base));
    turn
      .releases
      .iter()
      .filter(|r| !r.done)
      .for_each(|r| add(r.base));
    out
  }

  /// A UDP host candidate the application added (`candidate_value`), on the active
  /// transport: its base is where that transport's DTLS links start (RFC 7350). Whether ICE
  /// took the candidate does not matter (with the `relay` policy it does not): the socket is
  /// the application's either way.
  pub(crate) fn note_udp_base_for_turn(&mut self, candidate_value: &str) {
    if !(self.streams.settings.turn
      || self.streams.settings.relay == RelayGathering::Engine)
      || self.is_closed()
    {
      return;
    }
    let Ok(candidate) = ice::candidate::unmarshal_candidate(candidate_value)
    else {
      return;
    };
    if candidate.candidate_type() != ice::candidate::CandidateType::Host
      || candidate.network_type().is_tcp()
    {
      return;
    }
    let Ok(ip) = candidate.address().parse::<IpAddr>() else {
      return;
    };
    let base = SocketAddr::new(ip, candidate.port());
    let on = self.pipeline_context.transports.active_id();
    if self.streams.inner.is_none() {
      // With no STUN/TURN servers and no stream state yet, avoid allocating
      // `EngineStreamsInner` when the ICE agent already holds this UDP host candidate
      // (so `streams_inner_mut()` can recover it later if `set_configuration` adds
      // servers). If the policy or mDNS withheld it from the agent, record it now.
      let withheld = self.configuration.ice_transport_policy
        == crate::peer_connection::configuration::RTCIceTransportPolicy::Relay
        || self.ice_transport().agent.multicast_dns_withholds(ip);
      if !withheld {
        return;
      }
      let inner = self.streams_inner_mut();
      inner.history.interface(ip);
      inner.nat64.host_ips.insert(ip);
      inner.turn.note_udp_base(on, base);
      return;
    }
    self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .note_udp_base(on, base);
    self.start_turn_links();
    let usable = self
      .streams
      .inner()
      .expect("streams inner initialized")
      .turn
      .udp_bases
      .iter()
      .filter(|(t, b)| *t == on && self.turn_base_usable(on, *b))
      .count();
    let grew = {
      let turn = &mut self
        .streams
        .inner_mut()
        .expect("streams inner initialized")
        .turn;
      let before = turn.links.len();
      turn.add_links_for_bases(on, usable);
      turn.links.len() > before
    };
    if grew {
      self.start_turn_links();
    }
    // An Allocate held for a 5-tuple can leave from the new base.
    let now = self.pipeline_context.now;
    self.start_waiting_udp_attempts(now);
  }

  /// The DTLS client configuration of a link to `host` (RFC 7350 section 4, RFC 8656
  /// section 3.1): the server's certificate is checked against the URI's host with the roots
  /// or the verifier of `with_turn_tls`; only forward-secret AEAD suites (BCP 195, RFC 7350
  /// 4-2: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 among them). `None` when nothing could
  /// verify a server.
  fn turn_dtls_config(
    &self,
    host: &str,
  ) -> Option<Arc<dtls::config::HandshakeConfig>> {
    use dtls::cipher_suite::CipherSuiteId;
    let provider = self.setting_engine.crypto_provider.clone()?;
    let tls = self.streams.inner()?.turn.tls_config();
    let mut builder = dtls::config::ConfigBuilder::default()
      .with_crypto_provider(provider)
      .with_server_name(host.to_owned())
      .with_cipher_suites(vec![
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
        CipherSuiteId::Tls_Ecdhe_Rsa_With_ChaCha20_Poly1305_Sha256,
        CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Aes_256_Gcm_Sha384,
        CipherSuiteId::Tls_ChaCha20_Poly1305_Sha256,
      ])
      .with_extended_master_secret(
        dtls::config::ExtendedMasterSecretType::Request,
      )
      .with_prefer_post_quantum_1024(
        self.setting_engine.prefer_post_quantum_1024,
      )
      .with_require_post_quantum_key_exchange(
        self.setting_engine.require_post_quantum_key_exchange,
      );
    if let Some(verifier) = &tls.verifier {
      builder = builder.with_server_cert_verifier(verifier.clone());
    } else if let Some(roots) = &tls.roots {
      builder = builder.with_roots_cas((**roots).clone());
    } else if tls.webpki_roots {
      #[cfg(feature = "turn-tls-webpki-roots")]
      {
        builder = builder.with_roots_cas(rustls::RootCertStore {
          roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
      }
      #[cfg(not(feature = "turn-tls-webpki-roots"))]
      {
        return None;
      }
    } else {
      return None;
    }
    if tls.disable_tls12 {
      builder = builder.with_protocol_versions(
        dtls::config::DtlsVersion::Dtls1_3,
        dtls::config::DtlsVersion::Dtls1_3,
      );
    }
    match builder.build(true, None) {
      Ok(config) => Some(Arc::new(config)),
      Err(err) => {
        debug!("TURN DTLS configuration: {err}");
        None
      }
    }
  }

  /// Whether a link of `transport` may start from the UDP base `base`: not when it is a
  /// transport address of a DTLS association a new one replaced (RFC 8842 section 5.1: the
  /// new association's 3-tuple is a new one, the relayed one included, so its allocation
  /// is made from a base the application gathered for it).
  fn turn_base_usable(&self, transport: TransportId, base: SocketAddr) -> bool {
    !self
      .ice_transport_of(transport)
      .previous_association_addresses
      .contains(&base)
  }

  /// The UDP base of `transport` of the family of `server` a link starts from
  /// ([`Self::turn_base_usable`]).
  fn turn_udp_base(
    &self,
    transport: TransportId,
    server: SocketAddr,
  ) -> Option<SocketAddr> {
    self
      .streams
      .inner()?
      .turn
      .udp_base(transport, server, |base| {
        self.turn_base_usable(transport, base)
      })
  }

  /// Starts a DTLS handshake to `addr` for link `index`, from the transport's UDP base of
  /// that family. Returns whether it started; a link nothing can verify has failed.
  fn start_dtls_attempt(
    &mut self,
    now: Instant,
    index: usize,
    addr: SocketAddr,
  ) -> bool {
    let (transport, host, extra_base) = {
      let l = &self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .links[index];
      (l.transport, l.certificate_name().to_owned(), l.extra_base)
    };
    let base = if extra_base {
      // Only a base no other link to the server uses: one allocation per interface.
      let turn = &self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn;
      turn.udp_base(transport, addr, |b| {
        self.turn_base_usable(transport, b) && !turn.five_tuple_used(b, addr)
      })
    } else {
      self.turn_free_udp_base(transport, addr, false)
    };
    let Some(base) = base else {
      debug!("TURN over DTLS to {addr}: no UDP base of that family");
      return false;
    };
    let Some(config) = self.turn_dtls_config(&host) else {
      debug!(
        "turns: DTLS server without roots or a verifier to check it: not used"
      );
      self
        .streams
        .inner_mut()
        .expect("streams inner initialized")
        .turn
        .links[index]
        .state = LinkState::Failed;
      return false;
    };
    let mut endpoint =
      dtls::endpoint::Endpoint::new(base, TransportProtocol::UDP, None);
    if let Err(err) = endpoint.connect(now, addr, config, None) {
      debug!("TURN over DTLS to {addr}: {err}");
      return false;
    }
    let mut attempt = DtlsAttempt {
      remote: addr,
      base,
      endpoint,
    };
    attempt.flush(&mut self.pipeline_context.write_outs);
    self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .links[index]
      .dtls_attempts
      .push(attempt);
    true
  }

  /// Takes a datagram of a DTLS link (from a server's address to the base an association
  /// runs on) before ICE sees it; returns anything else.
  pub(crate) fn take_turn_dtls(
    &mut self,
    msg: TaggedBytesMut,
  ) -> Option<TaggedBytesMut> {
    if msg.transport.transport_protocol != TransportProtocol::UDP
      || !msg.message.first().is_some_and(|b| (20..=63).contains(b))
      || self.streams.inner.is_none()
    {
      return Some(msg);
    }
    let (base, remote) = (msg.transport.local_addr, msg.transport.peer_addr);
    let Some(index) = self
      .streams
      .inner()
      .and_then(|s| s.turn.link_of_dtls(base, remote))
    else {
      return Some(msg);
    };
    let now = msg.now;
    let (won, result, failed) = {
      let link = &mut self
        .streams
        .inner_mut()
        .expect("streams inner initialized")
        .turn
        .links[index];
      let won = link
        .dtls
        .as_ref()
        .is_some_and(|a| a.base == base && a.remote == remote);
      let Some(attempt) = link.dtls_to(base, remote) else {
        return Some(msg);
      };
      let result =
        attempt
          .endpoint
          .read(now, remote, msg.transport.ecn, msg.message);
      attempt.flush(&mut self.pipeline_context.write_outs);
      let failed = result.is_err()
        && (attempt.endpoint.is_connection_failed(&remote)
          || attempt.endpoint.get_connection_state(remote).is_none());
      (won, result, failed)
    };
    match result {
      Err(err) => {
        debug!("TURN over DTLS from {remote}: {err}");
        if failed {
          self.turn_dtls_ended(now, index, base, remote, won);
        }
      }
      Ok(events) => {
        for event in events {
          match event {
            dtls::endpoint::EndpointEvent::HandshakeComplete if !won => {
              self.turn_dtls_won(now, index, base, remote);
            }
            dtls::endpoint::EndpointEvent::ApplicationData(data) => {
              let link = &mut self
                .streams
                .inner_mut()
                .expect("streams inner initialized")
                .turn
                .links[index];
              if let Some(client) = link.client.as_mut()
                && let Err(err) = client.handle_read(TaggedBytesMut {
                  now,
                  transport: TransportContext {
                    local_addr: base,
                    peer_addr: remote,
                    transport_protocol: TransportProtocol::UDP,
                    ecn: None,
                  },
                  message: data,
                })
              {
                debug!("TURN message from {remote}: {err}");
              }
            }
            dtls::endpoint::EndpointEvent::PeerClosed => {
              self.turn_dtls_ended(now, index, base, remote, won);
            }
            _ => {}
          }
        }
      }
    }
    self.pump_turn(now);
    None
  }

  /// A DTLS handshake of link `index` completed: the race is won, the TURN client starts
  /// over the association, with UDP's retransmissions (RFC 7350 section 4).
  fn turn_dtls_won(
    &mut self,
    now: Instant,
    index: usize,
    base: SocketAddr,
    remote: SocketAddr,
  ) {
    let gathering_rto = self.gathering_rto();
    let rtt = self.turn_attempt_rtt(index, remote, now);
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    if inner.turn.links[index].state == LinkState::Connecting {
      inner.history.succeeded(base.ip(), remote, rtt);
    }
    let options = inner
      .turn
      .allocate_options(inner.turn.links[index].transport);
    let link = &mut inner.turn.links[index];
    if link.state != LinkState::Connecting {
      return;
    }
    let Some(position) = link
      .dtls_attempts
      .iter()
      .position(|a| a.base == base && a.remote == remote)
    else {
      return;
    };
    let winner = link.dtls_attempts.remove(position);
    for mut loser in std::mem::take(&mut link.dtls_attempts) {
      let r = loser.remote;
      let _ = loser.endpoint.stop(now, r);
      loser.flush(&mut self.pipeline_context.write_outs);
    }
    if let Some(race) = link.race.as_mut() {
      race.succeeded();
    }
    link.dtls = Some(winner);
    link.state = LinkState::OpenDtls;
    link.server = Some(remote);
    link.link_local = Some(base);
    let Some(provider) = self.setting_engine.crypto_provider.clone() else {
      link.state = LinkState::Failed;
      return;
    };
    let config = turn::client::ClientConfig {
      stun_serv_addr: remote.to_string(),
      turn_serv_addr: remote.to_string(),
      local_addr: base,
      transport_protocol: TransportProtocol::UDP,
      username: link.url.username.clone(),
      password: link.url.password.clone(),
      realm: String::new(),
      // RFC 8445 section 14.3 (`gathering_rto`).
      rto_in_ms: u64::try_from(gathering_rto.as_millis()).unwrap_or(u64::MAX),
      allocation_refresh_interval_cap: self
        .setting_engine
        .turn_allocation_refresh_interval_cap,
      software: self.setting_engine.turn_software(),
      // Over DTLS: RFC 8656 section 21.1.6 is met by the association.
      ..Default::default()
    };
    let resends = self.setting_engine.stun_server_error_resends;
    let unauthenticated = self.setting_engine.turn_unauthenticated_allocations;
    let engine_turn = &inner.turn;
    let made =
      turn::client::Client::new(config, provider).and_then(|mut client| {
        client.set_server_error_resends(resends);
        client.set_unauthenticated_allocations(unauthenticated);
        engine_turn.seed_turn_client(&mut client);
        client.allocate_with(now, options)?;
        Ok(client)
      });
    let link = &mut inner.turn.links[index];
    match made {
      Ok(client) => link.client = Some(client),
      Err(err) => {
        debug!("TURN client for {}: {err}", link.url);
        link.state = LinkState::Failed;
      }
    }
  }

  /// A DTLS association of link `index` failed or was closed: a racing one fails its
  /// address; the one that won takes the allocation with it.
  fn turn_dtls_ended(
    &mut self,
    now: Instant,
    index: usize,
    base: SocketAddr,
    remote: SocketAddr,
    won: bool,
  ) {
    if won {
      debug!("TURN over DTLS to {remote} ended: its allocation is gone");
      // RFC 6544 section 11.2: "Similar measures SHOULD apply also to other types of
      // relaying servers".
      self.turn_allocation_lost(now, index);
      return;
    }
    let connecting = {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      let link = &mut inner.turn.links[index];
      link
        .dtls_attempts
        .retain(|a| !(a.base == base && a.remote == remote));
      if link.state == LinkState::Connecting {
        if let Some(race) = link.race.as_mut() {
          race.failed();
        }
        // RFC 8305 section 4: the handshake from this base failed.
        inner.history.failed(base.ip(), remote);
        true
      } else {
        false
      }
    };
    if connecting {
      self.drive_turn_races(now);
    }
  }

  /// The DTLS associations' timers: handshake retransmissions and give-up.
  fn turn_dtls_timeouts(&mut self, now: Instant) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let mut ended = vec![];
    for (index, link) in inner.turn.links.iter_mut().enumerate() {
      let won = link.dtls.as_mut().map(|a| (a, true));
      let racing = link.dtls_attempts.iter_mut().map(|a| (a, false));
      for (a, won) in won.into_iter().chain(racing) {
        let remote = a.remote;
        if !a.endpoint.poll_timeout(&remote).is_some_and(|t| t <= now) {
          continue;
        }
        let result = a.endpoint.handle_timeout(remote, now);
        a.flush(&mut self.pipeline_context.write_outs);
        if let Err(err) = result {
          debug!("TURN over DTLS to {remote}: {err}");
          ended.push((index, a.base, remote, won));
        }
      }
    }
    for (index, base, remote, won) in ended {
      self.turn_dtls_ended(now, index, base, remote, won);
    }
  }

  /// `close()`: every DTLS association says close_notify, every allocation over UDP is
  /// deleted (a Refresh of LIFETIME 0, RFC 8656 section 8.1).
  pub(crate) fn close_turn_dtls(&mut self) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let now = self.pipeline_context.now;
    for link in inner.turn.links.iter_mut() {
      for a in link.dtls.iter_mut().chain(link.dtls_attempts.iter_mut()) {
        let _ = a.endpoint.close(now);
        a.flush(&mut self.pipeline_context.write_outs);
      }
      release_udp_allocation(
        link,
        now,
        &mut self.pipeline_context.write_outs,
        &mut inner.turn.releases,
      );
    }
    // The Allocates that lost a race and are still unanswered: an answer that is an
    // allocation has it deleted.
    for loser in std::mem::take(&mut inner.turn.udp_losers) {
      inner.turn.releases.push(UdpRelease {
        url: loser.url,
        base: loser.base,
        server: loser.remote,
        client: loser.client,
        relay: None,
        signed: false,
        done: false,
      });
    }
    self.pump_turn_releases(now);
  }

  /// Moves the releases on (`UdpRelease`): what their clients send leaves from their base,
  /// an Allocate success is deleted at once, and a release that is done is dropped with an
  /// `OnTurnAllocationReleased`: its Refresh of LIFETIME 0 was answered (or 437) or timed
  /// out, or the Allocate was answered without an allocation, refused, or timed out.
  pub(crate) fn pump_turn_releases(&mut self, now: Instant) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    if inner.turn.releases.is_empty() && inner.turn.freed.is_empty() {
      return;
    }
    for r in inner.turn.releases.iter_mut() {
      while let Some(event) = r.client.poll_event() {
        match event {
          turn::client::Event::AllocateResponse(_, relay) => {
            debug!("{}: an allocation nobody needs ({relay}): deleted", r.url);
            if let Ok(mut x) = r.client.relay(relay) {
              let _ = x.close(now);
            }
            r.relay = Some(relay);
            r.signed = true;
          }
          turn::client::Event::AllocationReleased(_) => r.done = true,
          turn::client::Event::AllocateError(..)
          | turn::client::Event::TransactionTimeout(_)
            if r.relay.is_none() =>
          {
            r.done = true
          }
          _ => {}
        }
      }
      while let Some(t) = r.client.poll_write() {
        if r.done {
          continue;
        }
        self.pipeline_context.write_outs.push_back(TaggedBytesMut {
          now,
          transport: udp_context(r.base, r.server),
          message: t.message,
        });
      }
      // Nothing under way any more (no allocation was ever asked with the credential).
      if r.relay.is_none() && r.client.poll_timeout().is_none() {
        r.done = true;
      }
    }
    let delay = self.setting_engine.turn_reallocation_delay;
    inner.turn.freed.retain(|(_, _, at)| now < *at);
    let mut ended = false;
    let mut i = 0;
    while i < inner.turn.releases.len() {
      if !inner.turn.releases[i].done {
        i += 1;
        continue;
      }
      let r = inner.turn.releases.remove(i);
      debug!("{}: released from {}", r.url, r.base);
      ended = true;
      if !delay.is_zero() {
        inner.turn.freed.push((r.base, r.server, now + delay));
      }
      self.pipeline_context.event_outs.push_back(
                crate::peer_connection::event::RTCPeerConnectionEvent::OnTurnAllocationReleased {
                    url: r.url,
                    local_address: r.base,
                    relayed_address: r.relay,
                },
            );
    }
    // An Allocate that waited for one of these 5-tuples leaves now.
    if ended {
      self.start_waiting_udp_attempts(now);
    }
  }

  /// The releases' next timer (all a closed peer connection still has).
  pub(crate) fn turn_releases_poll_timeout(&mut self) -> Option<Instant> {
    self
      .streams
      .inner_mut()?
      .turn
      .releases
      .iter_mut()
      .filter_map(|r| r.client.poll_timeout())
      .min()
  }

  /// Fires the releases' timers (retransmissions, transaction timeouts).
  pub(crate) fn turn_releases_handle_timeout(&mut self, now: Instant) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    for r in inner.turn.releases.iter_mut() {
      if r.client.poll_timeout().is_some_and(|t| t <= now)
        && let Err(err) = r.client.handle_timeout(now)
      {
        debug!("TURN release timer: {err}");
      }
    }
    self.pump_turn_releases(now);
  }

  /// An answer to one of the releases' transactions (taken out of `handle_read` before
  /// anything else sees it), or `msg` back.
  pub(crate) fn take_turn_release(
    &mut self,
    msg: TaggedBytesMut,
  ) -> Option<TaggedBytesMut> {
    if self
      .streams
      .inner()
      .is_none_or(|s| s.turn.releases.is_empty())
      || !matches!(stun_class(&msg.message), Some(2 | 3))
    {
      return Some(msg);
    }
    let (base, remote) = (msg.transport.local_addr, msg.transport.peer_addr);
    let mut id = [0u8; 12];
    id.copy_from_slice(&msg.message[8..20]);
    let tid = stun::message::TransactionId(id);
    let now = msg.now;
    let Some(r) = self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .releases
      .iter_mut()
      .find(|r| {
        !r.done
          && r.base == base
          && r.server == remote
          && r.client.has_transaction(&tid)
      })
    else {
      return Some(msg);
    };
    if let Err(err) = r.client.handle_read(msg) {
      debug!("TURN message from {remote}: {err}");
    }
    if !r.signed {
      // The answer to the unauthenticated Allocate. A 401 made nothing: the request with
      // the credential it asks for is not sent. A success (a server that does not
      // authenticate) is an allocation, deleted (`pump_turn_releases`).
      while r.client.poll_write().is_some() {}
      let made =
        std::iter::from_fn(|| r.client.poll_event()).find_map(|e| match e {
          turn::client::Event::AllocateResponse(_, relay) => Some(relay),
          _ => None,
        });
      match made {
        Some(relay) => {
          if let Ok(mut x) = r.client.relay(relay) {
            let _ = x.close(now);
          }
          r.relay = Some(relay);
          r.signed = true;
        }
        None => r.done = true,
      }
    }
    self.pump_turn_releases(now);
    None
  }

  /// Starts an unauthenticated Allocate to `addr` for the UDP link `index`, from the
  /// transport's UDP base of that family (RFC 8656 section 3.9). Returns whether it started.
  fn start_udp_attempt(
    &mut self,
    now: Instant,
    index: usize,
    addr: SocketAddr,
  ) -> bool {
    let gathering_rto = self.gathering_rto();
    let (transport, extra_base) = {
      let l = &self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn
        .links[index];
      (l.transport, l.extra_base)
    };
    let base = if extra_base {
      // Only a base no other link to the server uses: one allocation per interface.
      let turn = &self
        .streams
        .inner()
        .expect("streams inner initialized")
        .turn;
      turn.udp_base(transport, addr, |b| {
        self.turn_base_usable(transport, b)
          && !turn.is_mismatched(b, addr, now)
          && !turn.five_tuple_used(b, addr)
      })
    } else {
      self.turn_free_udp_base(transport, addr, true)
    };
    let Some(base) = base else {
      debug!("TURN over UDP to {addr}: no UDP base of that family");
      return false;
    };
    let Some(provider) = self.setting_engine.crypto_provider.clone() else {
      return false;
    };
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    let link = &inner.turn.links[index];
    let url = link.url_string();
    let config = turn::client::ClientConfig {
      stun_serv_addr: addr.to_string(),
      turn_serv_addr: addr.to_string(),
      local_addr: base,
      transport_protocol: TransportProtocol::UDP,
      username: link.url.username.clone(),
      password: link.url.password.clone(),
      realm: String::new(),
      // RFC 8445 section 14.3 (`gathering_rto`).
      rto_in_ms: u64::try_from(gathering_rto.as_millis()).unwrap_or(u64::MAX),
      allocation_refresh_interval_cap: self
        .setting_engine
        .turn_allocation_refresh_interval_cap,
      software: self.setting_engine.turn_software(),
      username_anonymity_required: self
        .setting_engine
        .turn_username_identifies_user,
      ..Default::default()
    };
    // The 5-tuple's previous allocation is still being deleted: the Allocate waits for
    // the release to end (`start_waiting_udp_attempts`).
    let sent = !inner.turn.five_tuple_in_release(base, addr, now)
      && !inner.turn.five_tuple_held(base, addr);
    let options = inner.turn.allocate_options(transport);
    let resends = self.setting_engine.stun_server_error_resends;
    let unauthenticated = self.setting_engine.turn_unauthenticated_allocations;
    let engine_turn = &inner.turn;
    let mut client =
      match turn::client::Client::new(config, provider).and_then(|mut c| {
        c.set_server_error_resends(resends);
        c.set_unauthenticated_allocations(unauthenticated);
        engine_turn.seed_turn_client(&mut c);
        if sent {
          c.allocate_with(now, options)?;
        }
        Ok(c)
      }) {
        Ok(client) => client,
        Err(err) => {
          debug!("TURN client for {addr}: {err}");
          return false;
        }
      };
    if !sent {
      debug!(
        "TURN over UDP to {addr}: the allocation from {base} is being deleted; the Allocate waits"
      );
    }
    while let Some(t) = client.poll_write() {
      self.pipeline_context.write_outs.push_back(TaggedBytesMut {
        now,
        transport: udp_context(base, addr),
        message: t.message,
      });
    }
    inner.turn.links[index].udp_attempts.push(UdpAttempt {
      url,
      remote: addr,
      base,
      client,
      sent,
    });
    true
  }

  /// Sends the Allocates that waited for a release of their 5-tuple, once it has ended (and
  /// the reallocation delay after it is over). One that cannot be sent fails its address.
  pub(crate) fn start_waiting_udp_attempts(&mut self, now: Instant) {
    if self.is_closed() || self.streams.inner.is_none() {
      return;
    }
    let mut failed = false;
    let link_len = self.streams.inner().map_or(0, |s| s.turn.links.len());
    for index in 0..link_len {
      let mut i = 0;
      while i
        < self
          .streams
          .inner()
          .expect("streams inner initialized")
          .turn
          .links[index]
          .udp_attempts
          .len()
      {
        let (base, remote, sent, transport, five_tuple_held) = {
          let turn = &self
            .streams
            .inner()
            .expect("streams inner initialized")
            .turn;
          let link = &turn.links[index];
          let a = &link.udp_attempts[i];
          (
            a.base,
            a.remote,
            a.sent,
            link.transport,
            !a.sent && turn.five_tuple_held(a.base, a.remote),
          )
        };
        // Held for a rollback while the restart was not answered, or for the data the
        // holder's relayed candidate carries while the application may still gather a
        // base for the new DTLS association (`five_tuple_kept_for_data`): once neither
        // holds, the holder is let go as `turn_free_udp_base` would have done.
        if !sent && five_tuple_held {
          let held = self.restart_uncommitted(transport)
            || self.five_tuple_kept_for_data(transport, base, remote);
          if !held {
            self.release_retiring_holder(base, remote);
          } else if self.turn_unused_udp_base(transport, remote).is_some() {
            // A socket the application bound since (for the restart, say) is free:
            // the Allocate leaves from it now rather than wait for the held one.
            debug!(
              "TURN over UDP to {remote}: a free 5-tuple appeared; the Allocate moves to it"
            );
            self
              .streams
              .inner_mut()
              .expect("streams inner initialized")
              .turn
              .links[index]
              .udp_attempts
              .remove(i);
            if !self.start_udp_attempt(now, index, remote)
              && let Some(r) = self
                .streams
                .inner_mut()
                .and_then(|s| s.turn.links[index].race.as_mut())
            {
              r.failed();
              failed = true;
            }
            continue;
          }
        }
        let inner =
          self.streams.inner_mut().expect("streams inner initialized");
        let a = &inner.turn.links[index].udp_attempts[i];
        if a.sent
          || inner.turn.five_tuple_in_release(a.base, a.remote, now)
          || inner.turn.five_tuple_held(a.base, a.remote)
        {
          i += 1;
          continue;
        }
        let options = inner
          .turn
          .allocate_options(inner.turn.links[index].transport);
        let a = &mut inner.turn.links[index].udp_attempts[i];
        if let Err(err) = a.client.allocate_with(now, options) {
          debug!("TURN client for {}: {err}", a.remote);
          inner.turn.links[index].udp_attempts.remove(i);
          if let Some(race) = inner.turn.links[index].race.as_mut() {
            race.failed();
          }
          failed = true;
          continue;
        }
        a.sent = true;
        debug!(
          "TURN over UDP to {}: the 5-tuple is free; Allocate sent",
          a.remote
        );
        while let Some(t) = a.client.poll_write() {
          self.pipeline_context.write_outs.push_back(TaggedBytesMut {
            now,
            transport: udp_context(a.base, a.remote),
            message: t.message,
          });
        }
        i += 1;
      }
    }
    if failed {
      self.drive_turn_races(now);
    }
  }

  /// The racing Allocates over UDP: their retransmissions leave, and one that timed out (or
  /// failed before any answer) fails its address: the next one starts at once.
  fn pump_udp_attempts(&mut self, now: Instant) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let mut failed = vec![];
    let mut unanswered: Vec<(SocketAddr, SocketAddr)> = vec![];
    for index in 0..inner.turn.links.len() {
      let link = &mut inner.turn.links[index];
      if link.udp_attempts.is_empty() {
        continue;
      }
      let mut lost = vec![];
      for (i, a) in link.udp_attempts.iter_mut().enumerate() {
        while let Some(t) = a.client.poll_write() {
          self.pipeline_context.write_outs.push_back(TaggedBytesMut {
            now,
            transport: udp_context(a.base, a.remote),
            message: t.message,
          });
        }
        while let Some(event) = a.client.poll_event() {
          if matches!(event, turn::client::Event::TransactionTimeout(_)) {
            // RFC 8305 section 4: unanswered from this base.
            unanswered.push((a.base, a.remote));
          }
          if matches!(
            event,
            turn::client::Event::TransactionTimeout(_)
              | turn::client::Event::AllocateError(..)
          ) {
            debug!("TURN Allocate to {}: no answer", a.remote);
            lost.push(i);
          }
        }
      }
      lost.dedup();
      for i in lost.into_iter().rev() {
        link.udp_attempts.remove(i);
        if let Some(race) = link.race.as_mut() {
          race.failed();
        }
        failed.push(index);
      }
    }
    for (base, remote) in unanswered {
      inner.history.failed(base.ip(), remote);
    }
    if !failed.is_empty() {
      self.drive_turn_races(now);
    }
  }

  /// Takes a datagram of a UDP link (from a server's address to the base it runs on) before
  /// ICE sees it: an answer to one of its transactions, or a Data indication or ChannelData
  /// on its allocation; returns anything else (the application's own TURN client may share
  /// the socket).
  pub(crate) fn take_turn_udp(
    &mut self,
    msg: TaggedBytesMut,
  ) -> Option<TaggedBytesMut> {
    if msg.transport.transport_protocol != TransportProtocol::UDP
      || self.streams.inner().is_none_or(|s| {
        s.turn.links.is_empty()
          && s.turn.udp_losers.is_empty()
          && s.turn.releases.is_empty()
      })
    {
      return Some(msg);
    }
    let msg = self.take_turn_release(msg)?;
    let class = stun_class(&msg.message);
    let channel_data =
      msg.message.len() >= 4 && (0x40..=0x4f).contains(&msg.message[0]);
    if class.is_none() && !channel_data {
      return Some(msg);
    }
    let (base, remote) = (msg.transport.local_addr, msg.transport.peer_addr);
    let now = msg.now;
    let response = matches!(class, Some(2 | 3));
    let tid = (msg.message.len() >= 20).then(|| {
      let mut id = [0u8; 12];
      id.copy_from_slice(&msg.message[8..20]);
      stun::message::TransactionId(id)
    });
    // The answer to an Allocate that lost its race.
    if response
      && let Some(tid) = tid
      && let Some(mut loser) = self.streams.inner_mut().and_then(|s| {
        let i = s.turn.udp_losers.iter().position(|l| {
          l.base == base && l.remote == remote && l.client.has_transaction(&tid)
        })?;
        Some(s.turn.udp_losers.remove(i))
      })
    {
      self.turn_udp_loser_answered(now, &mut loser, msg);
      return None;
    }
    let Some(index) = self
      .streams
      .inner()
      .and_then(|s| s.turn.link_of_udp(base, remote))
    else {
      return Some(msg);
    };
    let link = &mut self
      .streams
      .inner_mut()
      .expect("streams inner initialized")
      .turn
      .links[index];
    if link.state == LinkState::OpenUdp {
      let ours = match (class, tid) {
        (Some(2 | 3), Some(tid)) => link
          .client
          .as_ref()
          .is_some_and(|c| c.has_transaction(&tid)),
        // A Data indication; ChannelData.
        (Some(1), _) | (None, _) => link.relay.is_some(),
        _ => false,
      };
      if !ours {
        return Some(msg);
      }
      if let Some(client) = link.client.as_mut()
        && let Err(err) = client.handle_read(msg)
      {
        debug!("TURN message from {remote}: {err}");
      }
      self.pump_turn(now);
      return None;
    }
    // The first answer of the race (a 401, or a success from a server that does not
    // authenticate) wins it (RFC 8656 section 3.9).
    let Some(tid) = tid.filter(|_| response) else {
      return Some(msg);
    };
    let Some(position) = link.udp_attempts.iter().position(|a| {
      a.base == base && a.remote == remote && a.client.has_transaction(&tid)
    }) else {
      return Some(msg);
    };
    if let Err(err) = link.udp_attempts[position].client.handle_read(msg) {
      debug!("TURN message from {remote}: {err}");
    }
    self.turn_udp_won(now, index, position);
    self.pump_turn(now);
    None
  }

  /// Attempt `position` of UDP link `index` was answered first: its client runs on, the
  /// others lose (kept until their answer: `turn_udp_loser_answered`).
  fn turn_udp_won(&mut self, now: Instant, index: usize, position: usize) {
    let Some((base, remote)) = self.streams.inner().and_then(|s| {
      let link = &s.turn.links[index];
      if link.state != LinkState::Connecting {
        return None;
      }
      let a = &link.udp_attempts[position];
      Some((a.base, a.remote))
    }) else {
      return;
    };
    let rtt = self.turn_attempt_rtt(index, remote, now);
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    inner.history.succeeded(base.ip(), remote, rtt);
    let link = &mut inner.turn.links[index];
    let winner = link.udp_attempts.remove(position);
    let losers = std::mem::take(&mut link.udp_attempts);
    if let Some(race) = link.race.as_mut() {
      race.succeeded();
    }
    link.state = LinkState::OpenUdp;
    link.server = Some(winner.remote);
    link.link_local = Some(winner.base);
    link.client = Some(winner.client);
    inner
      .turn
      .udp_losers
      .extend(losers.into_iter().filter(|a| a.sent));
  }

  /// The answer to an Allocate that lost its race (RFC 8656 section 3.9): a 401 is dropped
  /// (the connection "silently abandoned"), an allocation a server without authentication
  /// made is deleted with a Refresh of LIFETIME 0.
  fn turn_udp_loser_answered(
    &mut self,
    now: Instant,
    loser: &mut UdpAttempt,
    msg: TaggedBytesMut,
  ) {
    let _ = loser.client.handle_read(msg);
    // What the answer made the client send (the signed request after a 401) stays unsent.
    while loser.client.poll_write().is_some() {}
    let mut relayed = None;
    while let Some(event) = loser.client.poll_event() {
      if let turn::client::Event::AllocateResponse(_, addr) = event {
        relayed = Some(addr);
      }
    }
    let Some(relayed) = relayed else {
      return;
    };
    debug!(
      "TURN over UDP: the allocation {relayed} on {} lost the race; deleted",
      loser.remote
    );
    if let Ok(mut relay) = loser.client.relay(relayed) {
      let _ = relay.close(now);
    }
    while let Some(t) = loser.client.poll_write() {
      self.pipeline_context.write_outs.push_back(TaggedBytesMut {
        now,
        transport: udp_context(loser.base, loser.remote),
        message: t.message,
      });
    }
  }

  /// A relayed candidate the application added itself (`candidate_value`, `url`) on the
  /// active transport: the engine's UDP links for that server (any, without a `url`) on that
  /// transport are left to it. One whose relayed candidate the engine has not announced yet
  /// stops (an allocation it holds is deleted); one already announced stays, since a
  /// signalled candidate cannot be taken back.
  pub(crate) fn note_application_relay(
    &mut self,
    candidate_value: &str,
    url: Option<&str>,
  ) {
    let Ok(candidate) = ice::candidate::unmarshal_candidate(candidate_value)
    else {
      return;
    };
    if candidate.candidate_type() != ice::candidate::CandidateType::Relay
      || candidate.network_type().is_tcp()
      || self
        .streams
        .inner()
        .is_some_and(|s| s.turn.link_of_relay(candidate.addr()).is_some())
    {
      return;
    }
    let on = self.pipeline_context.transports.active_id();
    let url = url.map(str::to_owned);
    let now = self.pipeline_context.now;
    self.streams_inner_mut();
    {
      let inner = self.streams.inner_mut().expect("streams inner initialized");
      if !inner.turn.application_relays.contains(&(on, url.clone())) {
        inner.turn.application_relays.push((on, url));
      }
      for index in 0..inner.turn.links.len() {
        let link = &inner.turn.links[index];
        if !inner.turn.left_to_application(link)
          || link.announced_ufrag.is_some()
        {
          continue;
        }
        debug!(
          "{}: the application gathers from it; the engine stops",
          link.url
        );
        let link = &mut inner.turn.links[index];
        release_udp_allocation(
          link,
          now,
          &mut self.pipeline_context.write_outs,
          &mut inner.turn.releases,
        );
        link.client = None;
        link.relay = None;
        link.relay_more.clear();
        link.race = None;
        link.state = LinkState::Failed;
      }
    }
    self.finish_deferred_gathering();
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// RFC 8656 section 3.1, RFC 7350 section 4.1: `turn:...?transport=tcp` (TCP), `turns:`
  /// (TLS over TCP), `turns:...?transport=udp` (DTLS) and `turn:` over UDP servers get a link
  /// per transport; with `RelayGathering::Application` a `turn:` server over UDP gets none.
  #[test]
  fn turn_servers_get_a_link_per_transport_over_udp_only_when_the_engine_gathers()
   {
    let urls: Vec<Url> = [
      "turn:192.0.2.1:3478?transport=tcp",
      "turns:turn.example:5349",
      "turns:192.0.2.1:5349?transport=tcp",
      "turn:192.0.2.1:3478",
      "turns:192.0.2.1:5349?transport=udp",
      "stun:192.0.2.1:3478",
    ]
    .iter()
    .map(|u| Url::parse_url(u).unwrap())
    .collect();
    let mut turn =
      EngineTurn::new(&urls, true, TurnTlsConfig::default(), false, false);
    // The TCP allocations beside: `a_tcp_or_tls_server_gets_a_tcp_allocation_link_too`.
    turn.tcp_relay = false;
    assert!(
      turn.links.is_empty(),
      "no link before a transport needs one"
    );
    let first = TransportId::default();
    turn.make_links(first, "u1");
    turn.make_links(first, "u1");
    let links: Vec<(String, RTCIceServerTransportProtocol)> = turn
      .links
      .iter()
      .map(|l| (l.url_string(), l.protocol()))
      .collect();
    assert_eq!(
      links,
      vec![
        (
          "turn:192.0.2.1:3478?transport=tcp".to_owned(),
          RTCIceServerTransportProtocol::Tcp
        ),
        (
          "turns:turn.example:5349?transport=tcp".to_owned(),
          RTCIceServerTransportProtocol::Tls
        ),
        (
          "turns:192.0.2.1:5349?transport=tcp".to_owned(),
          RTCIceServerTransportProtocol::Tls
        ),
        (
          "turn:192.0.2.1:3478?transport=udp".to_owned(),
          RTCIceServerTransportProtocol::Udp
        ),
        (
          "turns:192.0.2.1:5349?transport=udp".to_owned(),
          RTCIceServerTransportProtocol::Dtls
        ),
      ]
    );
    // Nothing started: nothing pending for the end of gathering.
    assert!(!turn.pending(first, true));
    // Another transport gets links of its own, once.
    turn.make_links(TransportId(1), "u1");
    assert_eq!(turn.links.len(), 10);
    assert!(
      turn.links[5..]
        .iter()
        .all(|l| l.transport == TransportId(1))
    );
    // The application gathers from `turn:` over UDP: no link for it.
    let mut turn =
      EngineTurn::new(&urls, true, TurnTlsConfig::default(), false, false);
    turn.tcp_relay = false;
    turn.relay_gathering = RelayGathering::Application;
    turn.make_links(first, "u1");
    assert_eq!(turn.links.len(), 4);
    assert!(turn.links.iter().all(|l| l.carrier != Carrier::Udp));
  }

  /// RFC 6062 section 4.1 with RFC 6544 section 5.5: a server over TCP or TLS gets a second
  /// link for a TCP allocation (its own control connection: an allocation is its 5-tuple's);
  /// one over DTLS none (a TCP allocation needs TCP or TLS to the server).
  #[test]
  fn a_tcp_or_tls_server_gets_a_tcp_allocation_link_too() {
    let urls: Vec<Url> = [
      "turn:192.0.2.1:3478?transport=tcp",
      "turns:192.0.2.1:5349?transport=tcp",
      "turns:192.0.2.1:5349?transport=udp",
    ]
    .iter()
    .map(|u| Url::parse_url(u).unwrap())
    .collect();
    let mut turn =
      EngineTurn::new(&urls, true, TurnTlsConfig::default(), false, false);
    turn.make_links(TransportId::default(), "u1");
    let links: Vec<(RTCIceServerTransportProtocol, bool)> = turn
      .links
      .iter()
      .map(|l| (l.protocol(), l.relay_tcp))
      .collect();
    assert_eq!(
      links,
      vec![
        (RTCIceServerTransportProtocol::Tcp, false),
        (RTCIceServerTransportProtocol::Tcp, true),
        (RTCIceServerTransportProtocol::Tls, false),
        (RTCIceServerTransportProtocol::Tls, true),
        (RTCIceServerTransportProtocol::Dtls, false),
      ]
    );
  }
}
