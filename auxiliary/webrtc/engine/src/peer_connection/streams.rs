//! The peer connection's stream transports: the ICE-TCP candidates the engine gathers itself
//! and the TCP connections they use (RFC 6544), carried through `rtci_shared::stream`.
//!
//! The application (the *driver*) owns the sockets and nothing else: it listens, connects,
//! accepts, closes, reads and writes when the engine says so ([`RTCPeerConnection::poll_stream_command`],
//! [`RTCPeerConnection::poll_stream_transmit`]) and reports back
//! ([`RTCPeerConnection::handle_stream_event`], [`RTCPeerConnection::handle_stream_accepted`],
//! [`RTCPeerConnection::handle_stream_read`]). The engine gathers the TCP host candidates (a
//! passive and a simultaneous-open one on a listener each, and an active one) for every
//! address of a UDP host candidate the application adds, opens the connections its active and
//! simultaneous-open candidates need, frames every packet with RFC 4571, closes what ICE no
//! longer needs and reports failed connections to the ICE agent.
//!
//! A TCP candidate the application adds itself, and the connections it opens for one, stay the
//! application's (`handle_read` / `poll_write` with `TransportProtocol::TCP`, framed by the
//! application), as before.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::time::Instant;

use bytes::BytesMut;
use ice::TransportError;
use ice::candidate::Candidate;
use ice::candidate::CandidateConfig;
use ice::candidate::CandidateType;
use ice::candidate::candidate_host::CandidateHostConfig;
use ice::network_type::NetworkType;
use ice::tcp_type::TcpType;
use log::debug;
use log::trace;
use shared::TaggedBytesMut;
use shared::TransportContext;
use shared::TransportProtocol;
use shared::error::Error;
use shared::error::Result;
use shared::stream::Framing;
use shared::stream::ListenerId;
use shared::stream::StreamCommand;
use shared::stream::StreamConfig;
use shared::stream::StreamEvent;
use shared::stream::StreamId;
use shared::stream::StreamNotice;
use shared::stream::StreamOrigin;
use shared::stream::StreamState;
use shared::stream::StreamTable;
use shared::stream::StreamTransmit;

use super::RTCPeerConnection;
use crate::peer_connection::handler::transport_set::TransportId;
use crate::peer_connection::transport::ice::candidate::RTCIceServerTransportProtocol;

/// The stream-table tag of ICE-TCP connections and listeners.
pub(crate) const ICE_TCP: u32 = 1;
/// The stream-table tag of TURN-over-TCP / TLS connections.
pub(crate) const TURN: u32 = 2;
/// The stream-table tag of Binding connections to STUN servers (server-reflexive TCP
/// candidates).
pub(crate) const SRFLX: u32 = 3;
/// The stream-table tag of TURN-TCP data connections (RFC 6062 section 4.3): one peer's TCP
/// connection through a TCP allocation.
pub(crate) const TURN_DATA: u32 = 4;

/// The port an active TCP candidate is signalled with (RFC 6544 section 4.5).
const ACTIVE_PORT: u16 = 9;

/// What the engine does with TCP by itself. See the `SettingEngineBuilder` methods
/// `with_tcp_candidate_gathering`, `with_tcp_simultaneous_open`,
/// `with_tcp_close_unused_connections` and `with_stream_limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSettings {
  /// Gather TCP host candidates for each address of a UDP host candidate (RFC 6544 section
  /// 4.1, browsers' default). On by default.
  pub tcp_candidates: bool,
  /// With them, a simultaneous-open candidate on its own port (RFC 6544 section 5.1). On by
  /// default.
  pub simultaneous_open: bool,
  /// Close every ICE-TCP connection but the selected pair's once ICE has completed (RFC 6544
  /// section 8). On by default.
  pub close_unused_connections: bool,
  /// The stream table's window, queue and connection limits.
  pub limits: StreamConfig,
  /// Run the configuration's `turns:` and `turn:...?transport=tcp` servers (RFC 8656
  /// section 3.1). On by default.
  pub turn: bool,
  /// With them, relayed TCP candidates from a TCP allocation (RFC 6062, RFC 6544 section
  /// 5.5). On by default.
  pub turn_tcp_relay: bool,
  /// Who gathers server-reflexive candidates (RFC 8445 section 5.1.1.2): the engine by
  /// default.
  pub reflexive: super::srflx::ReflexiveGathering,
  /// Who gathers relayed candidates from `turn:` servers over UDP (RFC 8656, RFC 8445
  /// section 5.1.1.2): the engine by default.
  pub relay: super::turn_streams::RelayGathering,
}

impl Default for StreamSettings {
  fn default() -> Self {
    Self {
      tcp_candidates: true,
      simultaneous_open: true,
      close_unused_connections: true,
      limits: StreamConfig::default(),
      turn: true,
      turn_tcp_relay: true,
      reflexive: super::srflx::ReflexiveGathering::Engine,
      relay: super::turn_streams::RelayGathering::Engine,
    }
  }
}

struct GatherListener {
  id: ListenerId,
  tcp_type: TcpType,
  bound: Option<SocketAddr>,
  failed: bool,
}

/// The TCP candidates of one local address of one transport (RFC 9429 section 5.2.1: each
/// transport gathers its own).
struct TcpGather {
  transport: TransportId,
  ip: IpAddr,
  listeners: Vec<GatherListener>,
  active_added: bool,
}

impl TcpGather {
  fn pending(&self) -> bool {
    self
      .listeners
      .iter()
      .any(|l| l.bound.is_none() && !l.failed)
  }
}

/// The lazily-allocated stream state of a peer connection (ICE-TCP, TURN, STUN srflx, NAT64,
/// Happy Eyeballs history, lost-address tracking). Stays `None` on host-UDP peer connections
/// with no STUN/TURN servers and no ICE-TCP gathering.
pub(crate) struct EngineStreamsInner {
  pub(crate) table: StreamTable,
  gathers: Vec<TcpGather>,
  /// Addresses of the active candidates the engine added (port 9).
  active: BTreeSet<IpAddr>,
  /// Bases of the passive and simultaneous-open candidates the engine added.
  bound: BTreeSet<SocketAddr>,
  /// Connections an active candidate opened (its ephemeral port is not a candidate's).
  active_connections: BTreeSet<StreamId>,
  /// Connections that have delivered a message.
  answered: BTreeSet<StreamId>,
  /// The transport each ICE-TCP connection carries: the one whose check opened it, the
  /// one whose listener accepted it, or (a listening port shared by several transports)
  /// the one its first Binding request names.
  connection_transport: BTreeMap<StreamId, TransportId>,
  /// Two lite agents (RFC 6544 section 6.1): the pairs (transport, local, remote) whose
  /// connection this side opened when it selected them, once each.
  lite_connects: BTreeSet<(TransportId, SocketAddr, SocketAddr)>,
  /// Two lite agents, this side controlled: transports whose updated candidate exchange
  /// was applied, and whose connections opened in parallel with it are still to be matched
  /// against its pair (RFC 6544 section 6.1).
  pub(crate) lite_updates: BTreeSet<TransportId>,
  /// The transports whose end of gathering was signalled while their listeners or TURN
  /// allocations were still being made.
  pub(crate) end_of_gathering_deferred: BTreeSet<TransportId>,
  /// Writes for an engine candidate that no connection could take.
  pub(crate) unroutable: u64,
  /// The TURN-over-stream links.
  pub(crate) turn: super::turn_streams::EngineTurn,
  /// The engine's Binding requests to STUN servers.
  pub(crate) srflx: super::srflx::EngineSrflx,
  /// What attempts on STUN and TURN server addresses came to, per local address: the order
  /// of later attempts (RFC 8305 section 4).
  pub(crate) history: shared::stream::happy_eyeballs::AddressHistory,
  /// NAT64 on an IPv6-only host (RFC 8305 section 7, RFC 8445 section 5.1.1.2).
  pub(crate) nat64: Nat64,
  /// Local transport addresses the host no longer has
  /// (`RTCPeerConnection::withdraw_local_candidates_of_base`): a rollback withdraws their
  /// candidates from the restored session again. A host candidate of one added later takes
  /// it off the list.
  pub(crate) lost_bases: Vec<SocketAddr>,
  /// The relayed candidates of the TURN allocations let go with a lost address, as the agent
  /// knows them (address, protocol): withdrawn again after a rollback. An allocation that
  /// gets such an address again takes it off the list.
  pub(crate) lost_relays: Vec<(SocketAddr, shared::TransportProtocol)>,
  /// Per transport, the selected pair (local, remote) and when it was first seen selected:
  /// connections and allocations that did not become the selected pair's are let go
  /// [`CONCLUSION_GRACE`] after that, not at once ([`RTCPeerConnection::ice_settled`]).
  concluded: Vec<(TransportId, (SocketAddr, SocketAddr), Instant)>,
}

/// The peer connection's stream state.
pub(crate) struct EngineStreams {
  pub(crate) settings: StreamSettings,
  /// The application has used the stream interface: it drives streams.
  pub(crate) driver_seen: bool,
  pub(crate) inner: Option<Box<EngineStreamsInner>>,
}

/// Whether `url` is a STUN or TURN server URL handled by `EngineSrflx` or `EngineTurn`.
pub(crate) fn is_stun_or_turn_url(url: &ice::url::Url) -> bool {
  matches!(
    url.scheme,
    ice::url::SchemeType::Stun
      | ice::url::SchemeType::Stuns
      | ice::url::SchemeType::Turn
      | ice::url::SchemeType::Turns
  )
}

/// Where the NAT64 prefix discovery (RFC 7050) stands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Nat64State {
  /// Not asked: the host is not IPv6-only, or no server is given by an IPv4 address.
  #[default]
  Idle,
  /// The AAAA query for `ipv4only.arpa` is out (`query`), answered by `until` or given up.
  Asking { query: u64, until: Instant },
  /// The prefixes found.
  Known(Vec<shared::stream::nat64::Nat64Prefix>),
  /// No NAT64 (no synthesized answer, or none in time).
  Absent,
}

/// NAT64 for the engine's STUN and TURN servers on an IPv6-only host (RFC 8305 section 7, RFC
/// 8445 section 5.1.1.2). RFC 8305 section 7: "The features described in this section SHOULD
/// only be enabled when the host detects one of these networks. A simple heuristic to achieve
/// that is to check if the network offers routable IPv6 addressing, does not offer routable
/// IPv4 addressing, and offers a DNS resolver address." The host's addresses are those of the
/// host candidates the application gives: IPv6-only when they are all IPv6 and one of them is
/// routable (not link-local, not loopback); the resolver is the driver's.
#[derive(Debug, Clone, Default)]
pub(crate) struct Nat64 {
  pub(crate) state: Nat64State,
  pub(crate) host_ips: BTreeSet<IpAddr>,
}

impl Nat64 {
  /// Whether the host is IPv6-only by the heuristic above.
  pub(crate) fn ipv6_only(&self) -> bool {
    let routable = |ip: &IpAddr| match ip {
      IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local(),
      IpAddr::V4(_) => false,
    };
    !self.host_ips.is_empty()
      && self.host_ips.iter().all(IpAddr::is_ipv6)
      && self.host_ips.iter().any(routable)
  }

  /// Whether servers given by an IPv4 address wait for the discovery.
  pub(crate) fn waiting(&self) -> bool {
    matches!(self.state, Nat64State::Asking { .. }) && self.ipv6_only()
  }

  /// The addresses to try for a server given by the address `literal`: on an IPv6-only host
  /// with a NAT64 prefix, the IPv6 addresses synthesized for an IPv4 one (RFC 6052), inserted
  /// "as if they were results from DNS queries" (RFC 8305 section 7.1) before it.
  pub(crate) fn addresses_for(&self, literal: SocketAddr) -> Vec<SocketAddr> {
    let mut out = match &self.state {
      Nat64State::Known(prefixes) if self.ipv6_only() => {
        shared::stream::nat64::synthesize_all(&[literal], prefixes)
      }
      _ => vec![],
    };
    out.push(literal);
    out
  }

  /// Whether an IPv4 server can be reached from an IPv6 base through a known prefix.
  pub(crate) fn synthesizes(&self) -> bool {
    matches!(&self.state, Nat64State::Known(p) if !p.is_empty())
      && self.ipv6_only()
  }
}

/// RFC 8445 section 8.3.1: "Once a checklist has reached the Completed state, the agent SHOULD
/// wait an additional three seconds, and then it can cease responding to checks or generating
/// triggered checks on all local candidates other than the ones that became selected
/// candidates. ... The three-second delay handles cases when aggressive nomination is used,
/// and the selected pairs can quickly change after ICE has completed." RFC 6544 section 8 then
/// closes the TCP connections that are not the selected pair's, for the same race.
pub(crate) const CONCLUSION_GRACE: std::time::Duration =
  std::time::Duration::from_secs(3);

impl EngineStreamsInner {
  pub(crate) fn new(
    settings: StreamSettings,
    urls: &[ice::url::Url],
    turn_tls: super::turn_tls::TurnTlsConfig,
    prefer_post_quantum_1024: bool,
    require_post_quantum: bool,
  ) -> Self {
    let srflx = super::srflx::EngineSrflx::new(
      urls,
      settings.reflexive,
      turn_tls
        .client_config_with(prefer_post_quantum_1024, require_post_quantum)
        .ok()
        .flatten(),
    );
    let mut turn = super::turn_streams::EngineTurn::new(
      urls,
      settings.turn,
      turn_tls,
      prefer_post_quantum_1024,
      require_post_quantum,
    );
    turn.tcp_relay = settings.turn_tcp_relay;
    turn.relay_gathering = settings.relay;
    Self {
      turn,
      srflx,
      table: StreamTable::new(settings.limits),
      gathers: Vec::new(),
      active: BTreeSet::new(),
      bound: BTreeSet::new(),
      active_connections: BTreeSet::new(),
      answered: BTreeSet::new(),
      connection_transport: BTreeMap::new(),
      lite_connects: BTreeSet::new(),
      lite_updates: BTreeSet::new(),
      end_of_gathering_deferred: BTreeSet::new(),
      unroutable: 0,
      concluded: Vec::new(),
      lost_bases: Vec::new(),
      lost_relays: Vec::new(),
      history: shared::stream::happy_eyeballs::AddressHistory::default(),
      nat64: Nat64::default(),
    }
  }

  /// Whether `local` is the base of a TCP candidate the engine gathered.
  fn manages(&self, local: SocketAddr) -> bool {
    (local.port() == ACTIVE_PORT && self.active.contains(&local.ip()))
      || self.bound.contains(&local)
  }

  /// Whether the end of gathering of `transport` waits: for listeners and TURN links a
  /// driver serves, for TURN-over-DTLS links and for the server-reflexive probes (over UDP
  /// whatever the driver, a name only with one).
  fn end_of_gathering_waits(
    &self,
    transport: TransportId,
    driver: bool,
  ) -> bool {
    (driver && self.pending_listeners(transport))
      || self.turn.pending(transport, driver)
      || self.srflx.pending(transport, driver)
      || self.nat64.waiting()
  }

  /// The engine's bound passive and simultaneous-open ICE-TCP listeners of `transport`.
  fn bound_tcp_listeners(
    &self,
    transport: TransportId,
  ) -> Vec<(SocketAddr, TcpType)> {
    self
      .gathers
      .iter()
      .filter(|g| g.transport == transport)
      .flat_map(|g| {
        g.listeners
          .iter()
          .filter_map(|l| l.bound.map(|a| (a, l.tcp_type)))
      })
      .collect()
  }

  /// Whether a listener of `transport` is still being bound.
  fn pending_listeners(&self, transport: TransportId) -> bool {
    self
      .gathers
      .iter()
      .any(|g| g.transport == transport && g.pending())
  }

  /// The transport whose listener `listener` is, when no other transport's listener has
  /// the same address (a port the driver shares between transports).
  fn transport_of_listener(&self, listener: ListenerId) -> Option<TransportId> {
    let (gather, bound) = self.gathers.iter().find_map(|g| {
      g.listeners
        .iter()
        .find(|l| l.id == listener)
        .map(|l| (g, l.bound))
    })?;
    let shared = bound.is_some_and(|bound| {
      self.gathers.iter().any(|other| {
        other.transport != gather.transport
          && other.listeners.iter().any(|l| l.bound == Some(bound))
      })
    });
    (!shared).then_some(gather.transport)
  }

  /// The local address the agent knows a connection by: an active candidate's (port 9) for
  /// one it opened, the bound address otherwise.
  fn agent_local(&self, id: StreamId, local: SocketAddr) -> SocketAddr {
    if self.active_connections.contains(&id) {
      SocketAddr::new(local.ip(), ACTIVE_PORT)
    } else {
      local
    }
  }

  /// The connection for a datagram the agent of `transport` sends from `local` to `remote`.
  /// A connection known to carry another transport is not it, and with `named_only` (a
  /// datagram that is not STUN, on a connection with several transports) neither is one
  /// whose transport is not known yet: its 5-tuple may be another transport's too.
  ///
  /// Two simultaneous-open candidates can end with two connections of one 5-tuple, each
  /// side's check having opened one before the other's reached it, the other side accepting
  /// each. RFC 6544 section 7.1 has one connection per 5-tuple ("it first opens a TCP
  /// connection, if none yet exists, for the 5-tuple defined by the candidate pair") and
  /// section 9.2 reuses an existing one: of two established ones both ends take the one the
  /// controlling agent opened (`controlling`: this agent's role), its own connection on the
  /// controlling side and the accepted one on the controlled side, so that their checks and
  /// media converge on one connection and the other is closed as unused once ICE completes
  /// (section 8), by both ends the same.
  fn connection_for(
    &self,
    local: SocketAddr,
    remote: SocketAddr,
    transport: TransportId,
    named_only: bool,
    controlling: bool,
  ) -> Option<StreamId> {
    let active =
      local.port() == ACTIVE_PORT && self.active.contains(&local.ip());
    let mut connecting = None;
    let mut open = None;
    for c in self.table.connections() {
      if c.tag != ICE_TCP
        || c.remote != remote
        || c.state == StreamState::Closing
      {
        continue;
      }
      match self.connection_transport.get(&c.id) {
        Some(t) if *t != transport => continue,
        None if named_only => continue,
        _ => {}
      }
      let fits = if active {
        self.active_connections.contains(&c.id) && c.local.ip() == local.ip()
      } else {
        !self.active_connections.contains(&c.id)
          && (c.local == local || c.requested_local == local)
      };
      if fits {
        if c.state == StreamState::Open {
          let opened_here = matches!(c.origin, StreamOrigin::Connected);
          if opened_here == controlling {
            // The controlling agent's connection (see above).
            return Some(c.id);
          }
          open.get_or_insert(c.id);
          continue;
        }
        connecting.get_or_insert(c.id);
      }
    }
    open.or(connecting)
  }

  /// Opens a connection from the active candidate on `ip` (an ephemeral port of that
  /// interface, RFC 6544 section 7.1) to `remote`, for the agent of `on`.
  fn connect_active(
    &mut self,
    on: TransportId,
    ip: IpAddr,
    remote: SocketAddr,
  ) -> Option<StreamId> {
    let id = self
      .table
      .connect(
        SocketAddr::new(ip, 0),
        remote,
        Framing::Rfc4571,
        ICE_TCP,
        false,
        None,
      )
      .ok()?;
    self.active_connections.insert(id);
    self.connection_transport.insert(id, on);
    Some(id)
  }
}

impl EngineStreams {
  pub(crate) fn new(
    settings: StreamSettings,
    urls: &[ice::url::Url],
    turn_tls: &super::turn_tls::TurnTlsConfig,
    prefer_post_quantum_1024: bool,
    require_post_quantum: bool,
  ) -> Self {
    let inner = if urls.iter().any(is_stun_or_turn_url) {
      Some(Box::new(EngineStreamsInner::new(
        settings,
        urls,
        turn_tls.clone(),
        prefer_post_quantum_1024,
        require_post_quantum,
      )))
    } else {
      None
    };
    Self {
      settings,
      driver_seen: false,
      inner,
    }
  }

  #[inline]
  pub(crate) fn inner(&self) -> Option<&EngineStreamsInner> {
    self.inner.as_deref()
  }

  #[inline]
  pub(crate) fn inner_mut(&mut self) -> Option<&mut EngineStreamsInner> {
    self.inner.as_deref_mut()
  }

  /// Whether `local` is the base of a TCP candidate the engine gathered.
  fn manages(&self, local: SocketAddr) -> bool {
    self.inner().is_some_and(|s| s.manages(local))
  }

  /// Whether the end of gathering of `transport` waits: for listeners and TURN links a
  /// driver serves, for TURN-over-DTLS links and for the server-reflexive probes (over UDP
  /// whatever the driver, a name only with one).
  fn end_of_gathering_waits(&self, transport: TransportId) -> bool {
    self
      .inner()
      .is_some_and(|s| s.end_of_gathering_waits(transport, self.driver_seen))
  }

  /// The engine's bound passive and simultaneous-open ICE-TCP listeners of `transport`.
  pub(crate) fn bound_tcp_listeners(
    &self,
    transport: TransportId,
  ) -> Vec<(SocketAddr, TcpType)> {
    self
      .inner()
      .map_or_else(Vec::new, |s| s.bound_tcp_listeners(transport))
  }
}

/// RFC 7983's first-byte ranges for what may travel on an ICE-TCP connection: STUN, DTLS,
/// RTP / RTCP. Anything else means the RFC 4571 framing is lost (RFC 4571 section 2).
fn demultiplexable(first: u8) -> bool {
  matches!(first, 0..=3 | 20..=63 | 128..=191)
}

/// An engine-made candidate attribute value (`foundation component transport priority ...`)
/// with its priority set to 0, which the agent reads as "rank it"
/// (`RTCPeerConnection::add_engine_local_candidate`).
fn unranked_candidate(value: &str) -> String {
  let mut tokens: Vec<&str> = value.split_whitespace().collect();
  if let Some(priority) = tokens.get_mut(3) {
    *priority = "0";
  }
  tokens.join(" ")
}

/// An application's candidate attribute value whose priority is the one a lone candidate of
/// its type has (local preference 65535, TCP other-pref 8191: what a candidate built without a
/// priority, `CandidateHostConfig` and the like, writes into its string), with that priority
/// set to 0 so the agent ranks it as one of several (RFC 8445 section 5.1.2.1: "the local
/// preference MUST be unique for each one"; RFC 8421 sections 4 and 5). `None` when the
/// value carries any other priority: one the application chose is its own.
pub(crate) fn lone_priority_unranked(value: &str) -> Option<String> {
  let given = ice::candidate::unmarshal_candidate(value).ok()?;
  let unranked = unranked_candidate(value);
  let lone = ice::candidate::unmarshal_candidate(&unranked).ok()?;
  (given.priority() == lone.priority()).then_some(unranked)
}

pub(crate) fn tcp_context(
  local: SocketAddr,
  peer: SocketAddr,
) -> TransportContext {
  TransportContext {
    local_addr: local,
    peer_addr: peer,
    transport_protocol: TransportProtocol::TCP,
    ecn: None,
  }
}

impl RTCPeerConnection {
  /// Ensures `self.streams.inner` is initialized, seeding it with any local host
  /// candidates already registered on the ICE agents (for Happy Eyeballs history,
  /// NAT64 host IP tracking, and TURN UDP bases).
  pub(crate) fn streams_inner_mut(&mut self) -> &mut EngineStreamsInner {
    if self.streams.inner.is_none() {
      let mut inner = Box::new(EngineStreamsInner::new(
        self.streams.settings,
        &[],
        self.setting_engine.turn_tls.clone(),
        self.setting_engine.prefer_post_quantum_1024,
        self.setting_engine.require_post_quantum_key_exchange,
      ));
      for transport_id in self.pipeline_context.transports.ids() {
        for candidate in self
          .ice_transport_of(transport_id)
          .agent
          .get_local_candidates()
        {
          if candidate.candidate_type() == CandidateType::Host {
            let addr = candidate.addr();
            if !addr.ip().is_unspecified() {
              inner.history.interface(addr.ip());
              inner.nat64.host_ips.insert(addr.ip());
              if !candidate.network_type().is_tcp() {
                inner.turn.note_udp_base(transport_id, addr);
              }
            }
          }
        }
      }
      self.streams.inner = Some(inner);
    }
    self
      .streams
      .inner
      .as_deref_mut()
      .expect("initialized above")
  }

  /// Updates the STUN and TURN server lists for future ICE generations (`set_configuration`),
  /// avoiding allocating `EngineStreamsInner` when no STUN/TURN servers are configured.
  pub(crate) fn set_stream_servers(&mut self, urls: &[ice::url::Url]) {
    if self.streams.inner.is_none() && !urls.iter().any(is_stun_or_turn_url) {
      return;
    }
    let inner = self.streams_inner_mut();
    inner.srflx.set_servers(urls);
    inner.turn.set_servers(urls);
  }

  /// Whether ICE of `transport` has had a pair selected for [`CONCLUSION_GRACE`]: the same
  /// pair, since a new selected pair starts the wait over. Before that, nothing that is not
  /// the selected pair's is closed.
  pub(crate) fn ice_settled(&mut self, transport: TransportId) -> bool {
    if self.streams.inner.is_none() {
      return false;
    }
    let now = self.pipeline_context.now;
    // ICE concluded: RFC 8445's selection (nominated), not the pair data goes on before it.
    let pair = self
      .ice_transport_of(transport)
      .agent
      .get_nominated_candidate_pair()
      .map(|(local, remote)| (local.addr(), remote.addr()));
    let Some(inner) = self.streams.inner_mut() else {
      return false;
    };
    let concluded = &mut inner.concluded;
    let Some(pair) = pair else {
      concluded.retain(|(t, _, _)| *t != transport);
      return false;
    };
    match concluded.iter_mut().find(|(t, _, _)| *t == transport) {
      Some(entry) if entry.1 == pair => now >= entry.2 + CONCLUSION_GRACE,
      Some(entry) => {
        *entry = (transport, pair, now);
        false
      }
      None => {
        concluded.push((transport, pair, now));
        false
      }
    }
  }

  /// When the next [`CONCLUSION_GRACE`] ends, for `poll_timeout`.
  pub(crate) fn conclusion_timeout(&self) -> Option<Instant> {
    let inner = self.streams.inner()?;
    let now = self.pipeline_context.now;
    inner
      .concluded
      .iter()
      .map(|(_, _, at)| *at + CONCLUSION_GRACE)
      .filter(|end| *end > now)
      .min()
  }

  /// The next thing the driver is to do with a socket: listen for, open, close or reset a
  /// TCP connection. Poll it, as `poll_write`, after each input. See
  /// [`rtci::shared::stream`](shared::stream) for the commands and the module documentation
  /// of `streams` for who owns what.
  pub fn poll_stream_command(&mut self) -> Option<StreamCommand> {
    self.streams.driver_seen = true;
    self.streams.inner.as_ref()?;
    self.release_removed_transports();
    self.start_turn_links();
    // Permissions for remote candidates learned since (relayed TCP candidates).
    if self.streams.inner().is_some_and(|s| s.turn.has_tcp_relay()) {
      let now = self.pipeline_context.now;
      self.turn_tcp_permissions(now);
      self.pump_turn(now);
    }
    self.open_lite_tcp_connections();
    self.settle_lite_tcp_updates();
    self.route_stream_writes();
    self.close_unused_tcp_connections();
    self.close_settled_srflx_connections();
    self.close_settled_turn_links();
    self.streams.inner_mut()?.table.poll_command()
  }

  /// The next bytes to write on one of the engine's connections, after every earlier
  /// transmit of that connection. Report what reached the socket with
  /// [`StreamEvent::Written`]: it is the back-pressure signal.
  pub fn poll_stream_transmit(&mut self) -> Option<StreamTransmit> {
    self.streams.driver_seen = true;
    self.streams.inner.as_ref()?;
    self.route_stream_writes();
    let dscp = self.stream_dscp();
    self
      .streams
      .inner_mut()?
      .table
      .poll_transmit()
      .map(|mut transmit| {
        transmit.dscp = dscp;
        transmit
      })
  }

  /// What the driver did: a listener bound or failed, a connection established or failed,
  /// bytes written, a connection closed or reset.
  ///
  /// # Errors
  ///
  /// An error of a connection's security layer.
  pub fn handle_stream_event(
    &mut self,
    now: Instant,
    event: StreamEvent,
  ) -> Result<()> {
    self.streams.driver_seen = true;
    self.pipeline_context.observe(now);
    let result = self.streams_inner_mut().table.handle_event(event);
    self.process_stream_notices(now);
    result
  }

  /// The driver accepted a connection from `remote` on `listener`, arriving on `local`.
  /// Returns the connection's id, or `None` when the engine does not take it: the driver
  /// closes the socket then.
  pub fn handle_stream_accepted(
    &mut self,
    now: Instant,
    listener: ListenerId,
    local: SocketAddr,
    remote: SocketAddr,
  ) -> Option<StreamId> {
    self.streams.driver_seen = true;
    self.pipeline_context.observe(now);
    if self.is_closed() || self.streams.inner.is_none() {
      return None;
    }
    // A connection from a source the embedder's address policy refuses is not taken: the
    // driver closes the socket, and nothing it would carry reaches the ICE agent.
    if !self.address_allowed(remote, ice::AddressPurpose::InboundDatagramSource)
    {
      debug!(
        "refused a connection on {listener} from {remote}: the address policy"
      );
      return None;
    }
    let inner = self.streams.inner_mut()?;
    let id = inner.table.accept(listener, local, remote);
    trace!("accepted {id:?} on {listener} from {remote}");
    if let Some(id) = id
      && let Some(transport) = inner.transport_of_listener(listener)
    {
      inner.connection_transport.insert(id, transport);
    }
    id
  }

  /// Bytes the driver read from a connection, in whatever piece the socket gave them.
  ///
  /// # Errors
  ///
  /// [`Error::ErrUnknownStream`]; the connection's stream is not of its framing or its
  /// layer failed (the connection is then reset).
  pub fn handle_stream_read(
    &mut self,
    now: Instant,
    id: StreamId,
    data: &[u8],
  ) -> Result<()> {
    self.streams.driver_seen = true;
    self.pipeline_context.observe(now);
    let inner = self.streams.inner_mut().ok_or(Error::ErrUnknownStream)?;
    let info = inner.table.info(id).ok_or(Error::ErrUnknownStream)?;
    let messages = match inner.table.read(id, data) {
      Ok(messages) => messages,
      Err(err) => {
        self.process_stream_notices(now);
        return Err(err);
      }
    };
    if info.tag == TURN {
      self.turn_messages(now, id, messages);
      self.process_stream_notices(now);
      return Ok(());
    }
    if info.tag == SRFLX {
      self.srflx_messages(now, id, messages);
      self.process_stream_notices(now);
      return Ok(());
    }
    if info.tag == TURN_DATA {
      self.turn_data_messages(now, id, messages);
      self.process_stream_notices(now);
      return Ok(());
    }
    if info.tag != ICE_TCP {
      return Ok(());
    }
    // ICE-TCP data from a source the embedder's address policy refuses (one it refused
    // after the connection was made): dropped, and the connection reset.
    if !self
      .address_allowed(info.remote, ice::AddressPurpose::InboundDatagramSource)
    {
      debug!(
        "{id}: data from {}: the address policy refuses the source, reset",
        info.remote
      );
      if let Some(inner) = self.streams.inner_mut() {
        inner.table.reset(id);
      }
      self.process_stream_notices(now);
      return Ok(());
    }
    let local = self
      .streams
      .inner()
      .expect("streams inner initialized")
      .agent_local(id, info.local);
    for message in messages {
      // A null packet (RFC 4571 section 2) carries nothing.
      let Some(&first) = message.first() else {
        continue;
      };
      let transport = tcp_context(local, info.remote);
      // The connection's transport; for one accepted on a port several transports
      // share, the one its first check names (RFC 8445 section 7.2.2).
      // Only what names its transport ties the connection to one: anything else on a
      // port several transports share (DTLS on a connection the peer reopened, RFC 6544
      // section 11.1) could be either's, and waits for a check to name it.
      let on = match self
        .streams
        .inner()
        .and_then(|s| s.connection_transport.get(&id).copied())
      {
        Some(on) => on,
        None => match self
          .pipeline_context
          .transports
          .route_named(&transport, &message)
        {
          Some(on) => {
            if let Some(inner) = self.streams.inner_mut() {
              inner.connection_transport.insert(id, on);
            }
            on
          }
          None => {
            debug!("{id}: a frame before a check names its transport: dropped");
            if let Some(inner) = self.streams.inner_mut() {
              inner.unroutable += 1;
            }
            continue;
          }
        },
      };
      // Two lite agents: the peer's active candidate opened this connection for the
      // selected pair; the agent knows that peer by the candidate's address (port 9),
      // not by the connection's ephemeral port (RFC 6544 section 6.1).
      let transport = self
        .lite_pair_peer(on, id)
        .map_or(transport, |peer| tcp_context(local, peer));
      if !demultiplexable(first) {
        debug!(
          "{id}: a frame that is neither STUN, DTLS nor RTP: framing lost, reset"
        );
        if let Some(inner) = self.streams.inner_mut() {
          inner.table.reset(id);
        }
        self.with_transport(on, |pc| {
          pc.ice_transport_mut().agent.handle_transport_error(
            now,
            transport,
            TransportError::NotStun,
          )
        });
        break;
      }
      let first_answer = self
        .streams
        .inner_mut()
        .is_some_and(|s| s.answered.insert(id))
        && info.origin == StreamOrigin::Connected;
      self.read_on_transport(
        on,
        TaggedBytesMut {
          now,
          transport,
          message: BytesMut::from(&message[..]),
        },
      );
      // RFC 6544 section 7.1: on a connection this agent opened, a first answer that is
      // not STUN closes it (the agent has failed the pairs of that remote candidate).
      // Two lite agents send no connectivity check (RFC 8445 section 6.1.1): the first
      // thing the peer sends on the connection is DTLS, and that is no failed check.
      let lite_lite = {
        let agent = &self.ice_transport_of(on).agent;
        agent.is_lite() && agent.is_remote_lite()
      };
      if first_answer && first > 3 && !lite_lite {
        debug!("{id}: the first answer is not STUN, the connection is closed");
        if let Some(inner) = self.streams.inner_mut() {
          inner.table.reset(id);
        }
        break;
      }
    }
    self.process_stream_notices(now);
    Ok(())
  }

  /// The ICE username fragment the peer's checks address this connection by (RFC 8445
  /// section 7.2.2: a Binding request's USERNAME is `<this ufrag>:<the peer's>`). A driver
  /// that shares one UDP port or one ICE-TCP listening port between peer connections routes
  /// by it (`rtci-stream-driver`'s `UfragMux`); read it again after each local description,
  /// since an ICE restart changes it. During a restart the previous one stays in use until
  /// the restart completes.
  pub fn ice_username_fragment(&self) -> String {
    self
      .ice_transport()
      .agent
      .get_local_credentials()
      .ufrag
      .clone()
  }

  /// The ICE username fragment of every transport of the connection, the default one's
  /// first: a connection with sections outside a BUNDLE group has a transport, with its
  /// own ufrag, per section or group (RFC 9429 section 5.2.1). A driver that shares a port
  /// between peer connections registers each of them for this connection; the engine then
  /// gives what arrives on the shared port to the transport its checks name.
  pub fn ice_username_fragments(&self) -> Vec<String> {
    let default = self.pipeline_context.transports.default_id();
    let mut ids = self.pipeline_context.transports.ids().to_vec();
    ids.sort_by_key(|id| *id != default);
    ids
      .into_iter()
      .map(|id| {
        self
          .ice_transport_of(id)
          .agent
          .get_local_credentials()
          .ufrag
          .clone()
      })
      .collect()
  }

  /// Requests the TCP candidates of the address of a UDP host candidate the application just
  /// added (`candidate_value`), or adds them again when they are bound already (a new ICE
  /// generation re-gathering the same addresses).
  /// The candidate is of the active transport (the default one, or the one
  /// [`Self::with_transport`] names), and so are its TCP candidates.
  pub(crate) fn gather_tcp_candidates(&mut self, candidate_value: &str) {
    if !self.streams.settings.tcp_candidates || self.is_closed() {
      return;
    }
    let on = self.pipeline_context.transports.active_id();
    let Ok(candidate) = ice::candidate::unmarshal_candidate(candidate_value)
    else {
      return;
    };
    if candidate.candidate_type() != CandidateType::Host
      || candidate.network_type().is_tcp()
    {
      return;
    }
    let Ok(ip) = candidate.address().parse::<IpAddr>() else {
      return;
    };
    let accepted = self
      .ice_transport()
      .agent
      .get_local_candidates()
      .iter()
      .any(|c| c.addr() == candidate.addr() && !c.network_type().is_tcp());
    let network = if ip.is_ipv4() {
      NetworkType::Tcp4
    } else {
      NetworkType::Tcp6
    };
    let types = &self.setting_engine.candidates.ice_network_types;
    if !accepted || (!types.is_empty() && !types.contains(&network)) {
      return;
    }
    let existing = self.streams.inner().and_then(|s| {
      s.gathers
        .iter()
        .find(|g| g.transport == on && g.ip == ip)
        .map(|gather| {
          let bound: Vec<(SocketAddr, TcpType)> = gather
            .listeners
            .iter()
            .filter_map(|l| l.bound.map(|a| (a, l.tcp_type)))
            .collect();
          (bound, gather.active_added)
        })
    });
    if let Some((bound, active)) = existing {
      for (addr, tcp_type) in bound {
        self.add_engine_tcp_candidate(on, addr, tcp_type);
        // A new ICE generation asks the STUN servers again (`srflx::EngineSrflx::add`).
        self.gather_srflx_tcp(on, addr, tcp_type);
      }
      if active {
        self.add_engine_tcp_candidate(
          on,
          SocketAddr::new(ip, ACTIVE_PORT),
          TcpType::Active,
        );
      }
      return;
    }
    let simultaneous_open = self.streams.settings.simultaneous_open;
    let inner = self.streams_inner_mut();
    let any = SocketAddr::new(ip, 0);
    let mut listeners = vec![GatherListener {
      id: inner.table.listen(any, Framing::Rfc4571, ICE_TCP, false),
      tcp_type: TcpType::Passive,
      bound: None,
      failed: false,
    }];
    if simultaneous_open {
      listeners.push(GatherListener {
        id: inner.table.listen(any, Framing::Rfc4571, ICE_TCP, true),
        tcp_type: TcpType::SimultaneousOpen,
        bound: None,
        failed: false,
      });
    }
    inner.gathers.push(TcpGather {
      transport: on,
      ip,
      listeners,
      active_added: false,
    });
  }

  /// The end-of-gathering sentinel of the default transport: held back while the engine's
  /// listeners are being bound for a driver that serves them, so their candidates are not
  /// refused (RFC 8838 section 13); given at once otherwise.
  pub(crate) fn finish_local_gathering_after_streams(&mut self) {
    // While the transport's candidates are pooled the end follows them out
    // (`candidate_pool`).
    if self.hold_end_of_candidates_in_pool() {
      return;
    }
    if !self.defer_end_of_gathering() {
      self.release_unserved_tcp_listeners();
      self.finish_local_gathering();
    }
  }

  /// The end of candidates of the active transport came before the application first
  /// served the stream interface (no `poll_stream_command` or `handle_stream_*` yet): the
  /// engine cannot know a driver will bind its listeners, so the end of gathering does not
  /// wait for them, and a TCP candidate made once one is bound would follow the
  /// end-of-candidates indication, which RFC 8838 section 13 forbids ("an agent MUST NOT
  /// convey any more candidates after it has conveyed an end-of-candidates indication").
  /// Those listeners would listen for connections no candidate announces: they are
  /// released (a driver that polls later sees each `Listen` followed by its
  /// `StopListening`) and the application is told, at warn level, what to do instead. An
  /// ICE restart gathers them afresh.
  fn release_unserved_tcp_listeners(&mut self) {
    if self.streams.driver_seen {
      return;
    }
    let on = self.pipeline_context.transports.active_id();
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let unserved: Vec<ListenerId> = inner
      .gathers
      .iter()
      .filter(|g| g.transport == on)
      .flat_map(|g| g.listeners.iter().map(|l| l.id))
      .collect();
    if unserved.is_empty() {
      return;
    }
    log::warn!(
      "end of candidates before the stream interface was first served: the engine's TCP \
             candidates are not gathered ({} listener(s) released); poll `poll_stream_command` \
             before adding the end of candidates to have them (RFC 8838 section 13)",
      unserved.len()
    );
    for listener in unserved {
      inner.table.stop_listening(listener);
    }
    inner.gathers.retain(|g| g.transport != on);
  }

  /// Whether the end of gathering of the active transport waits for the engine's listeners
  /// and TURN allocations of that transport; it is then given once they are settled
  /// ([`Self::finish_deferred_gathering`]).
  pub(crate) fn defer_end_of_gathering(&mut self) -> bool {
    let on = self.pipeline_context.transports.active_id();
    let wait = self.streams.end_of_gathering_waits(on);
    if wait {
      if let Some(inner) = self.streams.inner_mut() {
        inner.end_of_gathering_deferred.insert(on);
      }
      // An Allocate that waited for a base of a new DTLS association while the
      // application could still give one (`five_tuple_kept_for_data`) has its answer:
      // none is coming, and it goes on from the held 5-tuple now, not at the next timer.
      let now = self.pipeline_context.now;
      self.start_waiting_udp_attempts(now);
    }
    wait
  }

  /// Adds a candidate the engine gathered for `transport`: as the application's own on the
  /// default transport, through that transport's path on another one.
  ///
  /// The candidate goes in without a priority, so that the agent ranks it among the local
  /// candidates of its type (RFC 8445 section 5.1.2.1: "If there are multiple candidates for
  /// a particular component for a particular data stream that have the same type, the local
  /// preference MUST be unique for each one"; section 5.1.2.2 says the same of relayed
  /// candidates from several TURN servers). The string `value` was written with the priority
  /// of a lone candidate of its type, which the agent would otherwise keep as given.
  pub(crate) fn add_engine_local_candidate(
    &mut self,
    transport: TransportId,
    value: &str,
    url: Option<&str>,
    relay_protocol: Option<RTCIceServerTransportProtocol>,
  ) -> Result<()> {
    if self
      .pipeline_context
      .transports
      .transport(transport)
      .is_none()
    {
      return Ok(());
    }
    let unranked = unranked_candidate(value);
    let value = unranked.as_str();
    // One path for every transport (mt-4): the candidate is the active transport's. It is
    // the engine's own: held until a description represents its generation
    // (`early_candidates`).
    self.early_candidates.engine_candidate = true;
    let added = self.with_transport(transport, |pc| {
      pc.add_ice_local_candidate(value, url, relay_protocol)
    });
    self.early_candidates.engine_candidate = false;
    added
  }

  fn add_engine_tcp_candidate(
    &mut self,
    transport: TransportId,
    addr: SocketAddr,
    tcp_type: TcpType,
  ) {
    let candidate = CandidateHostConfig {
      base_config: CandidateConfig {
        network: "tcp".to_owned(),
        address: addr.ip().to_string(),
        port: addr.port(),
        component: 1,
        ..Default::default()
      },
      tcp_type,
    }
    .new_candidate_host();
    let value = candidate
      .and_then(|c| {
        crate::peer_connection::transport::RTCIceCandidate::from(&c).to_json()
      })
      .map(|init| {
        init
          .candidate
          .strip_prefix("candidate:")
          .unwrap_or(&init.candidate)
          .to_owned()
      });
    let value = match value {
      Ok(value) => value,
      Err(err) => {
        debug!("TCP candidate {addr} not made: {err}");
        return;
      }
    };
    let inner = self.streams_inner_mut();
    match tcp_type {
      TcpType::Active => {
        inner.active.insert(addr.ip());
      }
      _ => {
        inner.bound.insert(addr);
      }
    }
    if let Err(err) =
      self.add_engine_local_candidate(transport, &value, None, None)
    {
      debug!("TCP candidate {addr} not added: {err}");
    }
  }

  fn process_stream_notices(&mut self, now: Instant) {
    if self.streams.inner.is_none() {
      return;
    }
    while let Some(notice) =
      self.streams.inner_mut().and_then(|s| s.table.poll_notice())
    {
      match notice {
        StreamNotice::Listening {
          listener,
          tag: ICE_TCP,
          local,
        } => {
          let mut add = vec![];
          if let Some(inner) = self.streams.inner_mut()
            && let Some(gather) = inner
              .gathers
              .iter_mut()
              .find(|g| g.listeners.iter().any(|l| l.id == listener))
          {
            if let Some(l) =
              gather.listeners.iter_mut().find(|l| l.id == listener)
            {
              l.bound = Some(local);
              add.push((gather.transport, local, l.tcp_type));
            }
            if !gather.active_added {
              gather.active_added = true;
              add.push((
                gather.transport,
                SocketAddr::new(gather.ip, ACTIVE_PORT),
                TcpType::Active,
              ));
            }
          }
          for (transport, addr, tcp_type) in add {
            self.add_engine_tcp_candidate(transport, addr, tcp_type);
            // Its server-reflexive candidates (RFC 6544 section 5.2).
            self.gather_srflx_tcp(transport, addr, tcp_type);
          }
        }
        StreamNotice::ListenFailed {
          listener,
          tag: ICE_TCP,
          ..
        } => {
          let mut active = None;
          if let Some(inner) = self.streams.inner_mut()
            && let Some(gather) = inner
              .gathers
              .iter_mut()
              .find(|g| g.listeners.iter().any(|l| l.id == listener))
          {
            if let Some(l) =
              gather.listeners.iter_mut().find(|l| l.id == listener)
            {
              l.failed = true;
            }
            // The active candidate needs no listener.
            if !gather.active_added {
              gather.active_added = true;
              active = Some((
                gather.transport,
                SocketAddr::new(gather.ip, ACTIVE_PORT),
              ));
            }
          }
          if let Some((transport, addr)) = active {
            self.add_engine_tcp_candidate(transport, addr, TcpType::Active);
          }
        }
        StreamNotice::ConnectFailed {
          id,
          tag: ICE_TCP,
          local,
          remote,
        } => {
          // RFC 6544 section 7.1: the pair's check has failed.
          let local = if let Some(inner) = self.streams.inner_mut() {
            let local = inner.agent_local(id, local);
            inner.active_connections.remove(&id);
            local
          } else {
            local
          };
          debug!("{id} from {local} to {remote} could not be established");
          self.stream_transport_error(id, tcp_context(local, remote));
        }
        StreamNotice::Closed {
          id,
          tag: ICE_TCP,
          local,
          remote,
          reset,
        } => {
          let local = if let Some(inner) = self.streams.inner_mut() {
            let local = inner.agent_local(id, local);
            inner.active_connections.remove(&id);
            inner.answered.remove(&id);
            local
          } else {
            local
          };
          debug!("{id} from {local} to {remote} ended (reset: {reset})");
          // A check still waiting on it will not be answered there. A valid pair is
          // left to consent: an active or simultaneous-open side reopens its
          // connection with the next write (RFC 6544 section 11.1).
          self.stream_transport_error(id, tcp_context(local, remote));
        }
        StreamNotice::Connected {
          id,
          tag: TURN,
          local,
          remote,
        } => self.turn_connected(now, id, local, remote),
        StreamNotice::ConnectFailed { id, tag: TURN, .. }
        | StreamNotice::Closed { id, tag: TURN, .. } => {
          self.turn_connection_ended(now, id)
        }
        StreamNotice::ConnectFailed { id, tag: SRFLX, .. }
        | StreamNotice::Closed { id, tag: SRFLX, .. } => {
          self.srflx_connection_ended(now, id)
        }
        StreamNotice::Connected {
          id,
          tag: TURN_DATA,
          local,
          ..
        } => self.turn_data_connected(now, id, local),
        StreamNotice::ConnectFailed {
          id, tag: TURN_DATA, ..
        }
        | StreamNotice::Closed {
          id, tag: TURN_DATA, ..
        } => self.turn_data_ended(now, id),
        StreamNotice::Resolved { query, addresses } => {
          self.name_resolved(query, None, &addresses)
        }
        StreamNotice::ResolvedFamily {
          query,
          ipv6,
          addresses,
        } => self.name_resolved(query, Some(ipv6), &addresses),
        StreamNotice::ResolvedRecords { query, records } => {
          self.records_resolved(query, &records)
        }
        _ => {}
      }
    }
    self.finish_deferred_gathering();
  }

  /// Records the engine asked the driver for: a TURN link's or a server-reflexive probe's.
  fn records_resolved(
    &mut self,
    query: u64,
    records: &[shared::stream::DnsRecord],
  ) {
    if !self.turn_records(query, records) {
      self.srflx_records(query, records);
    }
  }

  /// A name the engine asked the driver for: a server-reflexive probe's or a TURN link's.
  fn name_resolved(
    &mut self,
    query: u64,
    ipv6: Option<bool>,
    addresses: &[SocketAddr],
  ) {
    if self.nat64_resolved(query, ipv6, addresses) {
      return;
    }
    if !self.srflx_resolved(query, ipv6, addresses) {
      self.turn_resolved(query, ipv6, addresses);
    }
  }

  /// A host candidate's address (RFC 8305 section 7's detection, `Nat64::ipv6_only`): on an
  /// IPv6-only host with a STUN or TURN server given by an IPv4 address, the NAT64 prefix is
  /// asked for (RFC 7050 section 3: the AAAA records of `ipv4only.arpa`, through the driver's
  /// resolver), once. Servers given by name need nothing: DNS64 synthesizes their AAAA
  /// records.
  pub(crate) fn nat64_note_host(&mut self, ip: IpAddr) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    inner.nat64.host_ips.insert(ip);
    self.nat64_ask_if_due();
  }

  /// Asks for the NAT64 prefix when the host is IPv6-only and a configured server is an
  /// IPv4 literal, once the engine may gather (RFC 9429 sections 3.5.4 and 4.1.1: from the
  /// first local description on, `engine_gathering_allowed`).
  pub(crate) fn nat64_ask_if_due(&mut self) {
    let Some(inner) = self.streams.inner() else {
      return;
    };
    if inner.nat64.state != Nat64State::Idle
      || !inner.nat64.ipv6_only()
      || !self.engine_gathering_allowed()
    {
      return;
    }
    let ipv4_server = self.configuration.ice_servers.iter().any(|server| {
      server.urls.iter().any(|u| {
        ice::url::Url::parse_url(u)
          .is_ok_and(|url| url.host.parse::<std::net::Ipv4Addr>().is_ok())
      })
    });
    if !ipv4_server {
      return;
    }
    let until = self.pipeline_context.now + shared::stream::RECORDS_TIMEOUT;
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    let query = inner
      .table
      .resolve(shared::stream::nat64::IPV4ONLY_ARPA.to_owned(), 0);
    debug!("IPv6-only host: asking for the NAT64 prefix (RFC 7050)");
    inner.nat64.state = Nat64State::Asking { query, until };
  }

  /// The answer to the NAT64 prefix query: the AAAA records (all addresses at once, or the
  /// IPv6 family's; an A answer alone changes nothing). Returns whether `query` was it.
  fn nat64_resolved(
    &mut self,
    query: u64,
    ipv6: Option<bool>,
    addresses: &[SocketAddr],
  ) -> bool {
    let Some(inner) = self.streams.inner_mut() else {
      return false;
    };
    if !matches!(inner.nat64.state, Nat64State::Asking { query: q, .. } if q == query)
    {
      return false;
    }
    if ipv6 == Some(false) {
      return true;
    }
    let ips: Vec<IpAddr> = addresses.iter().map(SocketAddr::ip).collect();
    let prefixes = shared::stream::nat64::discover_prefixes(&ips);
    debug!("NAT64 prefixes: {prefixes:?}");
    inner.nat64.state = if prefixes.is_empty() {
      Nat64State::Absent
    } else {
      Nat64State::Known(prefixes)
    };
    self.nat64_settled();
    true
  }

  /// The discovery has ended: the servers that waited for it start.
  fn nat64_settled(&mut self) {
    let now = self.pipeline_context.now;
    self.drive_srflx(now);
    self.start_turn_links();
    self.drive_turn_races(now);
    self.finish_deferred_gathering();
  }

  /// When an unanswered prefix query is given up.
  pub(crate) fn nat64_poll_timeout(&self) -> Option<Instant> {
    match self.streams.inner()?.nat64.state {
      Nat64State::Asking { until, .. } => Some(until),
      _ => None,
    }
  }

  /// An unanswered prefix query is given up at its deadline: no NAT64.
  pub(crate) fn nat64_handle_timeout(&mut self, now: Instant) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    if matches!(inner.nat64.state, Nat64State::Asking { until, .. } if now >= until)
    {
      debug!("no answer to the NAT64 prefix query: no NAT64");
      inner.nat64.state = Nat64State::Absent;
      self.nat64_settled();
    }
  }

  /// RFC 6544 section 7.1: a connection that failed or ended fails the checks waiting on it,
  /// on the agent of its transport (every agent when it is not known yet: a pair of another
  /// agent does not match the 5-tuple).
  fn stream_transport_error(
    &mut self,
    id: StreamId,
    transport: TransportContext,
  ) {
    let now = self.pipeline_context.now;
    let on = match self
      .streams
      .inner_mut()
      .and_then(|s| s.connection_transport.remove(&id))
    {
      Some(on) => vec![on],
      None => self.pipeline_context.transports.ids().to_vec(),
    };
    for t in on {
      self.with_transport(t, |pc| {
        pc.ice_transport_mut().agent.handle_transport_error(
          now,
          transport,
          TransportError::ConnectionFailed,
        )
      });
    }
  }

  /// The ends of gathering held back for the engine's listeners and TURN allocations, each
  /// once those of its transport are settled.
  pub(crate) fn finish_deferred_gathering(&mut self) {
    let Some(inner) = self.streams.inner() else {
      return;
    };
    if inner.end_of_gathering_deferred.is_empty() {
      return;
    }
    let ready: Vec<TransportId> = inner
      .end_of_gathering_deferred
      .iter()
      .copied()
      .filter(|t| !self.streams.end_of_gathering_waits(*t))
      .collect();
    for t in ready {
      if let Some(inner) = self.streams.inner_mut() {
        inner.end_of_gathering_deferred.remove(&t);
      }
      if self.pipeline_context.transports.transport(t).is_none() {
        continue;
      }
      // `finish_local_gathering` does nothing for a transport that has finished.
      self.with_transport(t, |pc| pc.finish_local_gathering());
    }
  }

  /// What the engine runs through `base`, a local address the host no longer has
  /// (`withdraw_local_candidates_of_base`), ends: the TURN allocations made through it
  /// (`let_go_of_turn_through`), its server-reflexive probes and keepalives
  /// (`end_srflx_of_lost_base`) and, on the transports in `address_gone` (no other UDP host
  /// candidate on its IP address), the ICE-TCP listeners on its IP address. Returns how
  /// many relayed candidates were withdrawn.
  pub(crate) fn let_go_of_lost_base(
    &mut self,
    base: SocketAddr,
    address_gone: &[TransportId],
  ) -> usize {
    if self.streams.inner.is_none() {
      return 0;
    }
    let relays = self.let_go_of_turn_through(base, address_gone);
    self.end_srflx_of_lost_base(base, address_gone);
    if let Some(inner) = self.streams.inner_mut() {
      let mut stopped = Vec::new();
      inner.gathers.retain(|g| {
        let gone = g.ip == base.ip() && address_gone.contains(&g.transport);
        if gone {
          stopped.extend(g.listeners.iter().map(|l| l.id));
        }
        !gone
      });
      for listener in stopped {
        debug!("{listener}: the host no longer has {}: stopped", base.ip());
        inner.table.stop_listening(listener);
      }
    }
    relays
  }

  /// After a rollback (`revert_local_ice_restart`): the candidates of the addresses the
  /// host lost since the restart was applied, and the relayed candidates of the allocations
  /// let go with them, are withdrawn from the restored session of the active transport.
  pub(crate) fn withdraw_lost_candidates_again(&mut self) {
    let Some(inner) = self.streams.inner() else {
      return;
    };
    if inner.lost_bases.is_empty() && inner.lost_relays.is_empty() {
      return;
    }
    let bases = inner.lost_bases.clone();
    let relays = inner.lost_relays.clone();
    for base in bases {
      self.withdraw_candidates_of_lost_base(base);
    }
    let now = self.pipeline_context.now;
    let agent = &mut self.ice_transport_mut().agent;
    for (addr, protocol) in relays {
      agent.withdraw_local_candidate(now, addr, protocol);
    }
  }

  /// Stops the listeners of `on`'s ICE-TCP gathering and closes its connections: the
  /// gathering of a rolled-back first local offer is discarded (RFC 9429 section 5.7).
  pub(crate) fn release_transport_streams(&mut self, on: TransportId) {
    let Some(inner) = self.streams.inner_mut() else {
      return;
    };
    let listeners: Vec<ListenerId> = inner
      .gathers
      .iter()
      .filter(|g| g.transport == on)
      .flat_map(|g| g.listeners.iter().map(|l| l.id))
      .collect();
    for listener in listeners {
      inner.table.stop_listening(listener);
    }
    inner.gathers.retain(|g| g.transport != on);
    inner.end_of_gathering_deferred.remove(&on);
    let closed: Vec<StreamId> = inner
      .connection_transport
      .iter()
      .filter(|(_, t)| **t == on)
      .map(|(id, _)| *id)
      .collect();
    for id in closed {
      inner.connection_transport.remove(&id);
      inner.table.close(id);
    }
  }

  /// Stops the listeners and closes the connections of transports a description removed
  /// (RFC 9143 section 7: a bundled section's own transport is released).
  pub(crate) fn release_removed_transports(&mut self) {
    if self.streams.inner.is_none() {
      return;
    }
    let ids = self.pipeline_context.transports.ids();
    if let Some(inner) = self.streams.inner_mut() {
      let gone: Vec<ListenerId> = inner
        .gathers
        .iter()
        .filter(|g| !ids.contains(&g.transport))
        .flat_map(|g| g.listeners.iter().map(|l| l.id))
        .collect();
      for listener in gone {
        inner.table.stop_listening(listener);
      }
      inner.gathers.retain(|g| ids.contains(&g.transport));
      inner.end_of_gathering_deferred.retain(|t| ids.contains(t));
      let closed: Vec<StreamId> = inner
        .connection_transport
        .iter()
        .filter(|(_, t)| !ids.contains(t))
        .map(|(id, _)| *id)
        .collect();
      for id in closed {
        inner.connection_transport.remove(&id);
        inner.table.close(id);
      }
    }
    self.release_removed_turn_links();
  }

  /// Moves the queued datagrams for the engine's TCP candidates onto their connections.
  pub(crate) fn route_stream_writes(&mut self) {
    let Some(inner) = self.streams.inner() else {
      return;
    };
    if inner.active.is_empty()
      && inner.bound.is_empty()
      && !inner.turn.has_relays()
    {
      return;
    }
    self.flush_writes();
    // The queue is filtered between two buffers kept from call to call (this runs at
    // every poll of the driver), in order: what routing a datagram queues behind the rest
    // is routed after it, as from one queue drained to the end.
    let mut pending = std::mem::take(&mut self.pipeline_context.write_outs);
    let mut kept =
      std::mem::take(&mut self.pipeline_context.scratch.kept_writes);
    loop {
      while let Some(msg) = pending.pop_front() {
        if let Some(msg) = self.route_stream_write(msg) {
          kept.push_back(msg);
        }
      }
      if self.pipeline_context.write_outs.is_empty() {
        break;
      }
      pending.append(&mut self.pipeline_context.write_outs);
    }
    self.pipeline_context.write_outs = kept;
    self.pipeline_context.scratch.kept_writes = pending;
  }

  /// Takes `msg` when it leaves from an engine TCP candidate (and returns `None`), else
  /// returns it for `poll_write`.
  pub(crate) fn route_stream_write(
    &mut self,
    msg: TaggedBytesMut,
  ) -> Option<TaggedBytesMut> {
    let Some(inner) = self.streams.inner() else {
      return Some(msg);
    };
    let local = msg.transport.local_addr;
    if msg.transport.transport_protocol == TransportProtocol::UDP
      && let Some(index) = inner.turn.link_of_relay(local)
    {
      // From a relayed candidate the engine allocated: through its TURN link.
      self.send_via_turn(index, msg);
      return None;
    }
    if msg.transport.transport_protocol == TransportProtocol::UDP
      && inner.turn.is_dead_relay(local)
    {
      // From the relayed candidate of an allocation that was lost: nowhere to go.
      return None;
    }
    // From a relayed TCP candidate: onto the data connection to its peer (RFC 6062).
    let msg = self.turn_tcp_write(msg)?;
    // Not known to come from one transport: the one its check names, or that knows the
    // peer.
    let on = self
      .pipeline_context
      .transports
      .route_outbound(&msg.transport, &msg.message)
      .unwrap_or_else(|| self.pipeline_context.transports.default_id());
    self.take_tcp_write(on, msg)
  }

  /// Takes `msg`, which the agent of `on` sends, when it leaves from an engine TCP
  /// candidate: onto the connection of that transport (opened when an active or
  /// simultaneous-open candidate needs one). Returns it otherwise.
  pub(crate) fn take_tcp_write(
    &mut self,
    on: TransportId,
    msg: TaggedBytesMut,
  ) -> Option<TaggedBytesMut> {
    let local = msg.transport.local_addr;
    if msg.transport.transport_protocol != TransportProtocol::TCP
      || !self.streams.manages(local)
    {
      return Some(msg);
    }
    let remote = msg.transport.peer_addr;
    let multi_transport = self.pipeline_context.transports.ids().len() > 1;
    let named_only =
      msg.message.first().is_none_or(|first| *first > 3) && multi_transport;
    let controlling = self.ice_transport_of(on).agent.role();
    let existing = self
      .streams
      .inner()
      .and_then(|s| {
        s.connection_for(local, remote, on, named_only, controlling)
      })
      .or_else(|| self.lite_pair_connection(on, local, remote));
    let inner = self.streams.inner_mut().expect("streams inner initialized");
    let id =
      match existing {
        Some(id) => Some(id),
        None
          if local.port() == ACTIVE_PORT
            && inner.active.contains(&local.ip()) =>
        {
          // RFC 6544 section 7.1: an active candidate opens its connection from that
          // interface, on an ephemeral port, when its check is sent.
          inner.connect_active(on, local.ip(), remote)
        }
        None
          if inner.gathers.iter().flat_map(|g| g.listeners.iter()).any(
            |l| {
              l.tcp_type == TcpType::SimultaneousOpen && l.bound == Some(local)
            },
          ) =>
        {
          // A simultaneous-open candidate connects from its own port (RFC 6544
          // section 7.1), beside its listener.
          let id = inner
            .table
            .connect(local, remote, Framing::Rfc4571, ICE_TCP, true, None)
            .ok();
          if let Some(id) = id {
            inner.connection_transport.insert(id, on);
          }
          id
        }
        // A passive candidate only answers on connections it accepted.
        None => None,
      };
    // A check or its answer from this transport's agent names the connection its own.
    if let Some(id) = id
      && !named_only
      && !inner.connection_transport.contains_key(&id)
      && multi_transport
    {
      inner.connection_transport.insert(id, on);
    }
    let sent = id
      .is_some_and(|id| matches!(inner.table.send(id, &msg.message), Ok(true)));
    if !sent {
      inner.unroutable += 1;
      trace!("no TCP connection takes a datagram from {local} to {remote}");
    }
    None
  }

  /// RFC 6544 section 8: once ICE has completed, the connections that do not carry the
  /// selected pair are closed, for each transport on its own. A connection whose transport
  /// is not known yet (accepted, nothing read) is closed once every transport has completed.
  ///
  /// The connection of the path an ICE restart replaced stays open while the agent still
  /// takes data on it (`Agent::retired_media_path`, a few seconds after the new pair was
  /// selected): the peer selects on its own and goes on sending on that path until it does
  /// (RFC 8445 section 12.2: be "prepared to receive data on any of the candidates provided
  /// in the most recent candidate exchange"). Closed at once, what it had sent and the
  /// packets it sends meanwhile are lost (seen as one RTP packet lost per SRTP re-keying
  /// when the call ran over ICE-TCP).
  fn close_unused_tcp_connections(&mut self) {
    if !self.streams.settings.close_unused_connections
      || self.is_closed()
      || self.streams.inner.is_none()
    {
      return;
    }
    let ids = self.pipeline_context.transports.ids();
    // Whether there is a connection to close at all. Without one, each transport is
    // still looked at (whether it has settled is recorded as it is seen), and nothing is
    // gathered for the connections (the poll that calls this runs after every input).
    let any_open = self.streams.inner().is_some_and(|s| {
      s.table
        .connections()
        .any(|c| c.tag == ICE_TCP && c.state != StreamState::Closing)
    });
    let mut completed: Vec<(TransportId, Vec<StreamId>)> = vec![];
    for t in &ids {
      let agent = &self.ice_transport_of(*t).agent;
      // Completed: a pair is selected (RFC 8445 section 6.1.2.1: nominated; not the pair
      // data goes on before that), and the agent has not failed.
      if agent.get_nominated_candidate_pair().is_none()
                || agent.state() == ice::state::ConnectionState::Failed
                // Two lite agents: the pair is the controlling agent's, still to come; a
                // connection it opened in parallel waits for it (RFC 6544 section 6.1).
                || agent.awaits_lite_update()
      {
        continue;
      }
      // RFC 8445 section 8.3.1: three seconds after the pair was selected.
      if !self.ice_settled(*t) || !any_open {
        continue;
      }
      let agent = &self.ice_transport_of(*t).agent;
      let Some(path) = agent.media_path() else {
        continue;
      };
      let mut keep = vec![];
      if path.transport_protocol == TransportProtocol::TCP {
        // The selected pair's connection is gone: the peer may be reopening it (RFC
        // 6544 section 11.1), on a connection this side has not tied to the pair yet.
        // Nothing of this transport is closed until the pair has one again.
        match self
          .streams
          .inner()
          .and_then(|s| {
            s.connection_for(
              path.local_addr,
              path.peer_addr,
              *t,
              false,
              agent.role(),
            )
          })
          .or_else(|| {
            self.lite_pair_connection(*t, path.local_addr, path.peer_addr)
          }) {
          Some(id) => keep.push(id),
          None => continue,
        }
      }
      if let Some(retired) = agent
        .retired_media_path()
        .filter(|retired| retired.transport_protocol == TransportProtocol::TCP)
        && let Some(id) = self.streams.inner().and_then(|s| {
          s.connection_for(
            retired.local_addr,
            retired.peer_addr,
            *t,
            false,
            agent.role(),
          )
        })
      {
        keep.push(id);
      }
      completed.push((*t, keep));
    }
    if completed.is_empty() {
      return;
    }
    let all = completed.len() == ids.len();
    let unused: Vec<(StreamId, Vec<TransportId>, SocketAddr, SocketAddr)> =
      self
        .streams
        .inner()
        .expect("streams inner initialized")
        .table
        .connections()
        .filter(|c| c.tag == ICE_TCP && c.state != StreamState::Closing)
        .filter_map(|c| {
          let on: Vec<TransportId> = match self
            .streams
            .inner()
            .and_then(|s| s.connection_transport.get(&c.id))
          {
            Some(t) => completed
              .iter()
              .filter(|(done, keep)| done == t && !keep.contains(&c.id))
              .map(|(done, _)| *done)
              .collect(),
            None
              if all
                && !completed.iter().any(|(_, keep)| keep.contains(&c.id)) =>
            {
              completed.iter().map(|(done, _)| *done).collect()
            }
            None => vec![],
          };
          (!on.is_empty()).then_some((c.id, on, c.local, c.remote))
        })
        .collect();
    for (id, on, local_addr, remote_addr) in unused {
      // webrtc-extensions 7: the pairs the connection carries leave the list first, as
      // a cancelable proposal under `with_candidate_pair_proposals` (`pair_removal`); a
      // cancelled one keeps the connection.
      let carries = |local: &Candidate, remote: &Candidate| {
        tcp_pair_on(local, remote, local_addr, remote_addr)
      };
      let mut free = true;
      for t in on {
        free &= self.remove_freed_pairs(t, carries);
      }
      if !free {
        continue;
      }
      debug!("{id} carries no selected pair: closed");
      if let Some(inner) = self.streams.inner_mut() {
        inner.table.close(id);
      }
    }
  }

  /// Two lite agents, the selected pair of `on` from this agent's passive TCP candidate to
  /// the peer's active one: the connection the peer opened for it (RFC 6544 section 6.1),
  /// and the addresses the agent knows the pair by (the peer by its active candidate's,
  /// port 9). It is a connection accepted on the pair's local candidate from the active
  /// candidate's IP address, from any port ("from any of the IP addresses the offerer
  /// listed"); no connectivity check names it, since two lite agents send none.
  fn lite_pair(
    &self,
    on: TransportId,
  ) -> Option<(StreamId, SocketAddr, SocketAddr)> {
    let inner = self.streams.inner()?;
    let agent = &self.ice_transport_of(on).agent;
    if !(agent.is_lite() && agent.is_remote_lite()) {
      return None;
    }
    let (local, remote) = agent.get_selected_candidate_pair()?;
    if local.tcp_type() != TcpType::Passive
      || remote.tcp_type() != TcpType::Active
    {
      return None;
    }
    let (local, peer) = (local.base_addr(), remote.addr());
    let mut found = None;
    for c in inner.table.connections() {
      if c.tag != ICE_TCP
        || c.state == StreamState::Closing
        || !matches!(c.origin, StreamOrigin::Accepted(_))
        || c.local != local
        || c.remote.ip() != peer.ip()
        || inner
          .connection_transport
          .get(&c.id)
          .is_some_and(|t| *t != on)
      {
        continue;
      }
      if c.state == StreamState::Open {
        return Some((c.id, local, peer));
      }
      found.get_or_insert((c.id, local, peer));
    }
    found
  }

  /// [`Self::lite_pair`]'s connection, when the agent of `on` sends from `local` to `peer`.
  fn lite_pair_connection(
    &self,
    on: TransportId,
    local: SocketAddr,
    peer: SocketAddr,
  ) -> Option<StreamId> {
    self
      .lite_pair(on)
      .filter(|(_, l, p)| *l == local && *p == peer)
      .map(|(id, _, _)| id)
  }

  /// [`Self::lite_pair`]'s peer address, when `id` is its connection.
  fn lite_pair_peer(
    &self,
    on: TransportId,
    id: StreamId,
  ) -> Option<SocketAddr> {
    self
      .lite_pair(on)
      .filter(|(pair_id, _, _)| *pair_id == id)
      .map(|(_, _, peer)| peer)
  }

  /// RFC 6544 section 6.1: "If both agents are using the lite mode and if the offerer uses
  /// the a=setup:active attribute [RFC4145] in the new offer, the offerer MAY initiate the
  /// TCP connection on the selected pair in parallel with the new offer". The TCP role is
  /// the pair's (`a=setup` is DTLS's in WebRTC, RFC 8842): the side whose candidate of the
  /// selected pair is active opens its connection, before anything is sent on it, once for
  /// each pair. The controlling agent does at once, in parallel with its updated offer; the
  /// controlled one once its pair is final (the update taken, or a single pair).
  fn open_lite_tcp_connections(&mut self) {
    if self.streams.inner.is_none() {
      return;
    }
    for on in self.pipeline_context.transports.ids() {
      let agent = &self.ice_transport_of(on).agent;
      if !(agent.is_lite() && agent.is_remote_lite())
        || agent.awaits_lite_update()
      {
        continue;
      }
      let Some((local, remote)) = agent.get_selected_candidate_pair() else {
        continue;
      };
      if local.tcp_type() != TcpType::Active
        || remote.tcp_type() != TcpType::Passive
      {
        continue;
      }
      let (local, remote) = (local.base_addr(), remote.addr());
      let controlling = agent.role();
      let Some(inner) = self.streams.inner_mut() else {
        return;
      };
      if !inner.manages(local)
        || !inner.lite_connects.insert((on, local, remote))
        || inner
          .connection_for(local, remote, on, false, controlling)
          .is_some()
      {
        continue;
      }
      debug!("lite-lite: connecting the selected pair {local} -> {remote}");
      inner.connect_active(on, local.ip(), remote);
    }
  }

  /// RFC 6544 section 6.1, the answerer of two lite agents, once the updated offer was
  /// applied and its pair selected: "If the answerer receives the new offer matching the
  /// candidate pair where a connection was already created in parallel with the new offer,
  /// it MUST accept the offer and respond to it while keeping the already-created
  /// connection. If the connection that was created in parallel with the new offer does
  /// not match the candidate pair in the new offer, the connection MUST be closed, and ICE
  /// restart SHOULD be performed." A connection that matches the pair stays and any other
  /// the peer opened is closed; connections of which none matches are closed and ICE
  /// restarts (`restart_ice`). Until a connection is accepted (the update came first) the
  /// transport waits; a pair of another kind (UDP, or this side's candidate active) has no
  /// parallel connection to match.
  fn settle_lite_tcp_updates(&mut self) {
    let Some(inner) = self.streams.inner() else {
      return;
    };
    if inner.lite_updates.is_empty() {
      return;
    }
    let pending: Vec<TransportId> =
      inner.lite_updates.iter().copied().collect();
    for on in pending {
      if !self.pipeline_context.transports.ids().contains(&on) {
        if let Some(inner) = self.streams.inner_mut() {
          inner.lite_updates.remove(&on);
        }
        continue;
      }
      let agent = &self.ice_transport_of(on).agent;
      let Some((local, remote)) = agent.get_selected_candidate_pair() else {
        continue;
      };
      if local.tcp_type() != TcpType::Passive
        || remote.tcp_type() != TcpType::Active
      {
        if let Some(inner) = self.streams.inner_mut() {
          inner.lite_updates.remove(&on);
        }
        continue;
      }
      let kept = self.lite_pair(on).map(|(id, _, _)| id);
      let Some(inner) = self.streams.inner_mut() else {
        return;
      };
      let others: Vec<StreamId> = inner
        .table
        .connections()
        .filter(|c| {
          c.tag == ICE_TCP
            && c.state != StreamState::Closing
            && matches!(c.origin, StreamOrigin::Accepted(_))
            && Some(c.id) != kept
            && inner
              .connection_transport
              .get(&c.id)
              .is_none_or(|t| *t == on)
        })
        .map(|c| c.id)
        .collect();
      if kept.is_none() && others.is_empty() {
        continue;
      }
      inner.lite_updates.remove(&on);
      for id in &others {
        debug!(
          "lite-lite: {id} does not match the pair of the new offer: closed"
        );
        inner.table.close(*id);
      }
      if kept.is_none() {
        debug!(
          "lite-lite: no connection matches the pair of the new offer: ICE restart"
        );
        self.restart_ice();
      }
    }
  }

  /// `close()`: what is queued goes out, then every connection closes and every listener
  /// stops.
  pub(crate) fn close_streams(&mut self) {
    if self.streams.inner.is_none() {
      return;
    }
    self.route_stream_writes();
    if let Some(inner) = self.streams.inner_mut() {
      let ids: Vec<StreamId> =
        inner.table.connections().map(|c| c.id).collect();
      for id in ids {
        inner.table.close(id);
      }
      let listeners: Vec<ListenerId> =
        inner.table.listeners().map(|l| l.0).collect();
      for listener in listeners {
        inner.table.stop_listening(listener);
      }
    }
  }
}

/// Whether the ICE-TCP pair of `local` and `remote` runs on the connection from `local_addr`
/// to `remote_addr`: TCP candidates on those addresses, an active candidate's port (9, RFC 6544
/// section 4.5) matching any port.
fn tcp_pair_on(
  local: &Candidate,
  remote: &Candidate,
  local_addr: SocketAddr,
  remote_addr: SocketAddr,
) -> bool {
  let port_matches = |candidate: &Candidate, addr: SocketAddr| {
    candidate.port() == addr.port() || candidate.tcp_type() == TcpType::Active
  };
  local.network_type().to_protocol() == TransportProtocol::TCP
    && (local.base_addr().ip() == local_addr.ip()
      || local.addr().ip() == local_addr.ip())
    && (port_matches(local, local_addr)
      || local.base_addr().port() == local_addr.port())
    && remote.addr().ip() == remote_addr.ip()
    && port_matches(remote, remote_addr)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::peer_connection::RTCPeerConnectionBuilder;

  /// RFC8445-5.1.2-1 / RFC8421-5-2 through the public API: host candidates an application
  /// adds with `add_local_candidate` as strings that carry the priority of a lone candidate
  /// (2130706431: type 126, local preference 65535, component 1) are ranked by the agent,
  /// one local preference each, the families interleaved in the order they come; a priority
  /// the application chose is kept as written.
  #[test]
  fn application_host_candidates_with_the_lone_priority_are_ranked() {
    let mut pc = RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                crate::peer_connection::configuration::setting_engine::SettingEngineBuilder::new()
                    .with_tcp_candidate_gathering(false)
                    .build(),
            )
            .build(Instant::now())
            .expect("a default peer connection builds");
    let lone = |address: &str, port: u16| {
      crate::peer_connection::transport::RTCIceCandidateInit {
        candidate: format!(
          "candidate:1 1 udp 2130706431 {address} {port} typ host"
        ),
        sdp_mid: Some("0".to_owned()),
        ..Default::default()
      }
    };
    assert_eq!(
      lone_priority_unranked("1 1 udp 2130706431 ::1 5000 typ host").as_deref(),
      Some("1 1 udp 0 ::1 5000 typ host")
    );
    assert_eq!(
      lone_priority_unranked("1 1 udp 2130706000 ::1 5000 typ host"),
      None
    );
    pc.add_local_candidate(lone("2001:db8::7", 5000)).unwrap();
    pc.add_local_candidate(lone("10.0.0.1", 5001)).unwrap();
    pc.add_local_candidate(lone("10.0.0.2", 5002)).unwrap();
    pc.add_local_candidate(
      crate::peer_connection::transport::RTCIceCandidateInit {
        candidate: "candidate:2 1 udp 2130700000 10.0.0.3 5003 typ host"
          .to_owned(),
        sdp_mid: Some("0".to_owned()),
        ..Default::default()
      },
    )
    .unwrap();
    let priorities: Vec<(String, u32)> = pc
      .ice_transport()
      .agent
      .get_local_candidates()
      .iter()
      .map(|c| (c.address().to_owned(), c.priority()))
      .collect();
    let host =
      |local_preference: u32| (126 << 24) | (local_preference << 8) | 255;
    assert_eq!(
      priorities,
      vec![
        ("2001:db8::7".to_owned(), host(65535)),
        ("10.0.0.1".to_owned(), host(65534)),
        ("10.0.0.2".to_owned(), host(65532)),
        ("10.0.0.3".to_owned(), 2130700000),
      ]
    );
  }

  fn binding_request(username: &str) -> Vec<u8> {
    let mut attribute = vec![0x00, 0x06];
    attribute.extend_from_slice(&(username.len() as u16).to_be_bytes());
    attribute.extend_from_slice(username.as_bytes());
    attribute.resize(attribute.len().next_multiple_of(4), 0);
    let mut message = vec![0x00, 0x01];
    message.extend_from_slice(&(attribute.len() as u16).to_be_bytes());
    message.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    message.extend_from_slice(&[7; 12]);
    message.extend_from_slice(&attribute);
    message
  }

  fn framed(message: &[u8]) -> Vec<u8> {
    Framing::Rfc4571.encode(message).unwrap()
  }

  /// Two transports whose passive candidates share one port (a driver's shared listener):
  /// a connection accepted there that brings DTLS before any check (an active side
  /// reopening it, RFC 6544 section 11.1) is tied to no transport by a guess from the
  /// peer's address; the check that follows names its transport (RFC 8445 section 7.2.2).
  #[test]
  fn a_frame_before_a_check_on_a_shared_port_ties_the_connection_to_no_transport()
   {
    let now = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                crate::peer_connection::configuration::setting_engine::SettingEngineBuilder::new()
                    .with_unique_transport_credentials(true)
                    .build(),
            )
            .build(now)
            .expect("a default peer connection builds");
    let default = pc.pipeline_context.transports.default_id();
    let other = pc.add_transport().expect("a second transport");
    let shared: SocketAddr = "10.0.0.1:7000".parse().unwrap();
    for id in [default, other] {
      pc.with_transport(id, |pc| {
        let candidate = ice::candidate::unmarshal_candidate(
          "candidate:1 1 tcp 2128609279 10.0.0.1 7000 typ host tcptype passive",
        )
        .unwrap();
        pc.ice_transport_mut()
          .add_local_candidate(candidate)
          .expect("the shared passive candidate is added")
      });
    }
    let listener = pc.streams_inner_mut().table.listen(
      shared,
      Framing::Rfc4571,
      ICE_TCP,
      false,
    );
    pc.handle_stream_event(
      now,
      StreamEvent::Listening {
        listener,
        local: shared,
      },
    )
    .unwrap();
    let peer: SocketAddr = "10.0.0.2:50000".parse().unwrap();
    let id = pc
      .handle_stream_accepted(now, listener, shared, peer)
      .expect("the connection is taken");

    pc.handle_stream_read(now, id, &framed(&[0x16, 0xfe, 0xfd, 0, 0]))
      .unwrap();
    assert_eq!(
      pc.streams
        .inner()
        .and_then(|s| s.connection_transport.get(&id)),
      None,
      "DTLS names no transport"
    );
    assert_eq!(
      pc.streams.inner().map_or(0, |s| s.unroutable),
      1,
      "and is given to none"
    );

    let ufrag = pc
      .ice_transport_of(other)
      .agent
      .get_local_credentials()
      .ufrag
      .clone();
    pc.handle_stream_read(
      now,
      id,
      &framed(&binding_request(&format!("{ufrag}:peer"))),
    )
    .unwrap();
    assert_eq!(
      pc.streams
        .inner()
        .and_then(|s| s.connection_transport.get(&id)),
      Some(&other)
    );
  }

  /// The same shared passive port with the default, shared ICE credentials: the receiver's
  /// ufrag of a check names both transports, so what ties a connection to one is the rest of
  /// the USERNAME (a remote with credentials of its own per transport), or the tie-breaker
  /// the remote agent's earlier checks were routed with (rule 4 of `TransportSet::route`);
  /// a check neither settles ties the connection to no transport.
  #[test]
  fn a_shared_passive_port_with_shared_credentials_is_tied_by_the_full_username_or_tie_breaker()
   {
    let now = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new()
      .build(now)
      .expect("a default peer connection builds");
    let default = pc.pipeline_context.transports.default_id();
    let other = pc.add_transport().expect("a second transport");
    let shared: SocketAddr = "10.0.0.1:7000".parse().unwrap();
    for id in [default, other] {
      pc.with_transport(id, |pc| {
        let candidate = ice::candidate::unmarshal_candidate(
          "candidate:1 1 tcp 2128609279 10.0.0.1 7000 typ host tcptype passive",
        )
        .unwrap();
        pc.ice_transport_mut()
          .add_local_candidate(candidate)
          .expect("the shared passive candidate is added")
      });
    }
    let ufrag = pc
      .ice_transport_of(default)
      .agent
      .get_local_credentials()
      .ufrag
      .clone();
    assert_eq!(
      ufrag,
      pc.ice_transport_of(other)
        .agent
        .get_local_credentials()
        .ufrag
    );
    let listener = pc.streams_inner_mut().table.listen(
      shared,
      Framing::Rfc4571,
      ICE_TCP,
      false,
    );
    pc.handle_stream_event(
      now,
      StreamEvent::Listening {
        listener,
        local: shared,
      },
    )
    .unwrap();
    let accept = |pc: &mut RTCPeerConnection, port: u16| {
      let peer: SocketAddr = format!("10.0.0.2:{port}").parse().unwrap();
      pc.handle_stream_accepted(now, listener, shared, peer)
        .expect("the connection is taken")
    };
    let check = |sender: &str, tie_breaker: Option<u64>| {
      let mut message = binding_request(&format!("{ufrag}:{sender}"));
      if let Some(tie_breaker) = tie_breaker {
        message.extend_from_slice(&[0x80, 0x2a, 0x00, 0x08]);
        message.extend_from_slice(&tie_breaker.to_be_bytes());
        let length = u16::from_be_bytes([message[2], message[3]]) + 12;
        message[2..4].copy_from_slice(&length.to_be_bytes());
      }
      framed(&message)
    };

    // Nothing tells the two apart: the connection is tied to none.
    let first = accept(&mut pc, 50000);
    pc.handle_stream_read(now, first, &check("rem", None))
      .unwrap();
    assert_eq!(
      pc.streams
        .inner()
        .and_then(|s| s.connection_transport.get(&first)),
      None
    );

    // A remote with credentials of its own per transport: the sender's part names one.
    for (id, remote) in [(default, "remA"), (other, "remB")] {
      pc.with_transport(id, |pc| {
        pc.ice_transport_mut()
          .agent
          .set_remote_credentials(remote.to_owned(), "p".repeat(22))
          .expect("remote credentials")
      });
    }
    let second = accept(&mut pc, 50001);
    pc.handle_stream_read(now, second, &check("remB", Some(42)))
      .unwrap();
    assert_eq!(
      pc.streams
        .inner()
        .and_then(|s| s.connection_transport.get(&second)),
      Some(&other)
    );

    // The remote shares its credentials too; a datagram check that was settled (by the
    // remote candidate it came from) taught the transport the remote agent's tie-breaker,
    // and a connection whose first check carries it is that transport's.
    for id in [default, other] {
      pc.with_transport(id, |pc| {
        pc.ice_transport_mut()
          .agent
          .set_remote_credentials("rem".to_owned(), "p".repeat(22))
          .expect("remote credentials")
      });
    }
    pc.with_transport(default, |pc| {
      let candidate = ice::candidate::unmarshal_candidate(
        "candidate:2 1 udp 2130706431 10.0.0.2 6000 typ host",
      )
      .unwrap();
      pc.ice_transport_mut()
        .add_remote_candidate(candidate)
        .expect("the remote candidate is added")
    });
    for id in [default, other] {
      pc.with_transport(id, |pc| {
        let candidate = ice::candidate::unmarshal_candidate(
          "candidate:3 1 udp 2130706431 10.0.0.1 7000 typ host",
        )
        .unwrap();
        pc.ice_transport_mut()
          .add_local_candidate(candidate)
          .expect("the shared UDP candidate is added")
      });
    }
    let udp = TransportContext {
      local_addr: shared,
      peer_addr: "10.0.0.2:6000".parse().unwrap(),
      ..Default::default()
    };
    let mut datagram = check("rem", Some(7));
    datagram.drain(..2);
    assert_eq!(
      pc.pipeline_context.transports.route(&udp, &datagram),
      Some(default)
    );
    let third = accept(&mut pc, 50002);
    pc.handle_stream_read(now, third, &check("rem", Some(7)))
      .unwrap();
    assert_eq!(
      pc.streams
        .inner()
        .and_then(|s| s.connection_transport.get(&third)),
      Some(&default)
    );
  }
}
