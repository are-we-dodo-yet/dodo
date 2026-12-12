//! The Sans-I/O DTLS endpoint.
//!
//! An [`Endpoint`](crate::endpoint::Endpoint) multiplexes several DTLS associations by remote address. Feed it inbound
//! datagrams, poll it for the datagrams to send and for [`EndpointEvent`](crate::endpoint::EndpointEvent)s, and drive its timers
//! with `handle_timeout`/`poll_timeout`. It owns no sockets and reads no clock.
//!
//! [`EndpointEvent::HandshakeComplete`](crate::endpoint::EndpointEvent::HandshakeComplete) is the signal an application waits for: from that point
//! application data can be written, and the SRTP keying material can be exported from the
//! completed handshake.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::collections::btree_map::Entry::Vacant;
use std::collections::btree_map::Keys;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use bytes::BytesMut;
use shared::EcnCodepoint;
use shared::TransportContext;
use shared::TransportMessage;
use shared::TransportProtocol;
use shared::error::Error;
use shared::error::Result;

use crate::config::HandshakeConfig;
use crate::conn::DTLSConn;
use crate::cookie::ClientHelloPrefix;
use crate::cookie::CookieSecrets;
use crate::state::State;

/// What [`Endpoint::datagram_too_big`] made of a report that a datagram was too big for the
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramTooBig {
  /// The largest datagram (UDP payload) the association sends from now on.
  pub max_datagram: usize,
  /// The largest write of application data whose record fits such a datagram (RFC 9147
  /// section 4.4: an implementation "MAY report PMTU estimates minus the estimated
  /// expansion from the transport layer and DTLS record framing"); `None` before the
  /// association has keys.
  pub max_write: Option<usize>,
  /// The report quoted the beginning of a datagram this association sent: it comes from
  /// the path (RFC 8899 section 4.6.1).
  pub validated: bool,
  /// The size went down: the report said something new.
  pub lowered: bool,
}

/// What the endpoint reports to its caller.
#[non_exhaustive]
pub enum EndpointEvent {
  /// The handshake finished; application data may now be sent, and SRTP keys can be exported.
  ///
  /// A server endpoint reports it again for an address that already had an association when
  /// the client there completed a new handshake (RFC 6347 4.2.8): the new association has
  /// replaced the old one, and with it the keys.
  HandshakeComplete,
  /// Decrypted application data arrived.
  ApplicationData(BytesMut),
  /// The peer closed the connection with a `close_notify` alert (RFC 5246 §7.2.1). The
  /// matching `close_notify` reply is queued for [`Endpoint::poll_transmit`], and the connection
  /// has been removed.
  PeerClosed,
  /// DTLS 1.3 server: the client answered a post-handshake CertificateRequest
  /// ([`Endpoint::request_client_certificate`]) and the answer verified. The chain is in
  /// [`State::peer_certificates`]; a client that declined left the earlier one there.
  PeerAuthenticated,
  /// DTLS 1.3 server: 0-RTT data the client sent with its ClientHello (RFC 8446 section
  /// 4.2.10), delivered before the handshake is complete. Unlike [`Self::ApplicationData`]
  /// it may be a replay (RFC 8446 section 8): each ticket is accepted once, and the
  /// ticket's age is checked, but whoever saw the ClientHello can send it to another
  /// server, or this one before its ticket record exists.
  EarlyData(BytesMut),
}

/// The most associations a server endpoint holds for addresses it has not verified: those
/// of ClientHellos too long for one record, which have to be put together before the cookie
/// exchange can be run (RFC 9147 section 5.1).
const MAX_UNVERIFIED_ASSOCIATIONS: usize = 32;

/// How long such an association lives without a datagram from its address while the address
/// is not verified. It holds state for an address nobody has verified, so it does not stay for
/// as long as the application lets handshakes run (by default with no limit), but each datagram
/// that reaches it gives it this long again: twice the longest retransmission interval (60
/// seconds), so that a client retransmitting at full backoff, which by then cuts its
/// ClientHello into more and smaller fragments (RFC 9147 section 4.4), is put together from
/// several transmissions, not only from one that arrives whole. Its HelloRetryRequest cookies
/// are the endpoint's (`RetryKeys`): one that goes costs a client nothing while the endpoint's
/// cookie secret lasts, and a repeated first ClientHello gets a new association.
const UNVERIFIED_ASSOCIATION_LIFETIME: Duration =
  Duration::from_secs(2 * crate::conn::MAXIMUM_RETRANSMIT_INTERVAL.as_secs());

/// Most handshake bytes all of an endpoint's associations hold together for reassembly, DTLS 1.2
/// fragments and DTLS 1.3 messages alike: what its unverified associations alone may hold ([`MAX_UNVERIFIED_ASSOCIATIONS`] times
/// [`MAX_BUFFERED_BYTES`](crate::fragment_buffer::MAX_BUFFERED_BYTES)), however many verified
/// ones there are. BoringSSL bounds each connection only; an endpoint here holds any number of
/// associations, one per address that has echoed a cookie, so the sum needs its own bound. Past
/// it the association holding the most gives up its least wanted messages first (see
/// [`Endpoint::keep_reassembly_within_bound`]): one that holds little, a genuine handshake's,
/// keeps what it has.
pub(crate) const MAX_ENDPOINT_REASSEMBLY_BYTES: usize =
  MAX_UNVERIFIED_ASSOCIATIONS * crate::fragment_buffer::MAX_BUFFERED_BYTES;

/// What a server endpoint makes of a datagram before an association sees it.
enum Admission {
  /// It has been dealt with (answered with a HelloVerifyRequest, or dropped).
  Done,
  /// It goes to the association, or associations, of its source address.
  Deliver,
}

/// The main entry point to the library
///
/// This object performs no I/O whatsoever. Instead, it generates a stream of packets to send via
/// `poll_transmit`, and consumes incoming packets and connections-generated events via `handle` and
/// `handle_event`.
///
/// As a server it performs the cookie exchange of RFC 6347 4.2.1 without keeping state: a
/// ClientHello that carries no valid cookie is answered with a HelloVerifyRequest and
/// forgotten, and an association exists only once a client has echoed the cookie, which
/// proves it receives at the address it sends from. See
/// [`ConfigBuilder::with_cookie_exchange`](crate::config::ConfigBuilder::with_cookie_exchange).
pub struct Endpoint {
  local_addr: SocketAddr,
  transport_protocol: TransportProtocol,
  /// Whether `cached_next_timeout` reflects the current state of `connections` and `pending`.
  timeout_cache_valid: bool,
  /// Level of `shrink_idle*` already applied while quiescent:
  /// 0 = dirty, 1 = `shrink_idle`, 2 = `shrink_idle_single_connection`,
  /// 3 = `shrink_idle_peer_connection`.
  idle_shrunk_level: u8,
  /// Cached earliest timeout across `connections` and `pending` so `next_timeout()` avoids
  /// walking `BTreeMap`s on steady-state media/forwarding hot paths.
  cached_next_timeout: Option<Instant>,
  transmits: VecDeque<TransportMessage<BytesMut>>,
  connections: BTreeMap<SocketAddr, DTLSConn>,
  /// Server associations in the making for addresses that already have an established one:
  /// the client there has echoed a cookie for a new ClientHello (RFC 6347 4.2.8). The
  /// established association stays in `connections`, and in use, until the new handshake
  /// completes; then this one takes its place.
  pending: BTreeMap<SocketAddr, DTLSConn>,
  server_config: Option<Arc<HandshakeConfig>>,
  /// What the server's cookies are made with (lazily boxed so client endpoints and
  /// established single-connection endpoints hold zero bytes; `CookieSecrets::Drop`
  /// zeroizes in place inside the box).
  cookie_secrets: Option<Box<CookieSecrets>>,
  /// The handshake fragment bytes every association here holds (see
  /// [`MAX_ENDPOINT_REASSEMBLY_BYTES`]).
  reassembly_total: Arc<AtomicUsize>,
}

impl Endpoint {
  /// Create a new endpoint
  ///
  /// Returns `Err` if the configuration is invalid.
  pub fn new(
    local_addr: SocketAddr,
    protocol: TransportProtocol,
    server_config: Option<Arc<HandshakeConfig>>,
  ) -> Self {
    Self {
      local_addr,
      transport_protocol: protocol,
      timeout_cache_valid: true,
      idle_shrunk_level: 0,
      cached_next_timeout: None,
      transmits: VecDeque::new(),
      connections: BTreeMap::new(),
      pending: BTreeMap::new(),
      server_config,
      cookie_secrets: None,
      reassembly_total: Arc::new(AtomicUsize::new(0)),
    }
  }

  /// The handshake fragment bytes every association of this endpoint holds.
  pub(crate) fn reassembly_bytes(&self) -> usize {
    self.reassembly_total.load(Ordering::Relaxed)
  }

  /// Keeps what the associations hold for reassembly within [`MAX_ENDPOINT_REASSEMBLY_BYTES`]:
  /// past it, the association holding the most drops its least wanted message, again until
  /// one association's bound ([`MAX_BUFFERED_BYTES`](crate::fragment_buffer::MAX_BUFFERED_BYTES))
  /// below the overall one. That margin means a sender has to make the endpoint hold that many
  /// bytes again before the associations are walked again, so the walk costs no more than the
  /// bytes held do (a DTLS 1.3 message holds its whole length from its first fragment on, so
  /// fewer datagrams claim them than in DTLS 1.2, a 16 KiB unprotected message per fragment).
  fn keep_reassembly_within_bound(&mut self) {
    if self.reassembly_bytes() <= MAX_ENDPOINT_REASSEMBLY_BYTES {
      return;
    }
    let target = MAX_ENDPOINT_REASSEMBLY_BYTES
      - crate::fragment_buffer::MAX_BUFFERED_BYTES;
    while self.reassembly_bytes() > target {
      let largest = self
        .connections
        .values_mut()
        .chain(self.pending.values_mut())
        .max_by_key(|conn| conn.reassembly_bytes());
      if largest.map_or(0, DTLSConn::shed_reassembly) == 0 {
        break;
      }
    }
  }

  /// Counts what `conn` holds for reassembly with the endpoint's other associations.
  fn adopt(&self, conn: &mut DTLSConn) {
    conn.share_reassembly_total(self.reassembly_total.clone());
  }

  /// Replace the server configuration, affecting new incoming associations only
  pub fn set_server_config(
    &mut self,
    server_config: Option<Arc<HandshakeConfig>>,
  ) {
    self.idle_shrunk_level = 0;
    self.server_config = server_config;
  }

  /// Get the next packet to transmit
  #[must_use]
  pub fn poll_transmit(&mut self) -> Option<TransportMessage<BytesMut>> {
    let out = self.transmits.pop_front();
    if out.is_some() {
      self.idle_shrunk_level = 0;
      if self.transmits.is_empty() && self.transmits.capacity() > 4 {
        self.transmits = VecDeque::new();
      }
    }
    out
  }

  /// Get keys of Connections
  pub fn get_connections_keys(&self) -> Keys<'_, SocketAddr, DTLSConn> {
    self.connections.keys()
  }

  /// Get Connection State
  pub fn get_connection_state(&self, remote: SocketAddr) -> Option<&State> {
    if let Some(conn) = self.connections.get(&remote) {
      Some(conn.connection_state())
    } else {
      None
    }
  }

  /// How many bytes a protected record to `remote` adds to its content: see
  /// [`DTLSConn::record_overhead`]. `None` without an association, or before it has keys.
  pub fn record_overhead(&self, remote: SocketAddr) -> Option<usize> {
    self.connections.get(&remote)?.record_overhead()
  }

  /// How often the handshake flight under way with `remote` has been sent again; zero once
  /// the handshake is complete, `None` without an association. See
  /// [`DTLSConn::handshake_retransmissions`].
  pub fn handshake_retransmissions(
    &self,
    remote: &SocketAddr,
  ) -> Option<usize> {
    self
      .connections
      .get(remote)
      .map(DTLSConn::handshake_retransmissions)
  }

  /// Whether the association with `remote` has failed: a fatal alert was sent or received, or
  /// its handshake gave up (a handshake error, or its deadline passed). An ordinary
  /// retransmission or a discarded record never fails it. `false` when there is no such
  /// association.
  pub fn is_connection_failed(&self, remote: &SocketAddr) -> bool {
    self
      .connections
      .get(remote)
      .is_some_and(|conn| conn.is_failed())
  }

  /// DTLS 1.3: erases the exporter secret of the association with `remote`, once the
  /// application has exported all it needs (RFC 8446 appendix E.1.4: the exporter secrets
  /// "SHOULD be erased as soon as possible"; and, the labels being known, each inner value
  /// "as soon as it is known that it will not be needed again"). From then on
  /// [`State::export_keying_material`] fails with
  /// [`shared::error::Error::ExporterSecretForgotten`]. The
  /// `rtci` peer connection calls it right after it exports the DTLS-SRTP keys, its only
  /// export. `false` when there is no such association. Nothing for DTLS 1.2.
  pub fn forget_exporter_secret(&mut self, remote: SocketAddr) -> bool {
    match self.connections.get_mut(&remote) {
      Some(conn) => {
        self.idle_shrunk_level = 0;
        conn.forget_exporter_secret();
        true
      }
      None => false,
    }
  }

  /// The fatal alerts that ended the association with `remote`, as alert description codes:
  /// (sent, received). `None` when there is no such association.
  pub fn connection_fatal_alerts(
    &self,
    remote: &SocketAddr,
  ) -> Option<(Option<u8>, Option<u8>)> {
    self.connections.get(remote).map(|conn| conn.fatal_alerts())
  }

  /// The connection with `remote`, for the fuzz harness to reach its record state.
  #[cfg(any(fuzzing, test))]
  pub(crate) fn connection_mut(
    &mut self,
    remote: &SocketAddr,
  ) -> Option<&mut DTLSConn> {
    self.timeout_cache_valid = false;
    self.idle_shrunk_level = 0;
    self.connections.get_mut(remote)
  }

  /// Queues everything `conn` wants to send to `remote`.
  fn queue_transmits(
    transmits: &mut VecDeque<TransportMessage<BytesMut>>,
    conn: &mut DTLSConn,
    now: Instant,
    local_addr: SocketAddr,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    transport_protocol: TransportProtocol,
  ) {
    while let Some(payload) = conn.outgoing_raw_packet() {
      transmits.push_back(TransportMessage {
        now,
        transport: TransportContext {
          local_addr,
          peer_addr: remote,
          ecn,
          transport_protocol,
        },
        message: payload,
      });
    }
  }

  /// Initiate an Association
  pub fn connect(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    client_config: Arc<HandshakeConfig>,
    initial_state: Option<State>,
  ) -> Result<()> {
    self.connect_with_early_data(now, remote, client_config, initial_state, &[])
  }

  /// As [`Self::connect`], with `early_data` sent as DTLS 1.3 0-RTT data (RFC 8446 section
  /// 4.2.10) if the configuration's session store has a ticket for the server that allows
  /// that much. [`State::early_data_accepted`] says, once the server has answered, whether
  /// it took it; data it did not take is lost, and the application may send it again.
  /// 0-RTT data can be replayed (RFC 8446 section 8): send only what is safe to repeat.
  pub fn connect_with_early_data(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    client_config: Arc<HandshakeConfig>,
    initial_state: Option<State>,
    early_data: &[u8],
  ) -> Result<()> {
    if remote.port() == 0 {
      return Err(Error::InvalidRemoteAddress(remote));
    }

    if let Vacant(e) = self.connections.entry(remote) {
      let mut conn = DTLSConn::new(client_config, true, initial_state);
      conn.share_reassembly_total(self.reassembly_total.clone());
      if !early_data.is_empty() {
        conn.state.v12_hs_mut().early_data = early_data.to_vec();
      }
      conn.handshake(now)?;
      Self::queue_transmits(
        &mut self.transmits,
        &mut conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
      e.insert(conn);
      self.idle_shrunk_level = 0;
      self.refresh_next_timeout();
    }

    Ok(())
  }

  /// Process stop remote
  ///
  /// `now` stamps the close_notify this queues. Like [`Self::connect`], the instant is a
  /// parameter rather than something the endpoint samples: it owns no sockets and reads no
  /// clock.
  pub fn stop(&mut self, now: Instant, remote: SocketAddr) -> Option<DTLSConn> {
    self.idle_shrunk_level = 0;
    self.pending.remove(&remote);
    if let Some(conn) = self.connections.get_mut(&remote) {
      conn.close();
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
    }
    let removed = self.connections.remove(&remote);
    self.refresh_next_timeout();
    removed
  }

  /// Process close
  ///
  /// `now` stamps the close_notify queued for every live association.
  pub fn close(&mut self, now: Instant) -> Result<()> {
    for (remote_addr, conn) in self.connections.iter_mut() {
      conn.close();
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        *remote_addr,
        None,
        self.transport_protocol,
      );
    }
    self.connections.clear();
    self.pending.clear();
    self.cached_next_timeout = None;
    self.timeout_cache_valid = true;
    self.idle_shrunk_level = 0;

    Ok(())
  }

  /// Feeds one datagram to `conn` and advances its handshake, recording a completed handshake
  /// in `messages`. Draining application data and transmits is left to the caller, which does it
  /// whether or not this fails.
  fn read_into(
    conn: &mut DTLSConn,
    now: Instant,
    data: &[u8],
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    Self::read_into_inner(conn, now, Ok(data), messages)
  }

  fn read_into_owned(
    conn: &mut DTLSConn,
    now: Instant,
    data: BytesMut,
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    Self::read_into_inner(conn, now, Err(data), messages)
  }

  fn read_into_inner(
    conn: &mut DTLSConn,
    now: Instant,
    data: std::result::Result<&[u8], BytesMut>,
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    let is_handshake_completed_before = conn.is_handshake_completed();
    let authentications_before = conn.post_handshake_authentications;
    conn.set_clock(now);
    match data {
      Ok(slice) => conn.read(slice)?,
      Err(owned) => conn.read_owned(owned)?,
    }
    while let Some(early) = conn.incoming_early_data() {
      messages.push(EndpointEvent::EarlyData(early));
    }
    if conn.is_dtls13() {
      // DTLS 1.3 has handshake messages after the handshake too (ACKs, key updates);
      // skip the drive call on steady-state application data when no flight/timer/ACK
      // is active.
      if conn.needs_dtls13_handshake() {
        conn.handshake(now)?;
      }
    } else if !conn.is_handshake_completed() {
      conn.handshake(now)?;
      // Drain any queued future-epoch packets (e.g. Finished that arrived
      // before ChangeCipherSpec bumped remote_epoch). If draining sets
      // handshake_rx, run handshake() again so the FSM can advance.
      let is_handshake = conn.handle_incoming_queued_packets()?;
      if is_handshake && !conn.is_handshake_completed() {
        conn.handshake(now)?;
      }
    } else if conn.received_handshake_in_last_datagram {
      // RFC 6347 4.2.4: this datagram carried an authenticated repeat of the peer's
      // Finished, so our final flight may have been lost and has to be sent again.
      // The gate is this datagram's accepted handshake record, not
      // the sticky `handshake_rx` flag, so ordinary post-handshake application data can
      // never provoke a spurious flight (certificate included, for a client). The
      // association is complete, so the FSM above is skipped, and `send()` never arms
      // `current_retransmit_timer` on the completed path, so `handle_timeout` cannot fire
      // for it either. `handshake_timeout`'s Finished branch regenerates the flight — with
      // fresh record sequence numbers, since a verbatim replay would be dropped by the
      // peer's replay window (4.1.2.6) — once per repeat, for FINAL_FLIGHT_ANSWER_PERIOD
      // (240 s) after the handshake. Clear `handshake_rx` first so that retransmission re-sends the buffered flight instead of re-parsing the whole
      // transcript in `finish()`.
      conn.handshake_rx = None;
      conn.handshake_timeout(now)?;
    }
    if !is_handshake_completed_before && conn.is_handshake_completed() {
      messages.push(EndpointEvent::HandshakeComplete)
    }
    // One event per answer verified.
    for _ in authentications_before..conn.post_handshake_authentications {
      messages.push(EndpointEvent::PeerAuthenticated)
    }
    Ok(())
  }

  /// The server's part before any association: the stateless cookie exchange (RFC 6347
  /// 4.2.1), and with it the decision whether a ClientHello gets a new association. No
  /// association is made, and nothing is remembered, for a ClientHello that does not carry
  /// the cookie this server would have sent its source address for it.
  fn admit(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: &[u8],
    config: &Arc<HandshakeConfig>,
  ) -> Result<Admission> {
    let existing = self.connections.get(&remote);
    let failed = existing.is_some_and(|conn| conn.is_failed());
    let established =
      existing.is_some_and(|conn| !failed && conn.is_handshake_completed());
    let handshaking = existing.is_some() && !failed && !established;
    // A handshake under way takes its own records, a repeated ClientHello included; so
    // does one under way beside an established association.
    if handshaking || self.pending.contains_key(&remote) {
      return Ok(Admission::Deliver);
    }

    let Some(hello) = ClientHelloPrefix::parse(data) else {
      // Not a ClientHello. With no association there is nothing it could belong to.
      return Ok(if existing.is_some() {
        Admission::Deliver
      } else {
        Admission::Done
      });
    };

    // RFC 6347 4.2.8: a ClientHello on an established association may be a client that
    // lost its state and starts over. One that repeats the random of the ClientHello the
    // association was made from is that very ClientHello, late or duplicated.
    if established
      && existing.is_some_and(|conn| {
        conn.state.remote_random.marshal_fixed() == hello.random()
      })
    {
      return Ok(Admission::Deliver);
    }

    if config.supports_dtls13()
      && let Some(admission) = self.admit_dtls13(
        now,
        remote,
        ecn,
        data,
        config,
        &hello,
        established,
      )?
    {
      return Ok(admission);
    }

    let provider = config.provider().clone();
    let verified = !config.cookie_exchange
      || self
        .cookie_secrets
        .get_or_insert_with(Default::default)
        .verify(now, provider.as_ref(), remote, &hello)?;
    if !verified {
      // RFC 6347 4.2.1: a ClientHello without the cookie, or with an invalid one, is
      // answered with a HelloVerifyRequest. Nothing is kept, and the answer is smaller
      // than what it answers. An established association is not touched (4.2.8).
      let cookie = self
        .cookie_secrets
        .get_or_insert_with(Default::default)
        .issue(now, provider.as_ref(), remote, &hello)?;
      self.transmits.push_back(TransportMessage {
        now,
        transport: TransportContext {
          local_addr: self.local_addr,
          peer_addr: remote,
          ecn,
          transport_protocol: self.transport_protocol,
        },
        message: BytesMut::from(
          hello
            .hello_verify_request(&cookie, config.hello_verify_request_version)
            .as_slice(),
        ),
      });
      return Ok(Admission::Done);
    }

    // The client receives at `remote`: it gets an association. Beside the established one,
    // if there is one, which stays until the new handshake completes (RFC 6347 4.2.8); in
    // place of a failed one.
    let mut conn = DTLSConn::accept(
      config.clone(),
      hello.message_sequence,
      hello.record_sequence,
    )?;
    self.adopt(&mut conn);
    if established {
      self.pending.insert(remote, conn);
    } else {
      self.connections.insert(remote, conn);
    }
    Ok(Admission::Deliver)
  }

  /// A server's part before any association for a ClientHello that may be for DTLS 1.3
  /// (RFC 9147 section 5.1): the cookie exchange by HelloRetryRequest, without state. `None`
  /// when the ClientHello is DTLS 1.2's to answer.
  #[allow(clippy::too_many_arguments)]
  fn admit_dtls13(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: &[u8],
    config: &Arc<HandshakeConfig>,
    prefix: &ClientHelloPrefix<'_>,
    established: bool,
  ) -> Result<Option<Admission>> {
    use crate::dtls13::handshake::hello_retry_request;
    use crate::dtls13::hello::RetryCookie;
    use crate::dtls13::hello::negotiate;
    use crate::dtls13::hello::parse_cookie;
    use crate::dtls13::hello::whole_client_hello;
    use crate::dtls13::messages::ClientHello;
    use crate::dtls13::messages::{self};
    use crate::dtls13::record::CONTENT_TYPE_ALERT;
    use crate::dtls13::record::CONTENT_TYPE_HANDSHAKE;
    use crate::dtls13::record::plaintext_record;

    let Some((body, record_sequence, message_seq)) = whole_client_hello(data)
    else {
      // A ClientHello cut into several records cannot be judged from its first: its
      // extensions say which version it is for. With a DTLS 1.2 cookie it is DTLS
      // 1.2's. Without one, and with the cookie exchange on, it gets an association
      // that puts it together and runs the exchange itself, for either version; that
      // is state for an address nobody has verified, so only a bounded number exist.
      if prefix.cookie.is_empty() && config.cookie_exchange {
        self.drop_expired_unverified(now);
        let unverified = self
          .connections
          .values()
          .chain(self.pending.values())
          .filter(|conn| !conn.is_failed() && !conn.is_address_verified())
          .count();
        if unverified >= MAX_UNVERIFIED_ASSOCIATIONS {
          return Ok(Some(Admission::Done));
        }
        let mut conn = DTLSConn::new(config.clone(), false, None);
        self.adopt(&mut conn);
        // A DTLS 1.3 ClientHello that answers a HelloRetryRequest has message_seq 1
        // (RFC 9147 section 5.2): it is put together from there.
        conn.start_reassembly_at(prefix.message_sequence);
        let provider = config.provider().clone();
        conn.retry_keys = Some(Box::new(crate::dtls13::hello::RetryKeys {
          secrets: self
            .cookie_secrets
            .get_or_insert_with(Default::default)
            .secrets(now, provider.as_ref())?,
          remote,
        }));
        conn.unverified_until = Some(now + UNVERIFIED_ASSOCIATION_LIFETIME);
        if established {
          self.pending.insert(remote, conn);
        } else {
          self.connections.insert(remote, conn);
        }
        return Ok(Some(Admission::Deliver));
      }
      return Ok(None);
    };
    let Ok(hello) = ClientHello::parse(body) else {
      return Ok(None);
    };
    let send = |endpoint: &mut Self, content_type: u8, fragment: &[u8]| {
      endpoint.transmits.push_back(TransportMessage {
        now,
        transport: TransportContext {
          local_addr: endpoint.local_addr,
          peer_addr: remote,
          ecn,
          transport_protocol: endpoint.transport_protocol,
        },
        message: BytesMut::from(
          plaintext_record(content_type, record_sequence, fragment).as_slice(),
        ),
      });
    };
    // RFC 9846 section 4.2.2: a DTLS 1.3 ClientHello whose legacy_version is not
    // {254, 253} is refused with protocol_version before any cookie exchange.
    if hello.offers_dtls13()
      && hello.legacy_version != crate::dtls13::DTLS1_2_WIRE_VERSION
    {
      send(
        self,
        CONTENT_TYPE_ALERT,
        &[2, messages::alert::PROTOCOL_VERSION],
      );
      return Ok(Some(Admission::Done));
    }
    if !hello.offers_dtls13() {
      if !config.supports_dtls12() {
        // RFC 8446 section 4.2.1: no version in common.
        send(
          self,
          CONTENT_TYPE_ALERT,
          &[2, messages::alert::PROTOCOL_VERSION],
        );
        return Ok(Some(Admission::Done));
      }
      return Ok(None);
    }

    let provider = config.provider().clone();
    let secrets = self
      .cookie_secrets
      .get_or_insert_with(Default::default)
      .secrets(now, provider.as_ref())?;
    let verified_retry = match hello.extension(messages::EXT_COOKIE) {
      Some(extension) => {
        let secrets: Vec<&[u8]> =
          secrets.iter().map(|secret| secret.as_ref()).collect();
        let opened = match parse_cookie(extension) {
          Ok(cookie) => RetryCookie::open(
            provider.as_ref(),
            &secrets,
            Some(remote),
            cookie,
          )?
          .map(|opened| (cookie.to_vec(), opened)),
          Err(_) => None,
        };
        let Some(opened) = opened else {
          // RFC 9147 section 5.1: a ClientHello with an invalid cookie is an
          // illegal_parameter, so that the client can start again without one.
          send(
            self,
            CONTENT_TYPE_ALERT,
            &[2, messages::alert::ILLEGAL_PARAMETER],
          );
          return Ok(Some(Admission::Done));
        };
        Some(opened)
      }
      None => {
        let negotiated = match negotiate(config, &hello) {
          Ok(negotiated) => negotiated,
          Err(refusal) => {
            send(self, CONTENT_TYPE_ALERT, &[2, refusal.alert]);
            return Ok(Some(Admission::Done));
          }
        };
        if config.cookie_exchange || negotiated.client_share.is_none() {
          // Answered with a HelloRetryRequest and forgotten: the cookie carries
          // what the second ClientHello has to be continued from.
          let Some(secret) = secrets.first() else {
            return Err(Error::Crypto("no cookie secret".to_owned()));
          };
          let (retry, _) = hello_retry_request(
            provider.as_ref(),
            secret.as_ref(),
            Some(remote),
            body,
            &negotiated,
          )?;
          send(
            self,
            CONTENT_TYPE_HANDSHAKE,
            &messages::handshake_fragment(
              messages::SERVER_HELLO,
              retry.len(),
              0,
              0,
              &retry,
            ),
          );
          return Ok(Some(Admission::Done));
        }
        None
      }
    };

    let mut conn =
      DTLSConn::accept(config.clone(), message_seq, record_sequence)?;
    self.adopt(&mut conn);
    conn.verified_retry = verified_retry.map(Box::new);
    if established {
      self.pending.insert(remote, conn);
    } else {
      self.connections.insert(remote, conn);
    }
    Ok(Some(Admission::Deliver))
  }

  /// Whether `conn` is an association for an unverified address that has outlived
  /// [`UNVERIFIED_ASSOCIATION_LIFETIME`] at `now`.
  fn unverified_expired(conn: &DTLSConn, now: Instant) -> bool {
    !conn.is_address_verified()
      && conn.unverified_until.is_some_and(|until| now >= until)
  }

  /// Forgets the associations for unverified addresses that have outlived their time.
  /// Nothing is sent and nothing is reported: there was never a verified peer.
  fn drop_expired_unverified(&mut self, now: Instant) {
    self
      .connections
      .retain(|_, conn| !Self::unverified_expired(conn, now));
    self
      .pending
      .retain(|_, conn| !Self::unverified_expired(conn, now));
  }

  /// RFC 9146 section 6, RFC 9147 section 9: a datagram from an address without an
  /// association, under a connection id of an association at another address. When the
  /// configuration allows it, that association takes the datagram; if a record of it
  /// authenticates and is newer than any before, the association is at `remote` from now
  /// on. `None` when no association owns the datagram.
  fn migrate(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    data: &[u8],
  ) -> Option<Vec<EndpointEvent>> {
    let previous = self.connections.iter().find_map(|(address, conn)| {
      let owns = match conn.v13.as_ref() {
        Some(v13) => v13.owns_connection_id(data),
        // DTLS 1.2 (RFC 9146 section 4): a `tls12_cid` record with this side's
        // connection id between its sequence number and its length.
        None => {
          conn
            .state
            .receive_connection_id()
            .is_some_and(|connection_id| {
              let at =
              crate::record_layer::record_layer_header::RECORD_LAYER_HEADER_SIZE
                - 2;
              data.first()
                == Some(&(crate::content::ContentType::Tls12Cid as u8))
                && data.get(at..at + connection_id.len()) == Some(connection_id)
            })
        }
      };
      let migrates = conn.connection_id_migration
        && conn.is_handshake_completed()
        && !conn.is_failed()
        && owns;
      migrates.then_some(*address)
    })?;
    let conn = self.connections.get_mut(&previous)?;
    // An authentic, newer record is what moves the association. A replay or a forgery
    // is dropped by it like any other, and leaves it where it was.
    let authenticated = conn.authenticated_records;
    let newest_before = conn.newest_authenticated_record;
    conn.set_clock(now);
    let _ = conn.read(data);
    let _ = conn.handshake(now);
    let newest = match conn.v13.as_ref() {
      Some(v13) => v13.newest_record_read,
      None => conn.newest_authenticated_record > newest_before,
    };
    let moves = conn.authenticated_records != authenticated && newest;
    let mut events = vec![];
    while let Some(message) = conn.incoming_application_data() {
      events.push(EndpointEvent::ApplicationData(message));
    }
    let destination = if moves { remote } else { previous };
    Self::queue_transmits(
      &mut self.transmits,
      conn,
      now,
      self.local_addr,
      destination,
      None,
      self.transport_protocol,
    );
    if moves && let Some(conn) = self.connections.remove(&previous) {
      self.connections.insert(remote, conn);
    }
    Some(events)
  }

  /// Hands the peer at `remote` `count` new connection ids: see
  /// [`DTLSConn::new_connection_ids`].
  pub fn new_connection_ids(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    count: usize,
    immediate: bool,
  ) -> Result<()> {
    self.with_dtls13(now, remote, |conn| {
      conn.new_connection_ids(count, immediate)
    })
  }

  /// Asks the peer at `remote` for `count` more connection ids: see
  /// [`DTLSConn::request_connection_ids`].
  pub fn request_connection_ids(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    count: u8,
  ) -> Result<()> {
    self.with_dtls13(now, remote, |conn| conn.request_connection_ids(count))
  }

  /// The association with `remote` now sends on a new path (the transport under it changed
  /// its local or remote address, an ICE pair switch for one). RFC 9147 section 9:
  /// "Implementations SHOULD use a new CID whenever sending on a new path and SHOULD request
  /// new CIDs for this purpose if path changes are anticipated"; section 11: "implementations
  /// SHOULD attempt to use fresh CIDs whenever they change local addresses or ports". When
  /// the established DTLS 1.3 association sends a connection id, it switches to the next
  /// spare one the peer provided and asks for one more, for the next change. Returns whether
  /// it switched: `false` without connection ids, before the handshake completed, or with no
  /// spare id (one is requested then).
  ///
  /// # Errors
  ///
  /// When `remote` names no association, or the request cannot be written.
  pub fn path_changed(
    &mut self,
    now: Instant,
    remote: SocketAddr,
  ) -> Result<bool> {
    let Some(conn) = self.connections.get(&remote) else {
      return Err(Error::InvalidRemoteAddress(remote));
    };
    let sends_one = conn
      .connection_ids()
      .is_some_and(|(_, sent)| !sent.is_empty());
    if !sends_one || !conn.is_handshake_completed() {
      return Ok(false);
    }
    let mut switched = false;
    self.with_dtls13(now, remote, |conn| {
      switched = conn.use_next_connection_id();
      // One more for the next change; refused while an earlier request is unanswered,
      // which then brings it.
      let _ = conn.request_connection_ids(1);
      Ok(())
    })?;
    Ok(switched)
  }

  /// The transport reported that a datagram to `remote` was too big for the path: an ICMP
  /// Packet Too Big (ICMPv6) or Fragmentation Needed (ICMPv4) for it, or a send refused for
  /// its size. `max_datagram` is the largest datagram (UDP payload) the path carries, the
  /// headers below DTLS taken off the reported MTU; `quoted`, when the report has it, is the
  /// beginning of the datagram as the report quotes it (from its UDP payload on) or the
  /// datagram the send refused.
  ///
  /// RFC 6347 4.1.1.1 and RFC 9147 section 4.4: "the DTLS record layer MUST inform the
  /// upper layer protocol of the error". The handshake is told at once
  /// ([`DTLSConn::datagram_too_big`]: records cut for the new size, a waiting flight sent
  /// again); the caller, the record layer's other upper layer, gets what this returns.
  ///
  /// A quote that is not the beginning of one of the datagrams the association sent last
  /// is a report not made by the path, and changes nothing: `Ok(None)` (RFC 8899 section
  /// 4.6.1: "A PTB message that does not complete the validation MUST NOT be further
  /// utilized"). A quote shorter than a record header cannot be checked and counts as
  /// none. Without a quote the report is acted on, not `validated`: what the caller lets
  /// through is its own check (ports, addresses, and RFC 9147 section 4.4's: "ignore any
  /// such messages that indicate PMTUs below the IPv4 and IPv6 minimums of 576 and 1280
  /// bytes").
  ///
  /// # Errors
  ///
  /// When `remote` names no association, or sending the flight again failed.
  pub fn datagram_too_big(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    max_datagram: usize,
    quoted: Option<&[u8]>,
  ) -> Result<Option<DatagramTooBig>> {
    let Some(conn) = self.connections.get_mut(&remote) else {
      return Err(Error::InvalidRemoteAddress(remote));
    };
    let validated = match quoted
      .and_then(|quoted| conn.sent_datagram_begins_with(quoted))
    {
      Some(false) => {
        log::debug!(
          "a datagram-too-big report for {remote} quotes nothing sent: ignored"
        );
        return Ok(None);
      }
      Some(true) => true,
      None => false,
    };
    let result = conn.datagram_too_big(now, max_datagram);
    Self::queue_transmits(
      &mut self.transmits,
      conn,
      now,
      self.local_addr,
      remote,
      None,
      self.transport_protocol,
    );
    let max_datagram_out = conn.max_datagram();
    let record_overhead = conn.record_overhead();
    self.idle_shrunk_level = 0;
    self.refresh_next_timeout();
    let lowered = result?;
    Ok(Some(DatagramTooBig {
      max_datagram: max_datagram_out,
      max_write: record_overhead
        .map(|overhead| max_datagram_out.saturating_sub(overhead)),
      validated,
      lowered,
    }))
  }

  /// Runs `action` on the association with `remote`, sets its timers and queues what it
  /// wants sent.
  fn with_dtls13(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    action: impl FnOnce(&mut DTLSConn) -> Result<()>,
  ) -> Result<()> {
    self.idle_shrunk_level = 0;
    let result = {
      let Some(conn) = self.connections.get_mut(&remote) else {
        return Err(Error::InvalidRemoteAddress(remote));
      };
      let res = action(conn).and_then(|()| conn.handshake(now));
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
      res
    };
    self.refresh_next_timeout();
    result
  }

  /// Asks the client at `remote` for its certificate after the handshake (RFC 8446 section
  /// 4.6.2): see [`DTLSConn::request_client_certificate`].
  pub fn request_client_certificate(
    &mut self,
    now: Instant,
    remote: SocketAddr,
  ) -> Result<()> {
    self.with_dtls13(now, remote, DTLSConn::request_client_certificate)
  }

  /// Starts a key update on the DTLS 1.3 association with `remote` (RFC 9147 section 8):
  /// see [`DTLSConn::update_keys`].
  pub fn update_keys(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    request_peer: bool,
  ) -> Result<()> {
    self.idle_shrunk_level = 0;
    let result = {
      let Some(conn) = self.connections.get_mut(&remote) else {
        return Err(Error::InvalidRemoteAddress(remote));
      };
      let res = conn
        .update_keys(request_peer)
        .and_then(|()| conn.handshake(now));
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
      res
    };
    self.refresh_next_timeout();
    result
  }

  /// Process an incoming UDP datagram
  pub fn read(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: BytesMut,
  ) -> Result<Vec<EndpointEvent>> {
    let mut events = Vec::new();
    self.read_into_events(now, remote, ecn, data, &mut events)?;
    Ok(events)
  }

  /// Processes an incoming UDP datagram, appending any resulting events into `events` so
  /// callers can reuse the event buffer across datagrams.
  pub fn read_into_events(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: BytesMut,
    events: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    self.idle_shrunk_level = 0;
    let result = self.read_datagram(now, remote, ecn, data, events);
    self.keep_reassembly_within_bound();
    self.refresh_next_timeout();
    result
  }

  fn read_datagram(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: BytesMut,
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    if !self.connections.contains_key(&remote)
      && !self.pending.contains_key(&remote)
      && let Some(events) = self.migrate(now, remote, &data)
    {
      messages.extend(events);
      return Ok(());
    }
    if let Some(config) = self.server_config.clone() {
      if let Admission::Done = self.admit(now, remote, ecn, &data, &config)? {
        return Ok(());
      }
      // An association for an unverified address lives on while datagrams come.
      for conn in [
        self.connections.get_mut(&remote),
        self.pending.get_mut(&remote),
      ]
      .into_iter()
      .flatten()
      {
        if !conn.is_address_verified() && conn.unverified_until.is_some() {
          conn.unverified_until = Some(now + UNVERIFIED_ASSOCIATION_LIFETIME);
        }
      }
      // A failed server association takes no more input. It still says its fatal alert
      // again when the peer repeats a flight (RFC 6347 4.2.7), which is not an error
      // for the caller: a datagram for an association that is over is simply dropped.
      if self.is_connection_failed(&remote) {
        if let Some(conn) = self.connections.get_mut(&remote) {
          let _ = conn.read(&data);
          Self::queue_transmits(
            &mut self.transmits,
            conn,
            now,
            self.local_addr,
            remote,
            ecn,
            self.transport_protocol,
          );
        }
        return Ok(());
      }
    } else if !self.connections.contains_key(&remote) {
      return Err(Error::NoServerConfig);
    }

    if self.pending.contains_key(&remote) {
      // Two associations for this address (RFC 6347 4.2.8). An epoch-0 record is the new
      // handshake's. A protected one is whichever association's keys open it: the
      // established one is asked first, so that its traffic goes on undisturbed.
      // (A DTLS 1.3 protected record has no epoch field there: its first byte says
      // what it is.)
      let plaintext = data.get(3..5) == Some(&[0, 0][..])
        && !data.first().is_some_and(|first| {
          crate::dtls13::record::is_unified_header(*first)
        });
      if !plaintext {
        let authenticated = |endpoint: &Self| {
          endpoint
            .connections
            .get(&remote)
            .map(|conn| conn.authenticated_records)
        };
        let before = authenticated(self);
        let result = self.read_association(now, remote, ecn, &data, messages);
        if authenticated(self) != before
          || !self.connections.contains_key(&remote)
        {
          return result;
        }
      }
      return self.read_pending(now, remote, ecn, &data, messages);
    }

    self.read_association_owned(now, remote, ecn, data, messages)
  }

  /// Hands a borrowed datagram to the association of `remote`.
  fn read_association(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: &[u8],
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    if let Some(conn) = self.connections.get_mut(&remote) {
      let result = Self::read_into(conn, now, data, messages);
      while let Some(message) = conn.incoming_application_data() {
        messages.push(EndpointEvent::ApplicationData(message));
      }
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        ecn,
        self.transport_protocol,
      );
      if conn.closed_by_peer {
        self.connections.remove(&remote);
        self.pending.remove(&remote);
        messages.push(EndpointEvent::PeerClosed);
        return Ok(());
      }
      result?;
    }
    Ok(())
  }

  /// Hands an owned datagram to the association of `remote` for zero-copy DTLS 1.3 decryption.
  fn read_association_owned(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: BytesMut,
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    if let Some(conn) = self.connections.get_mut(&remote) {
      let result = Self::read_into_owned(conn, now, data, messages);
      // Whatever the outcome, deliver the data that arrived and send what the connection
      // queued: an alert in reply to the peer's (its close_notify, or a fatal alert) has to
      // go out even though this read is ending in an error.
      while let Some(message) = conn.incoming_application_data() {
        messages.push(EndpointEvent::ApplicationData(message));
      }
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        ecn,
        self.transport_protocol,
      );
      // A peer's close_notify ends the connection gracefully: report it rather than the
      // error the connection returns for it.
      if conn.closed_by_peer {
        self.connections.remove(&remote);
        self.pending.remove(&remote);
        messages.push(EndpointEvent::PeerClosed);
        return Ok(());
      }
      result?;
    }
    Ok(())
  }

  /// Hands a datagram to the association in the making for `remote` (RFC 6347 4.2.8). When
  /// its handshake completes, the client has shown with a verified Finished that it is the
  /// peer, and the association takes the established one's place; if it fails, it goes and
  /// the established one is as it was.
  fn read_pending(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: &[u8],
    messages: &mut Vec<EndpointEvent>,
  ) -> Result<()> {
    let Some(conn) = self.pending.get_mut(&remote) else {
      return Ok(());
    };
    let before = messages.len();
    let result = Self::read_into(conn, now, data, messages);
    Self::queue_transmits(
      &mut self.transmits,
      conn,
      now,
      self.local_addr,
      remote,
      ecn,
      self.transport_protocol,
    );
    if result.is_err() || conn.is_failed() {
      self.pending.remove(&remote);
      messages.truncate(before);
      return Ok(());
    }
    if conn.is_handshake_completed()
      && let Some(mut conn) = self.pending.remove(&remote)
    {
      while let Some(message) = conn.incoming_application_data() {
        messages.push(EndpointEvent::ApplicationData(message));
      }
      self.connections.insert(remote, conn);
    }
    Ok(())
  }

  /// Queues application data for `remote`.
  ///
  /// # Errors
  ///
  /// Fails if there is no association with `remote`, if the association is closed, or if
  /// `data` is longer than a record may carry
  /// ([`MAX_RECORD_PAYLOAD`](crate::conn::MAX_RECORD_PAYLOAD)).
  pub fn write(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    data: &[u8],
  ) -> Result<()> {
    self.idle_shrunk_level = 0;
    if let Some(conn) = self.connections.get_mut(&remote) {
      if let Err(err) = conn.write(data) {
        self.refresh_next_timeout();
        return Err(err);
      }
      let mut drove_handshake = false;
      let handshake_res = if conn.is_dtls13() && conn.needs_dtls13_handshake() {
        drove_handshake = true;
        conn.handshake(now)
      } else {
        Ok(())
      };
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
      if drove_handshake || handshake_res.is_err() {
        self.refresh_next_timeout();
      }
      handshake_res
    } else {
      Err(Error::InvalidRemoteAddress(remote))
    }
  }

  /// Releases idle scratch capacity held by this endpoint and its associations.
  pub fn shrink_idle(&mut self) {
    if self.idle_shrunk_level >= 1 {
      return;
    }
    if self.transmits.is_empty() && self.transmits.capacity() > 0 {
      self.transmits = VecDeque::new();
    }
    for conn in self.connections.values_mut() {
      conn.shrink_idle();
    }
    if self.transmits.is_empty() {
      self.idle_shrunk_level = 1;
    }
  }

  /// Like [`Self::shrink_idle`], and for single-association endpoints (such as a WebRTC
  /// `RTCDtlsTransport`, which constructs a new `Endpoint` on renegotiation) releases
  /// `server_config` once the lone association is established and no handshakes are pending.
  pub fn shrink_idle_single_connection(&mut self) {
    self.shrink_idle_single_connection_inner(false);
  }

  /// Like [`Self::shrink_idle_single_connection`], and also drops `State::peer_certificates`
  /// once the caller (`RTCPeerConnection`) has copied the peer's certificate chain into its
  /// own `DtlsTransport::remote_certificates`.
  #[doc(hidden)]
  pub fn shrink_idle_peer_connection(&mut self) {
    self.shrink_idle_single_connection_inner(true);
  }

  fn shrink_idle_single_connection_inner(
    &mut self,
    clear_peer_certificates: bool,
  ) {
    let target = if clear_peer_certificates { 3 } else { 2 };
    if self.idle_shrunk_level >= target {
      return;
    }
    if self.transmits.is_empty() && self.transmits.capacity() > 0 {
      self.transmits = VecDeque::new();
    }
    let drop_cfg = self.connections.len() == 1
      && self.pending.is_empty()
      && self
        .connections
        .values()
        .all(DTLSConn::is_handshake_completed);
    for conn in self.connections.values_mut() {
      if drop_cfg {
        conn.shrink_idle_drop_config(clear_peer_certificates);
      } else {
        conn.shrink_idle();
      }
    }
    if drop_cfg {
      self.server_config = None;
      self.cookie_secrets = None;
    }
    if self.transmits.is_empty()
      && (drop_cfg || (self.connections.is_empty() && self.pending.is_empty()))
    {
      self.idle_shrunk_level = target;
    }
  }

  /// Advances `remote`'s association to `now`: retransmits its handshake flight when the
  /// retransmission timer has expired (RFC 6347 4.2.4), and gives the handshake up at its
  /// deadline ([`ConfigBuilder::with_handshake_timeout`](crate::config::ConfigBuilder::with_handshake_timeout)).
  ///
  /// # Errors
  ///
  /// `ErrHandshakeTimeout` when the handshake did not complete in time; the association has
  /// then failed.
  pub fn handle_timeout(
    &mut self,
    remote: SocketAddr,
    now: Instant,
  ) -> Result<()> {
    self.idle_shrunk_level = 0;
    // An association for an address the client has not verified goes at the end of its
    // time, silently (`UNVERIFIED_ASSOCIATION_LIFETIME`).
    if self
      .pending
      .get(&remote)
      .is_some_and(|conn| Self::unverified_expired(conn, now))
    {
      self.pending.remove(&remote);
    }
    if self
      .connections
      .get(&remote)
      .is_some_and(|conn| Self::unverified_expired(conn, now))
    {
      self.connections.remove(&remote);
      self.refresh_next_timeout();
      return Ok(());
    }
    // An association in the making beside an established one has its own timers; when it
    // gives up, it goes and nothing else changes.
    if let Some(conn) = self.pending.get_mut(&remote) {
      let result = if conn.next_timeout().is_some_and(|at| now >= at) {
        conn.handle_timeout(now)
      } else {
        Ok(())
      };
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
      if result.is_err() {
        self.pending.remove(&remote);
      }
    }
    let result = if let Some(conn) = self.connections.get_mut(&remote) {
      let result = if conn.next_timeout().is_some_and(|at| now >= at) {
        conn.handle_timeout(now)
      } else {
        Ok(())
      };
      Self::queue_transmits(
        &mut self.transmits,
        conn,
        now,
        self.local_addr,
        remote,
        None,
        self.transport_protocol,
      );
      result
    } else {
      Err(Error::InvalidRemoteAddress(remote))
    };
    self.refresh_next_timeout();
    result
  }

  #[inline]
  fn conn_timeout(conn: &DTLSConn) -> Option<Instant> {
    let next = conn.next_timeout();
    if conn.unverified_until.is_none() || conn.is_address_verified() {
      return next;
    }
    match (next, conn.unverified_until) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    }
  }

  #[inline]
  fn refresh_next_timeout(&mut self) {
    self.cached_next_timeout = self.compute_next_timeout();
    self.timeout_cache_valid = true;
  }

  #[inline]
  fn compute_next_timeout(&self) -> Option<Instant> {
    if self.pending.is_empty() {
      match self.connections.len() {
        0 => return None,
        1 => {
          let (_, conn) = self.connections.first_key_value()?;
          return Self::conn_timeout(conn);
        }
        _ => {}
      }
    }
    self.compute_next_timeout_slow()
  }

  #[cold]
  fn compute_next_timeout_slow(&self) -> Option<Instant> {
    let mut earliest: Option<Instant> = None;
    for conn in self.connections.values().chain(self.pending.values()) {
      if let Some(t) = Self::conn_timeout(conn) {
        earliest = Some(earliest.map_or(t, |e| e.min(t)));
      }
    }
    earliest
  }

  /// When `remote`'s association next needs [`Self::handle_timeout`]: the retransmission
  /// timer or the handshake deadline, whichever comes first.
  pub fn poll_timeout(&self, remote: &SocketAddr) -> Option<Instant> {
    let established = self.connections.get(remote).and_then(Self::conn_timeout);
    let pending = self.pending.get(remote).and_then(Self::conn_timeout);
    match (established, pending) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    }
  }

  /// Earliest timeout across every active or pending association on this endpoint without
  /// per-key `BTreeMap` lookups.
  #[inline]
  pub fn next_timeout(&self) -> Option<Instant> {
    if self.timeout_cache_valid {
      return self.cached_next_timeout;
    }
    self.compute_next_timeout()
  }
}

#[cfg(test)]
mod tests {
  use crypto::CryptoError;
  use crypto::RTCCrypto;
  use crypto::RTCCryptoProvider;
  use crypto::RTCRandom;

  use super::*;
  use crate::cipher_suite::CipherSuiteId;
  use crate::config::ConfigBuilder;
  use crate::crypto::Certificate;

  fn client_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4444))
  }

  fn server_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4445))
  }

  struct FailingRandom;

  impl RTCRandom for FailingRandom {
    fn fill(&self, _output: &mut [u8]) -> std::result::Result<(), CryptoError> {
      Err(CryptoError::RandomnessFailed)
    }
  }

  struct FailingRandomProvider {
    provider: Arc<dyn RTCCryptoProvider>,
  }

  impl RTCCryptoProvider for FailingRandomProvider {
    fn name(&self) -> &'static str {
      "failing-random"
    }

    fn crypto(&self) -> &dyn RTCCrypto {
      self.provider.crypto()
    }

    fn random(&self) -> &dyn RTCRandom {
      &FailingRandom
    }
  }

  /// Builds a config offering `suites`, with whichever credentials they need — pass both
  /// families to get a server holding a psk callback and certificates both.
  fn config(
    provider: Arc<dyn RTCCryptoProvider>,
    is_client: bool,
    suites: &[CipherSuiteId],
  ) -> Result<Arc<HandshakeConfig>> {
    let mut builder = ConfigBuilder::default()
      .with_crypto_provider(provider.clone())
      .with_cipher_suites(suites.to_vec())
      .with_insecure_skip_verify(true);
    let is_psk = |suite: &CipherSuiteId| {
      matches!(
        suite,
        CipherSuiteId::Tls_Psk_With_Aes_128_Ccm
          | CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8
          | CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256
      )
    };
    if suites.iter().any(is_psk) {
      builder =
        builder.with_psk(Some(Arc::new(|_| Ok(vec![0xab, 0xcd, 0xef]))));
      if is_client {
        builder =
          builder.with_psk_identity_hint(Some(b"rtc-dtls-test".to_vec()));
      }
    }
    if !is_client && suites.iter().any(|suite| !is_psk(suite)) {
      builder =
        builder.with_certificates(vec![Certificate::generate_self_signed(
          vec!["localhost".to_owned()],
          provider.crypto(),
        )?]);
    }
    Ok(Arc::new(builder.build(is_client, None)?))
  }

  fn transfer(
    source: &mut Endpoint,
    destination: &mut Endpoint,
    source_addr: SocketAddr,
  ) -> Result<Vec<EndpointEvent>> {
    let mut events = Vec::new();
    while let Some(transmit) = source.poll_transmit() {
      events.extend(destination.read(
        Instant::now(),
        source_addr,
        transmit.transport.ecn,
        transmit.message,
      )?);
    }
    Ok(events)
  }

  fn handshake_and_exchange(
    client_provider: Arc<dyn RTCCryptoProvider>,
    server_provider: Arc<dyn RTCCryptoProvider>,
    client_suite: CipherSuiteId,
    server_suites: &[CipherSuiteId],
  ) -> Result<()> {
    let server_config = config(server_provider, false, server_suites)?;
    let mut server =
      Endpoint::new(server_addr(), TransportProtocol::UDP, Some(server_config));
    exchange_with_server(
      &mut server,
      client_provider,
      client_addr(),
      client_suite,
    )
  }

  /// Drives one client through a handshake and a record exchange against an existing server,
  /// so several clients can be served by the one endpoint and configuration.
  fn exchange_with_server(
    server: &mut Endpoint,
    client_provider: Arc<dyn RTCCryptoProvider>,
    client_addr: SocketAddr,
    client_suite: CipherSuiteId,
  ) -> Result<()> {
    let client_config = config(client_provider, true, &[client_suite])?;
    let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    client.connect(Instant::now(), server_addr(), client_config, None)?;

    let mut client_complete = false;
    let mut server_complete = false;
    for _ in 0..32 {
      for event in transfer(&mut client, server, client_addr)? {
        server_complete |= matches!(event, EndpointEvent::HandshakeComplete);
      }
      for event in transfer(server, &mut client, server_addr())? {
        client_complete |= matches!(event, EndpointEvent::HandshakeComplete);
      }
      if client_complete && server_complete {
        break;
      }
    }
    assert!(
      client_complete && server_complete,
      "DTLS handshake did not complete for a {client_suite:?} client"
    );

    client.write(Instant::now(), server_addr(), b"provider-backed DTLS")?;
    let transmit = client
      .poll_transmit()
      .expect("application write produces a DTLS record");
    let replay = transmit.message.clone();
    let events = server.read(
      Instant::now(),
      client_addr,
      transmit.transport.ecn,
      transmit.message,
    )?;
    assert!(events.into_iter().any(|event| matches!(
            event,
            EndpointEvent::ApplicationData(data) if data.as_ref() == b"provider-backed DTLS"
        )));
    assert!(
      server
        .read(Instant::now(), client_addr, None, replay)?
        .is_empty()
    );
    Ok(())
  }

  /// A plaintext (epoch 0) record, as anyone who can spoof the peer's address can send: it
  /// needs no keys.
  fn plaintext_record_datagram(
    content_type: u8,
    body: &[u8],
    sequence_number: u64,
  ) -> BytesMut {
    use crate::content::ContentType;
    use crate::record_layer::record_layer_header::PROTOCOL_VERSION1_2;
    use crate::record_layer::record_layer_header::RecordLayerHeader;

    let header = RecordLayerHeader {
      content_type: ContentType::Alert,
      protocol_version: PROTOCOL_VERSION1_2,
      epoch: 0,
      sequence_number,
      content_len: body.len() as u16,
    };
    let mut raw = vec![];
    header.marshal(&mut raw).expect("a record header marshals");
    // `ContentType` folds unknown values into `Invalid`, so the type byte is written raw.
    raw[0] = content_type;
    raw.extend_from_slice(body);
    BytesMut::from(&raw[..])
  }

  #[cfg(feature = "crypto-ring")]
  #[test]
  fn ring_provider_completes_handshake_and_record_exchange() -> Result<()> {
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    handshake_and_exchange(
      provider.clone(),
      provider,
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
      &[CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
    )
  }

  #[cfg(feature = "crypto-aws-lc-rs")]
  #[test]
  fn aws_lc_rs_provider_completes_handshake_and_record_exchange() -> Result<()>
  {
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::AwsLcRsProvider::new());
    handshake_and_exchange(
      provider.clone(),
      provider,
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
      &[CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
    )
  }

  #[cfg(all(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
  #[test]
  fn ring_and_aws_lc_rs_complete_cross_provider_handshakes() -> Result<()> {
    let ring: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let aws: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::AwsLcRsProvider::new());
    for suite in [
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Ccm,
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Ccm_8,
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha,
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
      CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256,
      CipherSuiteId::Tls_Psk_With_Aes_128_Ccm,
      CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8,
    ] {
      handshake_and_exchange(ring.clone(), aws.clone(), suite, &[suite])?;
      handshake_and_exchange(aws.clone(), ring.clone(), suite, &[suite])?;
    }
    Ok(())
  }

  #[test]
  fn failing_random_provider_aborts_client_hello_cleanly() -> Result<()> {
    let base = crypto::default_provider()
      .map_err(|error| Error::Crypto(error.to_string()))?;
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(FailingRandomProvider { provider: base });
    let config = config(
      provider,
      true,
      &[CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
    )?;
    let mut endpoint =
      Endpoint::new(client_addr(), TransportProtocol::UDP, None);

    let result = endpoint.connect(Instant::now(), server_addr(), config, None);
    assert!(matches!(result, Err(Error::Crypto(_))));
    Ok(())
  }

  #[cfg(feature = "crypto-ring")]
  #[test]
  fn one_server_config_serves_psk_and_certificate_clients() -> Result<()> {
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let certificate_and_psk_suites = [
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
      CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8,
    ];

    let server_config =
      config(provider.clone(), false, &certificate_and_psk_suites)?;
    let mut server =
      Endpoint::new(server_addr(), TransportProtocol::UDP, Some(server_config));

    for (index, client_suite) in
      certificate_and_psk_suites.into_iter().enumerate()
    {
      let client_addr = SocketAddr::from(([127, 0, 0, 1], 4446 + index as u16));
      exchange_with_server(
        &mut server,
        provider.clone(),
        client_addr,
        client_suite,
      )?;
    }

    Ok(())
  }

  /// Runs a full handshake to completion and returns both endpoints, drained of any pending
  /// transmit so a later assertion sees only newly generated output.
  #[cfg(feature = "crypto-ring")]
  fn completed_client_and_server() -> Result<(Endpoint, Endpoint)> {
    completed_client_and_server_with(&[
      CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
    ])
  }

  /// As [`completed_client_and_server`], over `suites`.
  #[cfg(feature = "crypto-ring")]
  fn completed_client_and_server_with(
    suites: &[CipherSuiteId],
  ) -> Result<(Endpoint, Endpoint)> {
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let client_config = config(provider.clone(), true, suites)?;
    let server_config = config(provider, false, suites)?;
    let mut client = Endpoint::new(client_addr(), TransportProtocol::UDP, None);
    let mut server =
      Endpoint::new(server_addr(), TransportProtocol::UDP, Some(server_config));
    client.connect(Instant::now(), server_addr(), client_config, None)?;

    let mut client_complete = false;
    let mut server_complete = false;
    for _ in 0..32 {
      for event in transfer(&mut client, &mut server, client_addr())? {
        server_complete |= matches!(event, EndpointEvent::HandshakeComplete);
      }
      for event in transfer(&mut server, &mut client, server_addr())? {
        client_complete |= matches!(event, EndpointEvent::HandshakeComplete);
      }
      if client_complete && server_complete {
        break;
      }
    }
    assert!(
      client_complete && server_complete,
      "the handshake completed for both sides"
    );
    while client.poll_transmit().is_some() {}
    while server.poll_transmit().is_some() {}
    Ok((client, server))
  }

  /// A handshake over tiny fragments, against a client whose reassembly buffer and early record
  /// queue have been filled with junk from the server's address first (and a server sent the
  /// same junk before any association). The limits on both must not lock the genuine peer
  /// out: at worst it has to retransmit. Ported from webrtc-rs/rtc 1cc463d5, at rtci's smallest
  /// MTU, `MINIMUM_MTU` (128; upstream used 24): the stateless cookie exchange needs the
  /// ClientHello's version, random and session id in its first fragment
  /// (`ClientHelloPrefix::parse`), which 15 bytes of body (MTU 40) cannot hold, so below it the
  /// server never answers. At 128 a fragment carries 103 bytes of body and the server's
  /// Certificate goes in about four (asserted: at least three). rtci's junk also includes 300
  /// one-byte fragments under each of the first two message sequence numbers, which used to
  /// fill the message's fragment cap and drop every genuine fragment after them, the
  /// HelloVerifyRequest's included.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn fragmented_handshake_completes_despite_junk() -> Result<()> {
    use crate::conn::MAX_EARLY_ENCRYPTED_PACKETS;

    let junk_datagrams = || {
      // Epoch 1 records, which can't be decrypted yet.
      let mut datagrams: Vec<Vec<u8>> = (0..2
        * MAX_EARLY_ENCRYPTED_PACKETS as u8)
        .map(|i| vec![22, 254, 253, 0, 1, 0, 0, 0, 0, 0, i, 0, 1, 0])
        .collect();
      // Fragments of messages that are not due yet, all in one record.
      let mut body = vec![];
      for sequence in 10..1000u16 {
        body.extend_from_slice(&[11, 0, 16, 0]);
        body.extend_from_slice(&sequence.to_be_bytes());
        body.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0]);
      }
      let record = |sequence_number: u8, body: &[u8]| {
        let mut record =
          vec![22, 254, 253, 0, 0, 0, 0, 0, 0, 0, sequence_number];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(body);
        record
      };
      datagrams.push(record(0, &body));
      // One-byte fragments under the messages due now, of another length than theirs
      // (1000 bytes, so that 300 of them stay within twice the length and it is the
      // fragment cap they meet), one record per message sequence number (a record holds
      // at most 2^14 bytes).
      for sequence in 0..2u16 {
        let mut body = vec![];
        for offset in 0..300u16 {
          body.extend_from_slice(&[2 + sequence as u8, 0, 3, 232]);
          body.extend_from_slice(&sequence.to_be_bytes());
          body.extend_from_slice(&[0, 0, 0]);
          body.extend_from_slice(&offset.to_be_bytes());
          body.extend_from_slice(&[0, 0, 1, 0xee]);
        }
        datagrams.push(record(1 + sequence as u8, &body));
      }
      datagrams
    };

    // The offsets of the epoch-0 fragments of `handshake_type` in `datagram`'s records.
    let note_fragments =
      |datagram: &[u8],
       handshake_type: u8,
       offsets: &mut std::collections::BTreeSet<u32>| {
        let mut rest = datagram;
        while rest.len() >= 13 {
          let length = u16::from_be_bytes([rest[11], rest[12]]) as usize;
          let Some(mut body) = rest.get(13..13 + length) else {
            return;
          };
          if rest[0] == 22 && rest[3..5] == [0, 0] {
            while body.len() >= 12 {
              let fragment =
                u32::from_be_bytes([0, body[9], body[10], body[11]]);
              if body[0] == handshake_type {
                offsets
                  .insert(u32::from_be_bytes([0, body[6], body[7], body[8]]));
              }
              let Some(next) = body.get(12 + fragment as usize..) else {
                break;
              };
              body = next;
            }
          }
          rest = &rest[13 + length..];
        }
      };

    for (mtu, junk) in [(128, false), (128, true), (1200, true)] {
      let provider: Arc<dyn RTCCryptoProvider> =
        Arc::new(crypto::providers::RingProvider::new());
      let suites = [CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256];
      let with_mtu = |is_client| -> Result<Arc<HandshakeConfig>> {
        let mut config = config(provider.clone(), is_client, &suites)?;
        Arc::get_mut(&mut config)
          .expect("the config is not shared yet")
          .maximum_transmission_unit = mtu;
        Ok(config)
      };
      let mut client =
        Endpoint::new(client_addr(), TransportProtocol::UDP, None);
      let mut server = Endpoint::new(
        server_addr(),
        TransportProtocol::UDP,
        Some(with_mtu(false)?),
      );
      let mut now = Instant::now();

      if junk {
        for datagram in junk_datagrams() {
          // Refused or dropped; either way it must not stop the handshake.
          let _ = server.read(
            now,
            client_addr(),
            None,
            BytesMut::from(&datagram[..]),
          );
        }
      }
      client.connect(now, server_addr(), with_mtu(true)?, None)?;
      if junk {
        for datagram in junk_datagrams() {
          let _ = client.read(
            now,
            server_addr(),
            None,
            BytesMut::from(&datagram[..]),
          );
        }
      }

      let (mut client_complete, mut server_complete) = (false, false);
      let mut certificate_offsets = std::collections::BTreeSet::new();
      // Long enough for several retransmissions (1, 2, 4, 8 s): junk under the record
      // sequence numbers the first answers use may cost the genuine peer those.
      for _ in 0..12 {
        for _ in 0..8 {
          for event in transfer(&mut client, &mut server, client_addr())? {
            server_complete |=
              matches!(event, EndpointEvent::HandshakeComplete);
          }
          while let Some(transmit) = server.poll_transmit() {
            note_fragments(&transmit.message, 11, &mut certificate_offsets);
            for event in client.read(
              Instant::now(),
              server_addr(),
              transmit.transport.ecn,
              transmit.message,
            )? {
              client_complete |=
                matches!(event, EndpointEvent::HandshakeComplete);
            }
          }
        }
        now += std::time::Duration::from_secs(2);
        client.handle_timeout(server_addr(), now)?;
        // A server holds no association for the client's address until the cookie
        // exchange is through (or while an unverified one is gone): that is not a
        // failure of the handshake, which the assertion below judges.
        match server.handle_timeout(client_addr(), now) {
          Ok(()) | Err(Error::InvalidRemoteAddress(_)) => {}
          Err(err) => return Err(err),
        }
      }
      assert!(
        client_complete && server_complete,
        "mtu {mtu}, junk {junk}: client {client_complete}, server {server_complete}"
      );
      if mtu == 128 {
        assert!(
          certificate_offsets.len() >= 3,
          "the Certificate is cut into several fragments: {certificate_offsets:?}"
        );
      }
    }
    Ok(())
  }

  /// A 29-byte epoch-0 record whose content type marks it a handshake and whose body is a
  /// well-formed fragment header over a junk payload: [`crate::fragment_buffer::FragmentBuffer`]
  /// classifies the datagram as a handshake record — arming the RFC 6347 4.2.4 retransmission
  /// trigger — although nothing in it is authenticated (epoch 0 carries no MAC).
  /// One epoch-0 record holding one fragment of a Certificate (type 11) of `length` bytes
  /// under `message_sequence`, filled with `fill`.
  fn certificate_fragment_datagram(
    record_sequence: u64,
    message_sequence: u16,
    length: usize,
    offset: usize,
    fragment_length: usize,
    fill: u8,
  ) -> BytesMut {
    handshake_fragment_datagram(
      11,
      record_sequence,
      message_sequence,
      length,
      offset,
      fragment_length,
      fill,
    )
  }

  /// A plaintext record of one fragment of a handshake message of `handshake_type`.
  fn handshake_fragment_datagram(
    handshake_type: u8,
    record_sequence: u64,
    message_sequence: u16,
    length: usize,
    offset: usize,
    fragment_length: usize,
    fill: u8,
  ) -> BytesMut {
    let mut body = vec![handshake_type];
    body.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&message_sequence.to_be_bytes());
    body.extend_from_slice(&(offset as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&(fragment_length as u32).to_be_bytes()[1..]);
    body.resize(body.len() + fragment_length, fill);
    let mut raw = vec![0x16, 0xfe, 0xfd, 0x00, 0x00];
    raw.extend_from_slice(&record_sequence.to_be_bytes()[2..]);
    raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
    raw.extend_from_slice(&body);
    BytesMut::from(&raw[..])
  }

  /// Many associations, each sent junk up to its own bound (`MAX_BUFFERED_BYTES`): together
  /// they would hold more than the endpoint's bound, and used to, without limit in the number
  /// of associations (one per address that echoes a cookie). The endpoint holds at most
  /// `MAX_ENDPOINT_REASSEMBLY_BYTES` (plus the one datagram being read), and the bytes go
  /// from the associations holding the most: one holding a little, as a genuine handshake
  /// under way does, keeps it.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn all_associations_together_hold_at_most_the_endpoint_bound() -> Result<()> {
    use crate::fragment_buffer::MAX_BUFFERED_BYTES;
    use crate::fragment_buffer::MAX_HANDSHAKE_MESSAGE_LENGTH;
    const CHUNK: usize = 16_000;
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let suites = [CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256];
    let server_config = config(provider, false, &suites)?;
    let mut server = Endpoint::new(
      server_addr(),
      TransportProtocol::UDP,
      Some(server_config.clone()),
    );
    let now = Instant::now();
    let address =
      |index: u16| SocketAddr::from(([127, 0, 0, 2], 10_000 + index));

    // A handshake under way, holding the first part of a message.
    let genuine = address(0);
    let mut conn = DTLSConn::accept(server_config.clone(), 0, 0)?;
    server.adopt(&mut conn);
    server.connections.insert(genuine, conn);
    let _ = server.read(
      now,
      genuine,
      None,
      certificate_fragment_datagram(0, 1, 4000, 0, 1000, 0x01),
    );
    let genuine_bytes = server.connections[&genuine].reassembly_bytes();
    assert_eq!(genuine_bytes, 1000);

    let associations = (MAX_UNVERIFIED_ASSOCIATIONS + 8) as u16;
    let length = MAX_HANDSHAKE_MESSAGE_LENGTH;
    let messages = (MAX_BUFFERED_BYTES / length) as u16;
    let mut sent = 0;
    for index in 1..=associations {
      let remote = address(index);
      let mut conn = DTLSConn::accept(server_config.clone(), 0, 0)?;
      server.adopt(&mut conn);
      server.connections.insert(remote, conn);
      let mut record_sequence = 0;
      for message_sequence in 1..=messages {
        // One byte short of complete.
        for offset in (0..length - 1).step_by(CHUNK) {
          let fragment_length = CHUNK.min(length - 1 - offset);
          let datagram = certificate_fragment_datagram(
            record_sequence,
            message_sequence,
            length,
            offset,
            fragment_length,
            0xee,
          );
          record_sequence += 1;
          sent += fragment_length;
          let _ = server.read(now, remote, None, datagram);
          assert!(
            server.reassembly_bytes() <= MAX_ENDPOINT_REASSEMBLY_BYTES,
            "the endpoint holds at most {MAX_ENDPOINT_REASSEMBLY_BYTES} bytes ({} held)",
            server.reassembly_bytes()
          );
        }
      }
      assert!(
        server.connections[&remote].reassembly_bytes() <= MAX_BUFFERED_BYTES
      );
    }
    assert!(
      sent > MAX_ENDPOINT_REASSEMBLY_BYTES + MAX_BUFFERED_BYTES,
      "more was sent than the endpoint may hold ({sent} bytes)"
    );
    let counted: usize = server
      .connections
      .values()
      .map(DTLSConn::reassembly_bytes)
      .sum();
    assert_eq!(
      server.reassembly_bytes(),
      counted,
      "the endpoint's count is the sum of its associations'"
    );
    assert!(
      counted >= MAX_ENDPOINT_REASSEMBLY_BYTES - 2 * MAX_BUFFERED_BYTES,
      "the junk was held up to the bound ({counted} bytes held), not dropped on the way"
    );
    assert_eq!(
      server.connections[&genuine].reassembly_bytes(),
      genuine_bytes,
      "the association holding little keeps what it holds"
    );

    // Associations that go give their bytes back.
    server.connections.clear();
    assert_eq!(server.reassembly_bytes(), 0);
    Ok(())
  }

  /// A DTLS 1.3 server association for `remote`, made as a client makes one: its
  /// ClientHello, and with the cookie exchange the HelloRetryRequest and the ClientHello that
  /// echoes its cookie (RFC 9147 section 5.1). The server has sent its flight and waits for
  /// the client's, which never comes. Returns the message_seq the association expects next.
  /// The client's datagrams are 128 bytes long, so its first ClientHello comes in fragments:
  /// the server makes an association for the unverified address to put them together, and
  /// that association answers with a HelloRetryRequest itself and waits for the second
  /// ClientHello from unprotected records (the one state in which a server association
  /// takes handshake fragments in the clear: after its own flight it drops them, security
  /// review F-1). The loop stops as soon as the association exists.
  fn dtls13_client_builder() -> ConfigBuilder {
    let provider =
      crypto::default_provider().expect("a built-in crypto provider");
    ConfigBuilder::default()
      .with_crypto_provider(provider)
      .with_insecure_skip_verify(true)
      .with_post_quantum_key_share(false)
  }

  fn dtls13_server_builder() -> ConfigBuilder {
    let provider =
      crypto::default_provider().expect("a built-in crypto provider");
    ConfigBuilder::default()
      .with_crypto_provider(provider.clone())
      .with_insecure_skip_verify(true)
      .with_certificates(vec![
        Certificate::generate_self_signed(
          vec!["localhost".to_owned()],
          provider.crypto(),
        )
        .expect("a self-signed certificate"),
      ])
  }

  fn dtls13_server_association(
    server: &mut Endpoint,
    now: Instant,
    remote: SocketAddr,
  ) -> Result<u16> {
    let client_config =
      dtls13_client_builder().with_mtu(128).build(true, None)?;
    let mut client = Endpoint::new(remote, TransportProtocol::UDP, None);
    client.connect(now, server_addr(), Arc::new(client_config), None)?;
    for _ in 0..4 {
      while let Some(transmit) = client.poll_transmit() {
        let _ = server.read(now, remote, None, transmit.message);
      }
      if let Some(v13) = server
        .connections
        .get(&remote)
        .and_then(|conn| conn.v13.as_deref())
      {
        assert_eq!(
          v13.state,
          crate::dtls13::conn::HandshakeState::ServerWaitClientHello,
          "the association waits for the second ClientHello in the clear"
        );
        return Ok(v13.next_receive_seq_for_test());
      }
      while let Some(transmit) = server.poll_transmit() {
        if transmit.transport.peer_addr == remote {
          let _ = client.read(now, server_addr(), None, transmit.message);
        }
      }
    }
    panic!("no DTLS 1.3 association for {remote}");
  }

  /// A server endpoint that speaks DTLS 1.3 (and 1.2), with the default cookie exchange.
  fn dtls13_server() -> Result<Endpoint> {
    let config = dtls13_server_builder().build(false, None)?;
    Ok(Endpoint::new(
      server_addr(),
      TransportProtocol::UDP,
      Some(Arc::new(config)),
    ))
  }

  /// One byte, at offset 1, of an unprotected ClientHello `message_sequence` claiming the
  /// longest length a DTLS 1.3 association takes unprotected (16 KiB): a DTLS 1.3 association
  /// waiting for a ClientHello holds that much for it from its first fragment on (a
  /// ClientHello: the one type it holds from unprotected records, F-1).
  fn dtls13_junk_datagram(
    record_sequence: u64,
    message_sequence: u16,
  ) -> BytesMut {
    handshake_fragment_datagram(
      1,
      record_sequence,
      message_sequence,
      crate::dtls13::conn::MAX_PLAINTEXT_MESSAGE,
      1,
      1,
      0xee,
    )
  }

  /// What a DTLS 1.3 association holds for reassembly counts toward the endpoint's total
  /// (`MAX_ENDPOINT_REASSEMBLY_BYTES`), as a DTLS 1.2 association's fragments do: it used to
  /// hold up to 512 KiB each outside it, so associations made one per address that echoes a
  /// cookie held without limit together. Junk in every message_seq the association's window
  /// takes is counted, and given back when the association goes.
  #[test]
  fn dtls13_junk_counts_toward_the_endpoint_total() -> Result<()> {
    use crate::dtls13::conn::MAX_PLAINTEXT_MESSAGE;
    use crate::dtls13::conn::MESSAGE_SEQ_WINDOW;
    let mut server = dtls13_server()?;
    let now = Instant::now();
    let remote = client_addr();
    let next = dtls13_server_association(&mut server, now, remote)?;
    let before = server.connections[&remote].reassembly_bytes();
    for ahead in 0..=MESSAGE_SEQ_WINDOW {
      let _ = server.read(
        now,
        remote,
        None,
        dtls13_junk_datagram(1000 + u64::from(ahead), next + ahead),
      );
    }
    let conn = &server.connections[&remote];
    assert!(conn.is_dtls13());
    let junk = usize::from(MESSAGE_SEQ_WINDOW + 1) * MAX_PLAINTEXT_MESSAGE;
    assert!(
      conn.reassembly_bytes() >= before + junk,
      "the association holds the junk ({} bytes, {before} before)",
      conn.reassembly_bytes()
    );
    assert_eq!(
      server.reassembly_bytes(),
      conn.reassembly_bytes(),
      "the endpoint counts what its DTLS 1.3 association holds"
    );
    server.connections.clear();
    assert_eq!(
      server.reassembly_bytes(),
      0,
      "given back when the association goes"
    );
    Ok(())
  }

  /// DTLS 1.3 associations holding junk, then DTLS 1.2 associations each sent junk up to
  /// their own bound, many more than the endpoint's bound holds: together they stay within
  /// `MAX_ENDPOINT_REASSEMBLY_BYTES` after every datagram, the endpoint's count is the sum of
  /// both versions', and once the DTLS 1.3 associations are among those holding the most they
  /// give up bytes too, the messages furthest ahead first.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn dtls12_and_dtls13_associations_together_hold_at_most_the_endpoint_bound()
  -> Result<()> {
    use crate::dtls13::conn::MAX_PLAINTEXT_MESSAGE;
    use crate::dtls13::conn::MESSAGE_SEQ_WINDOW;
    use crate::fragment_buffer::MAX_BUFFERED_BYTES;
    use crate::fragment_buffer::MAX_HANDSHAKE_MESSAGE_LENGTH;
    const CHUNK: usize = 16_000;
    const DTLS13_ASSOCIATIONS: u16 = 16;
    // Enough that, levelled from the largest down, the DTLS 1.2 associations hold less
    // than a DTLS 1.3 association's junk (9 x 16 KiB): 240 x 896 KiB against 28 MiB.
    const DTLS12_ASSOCIATIONS: u16 = 240;
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let suites = [CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256];
    let dtls12_config = config(provider, false, &suites)?;
    let mut server = dtls13_server()?;
    let now = Instant::now();
    let address =
      |index: u16| SocketAddr::from(([127, 0, 0, 3], 10_000 + index));
    let within = |server: &Endpoint| {
      assert!(
        server.reassembly_bytes() <= MAX_ENDPOINT_REASSEMBLY_BYTES,
        "the endpoint holds at most {MAX_ENDPOINT_REASSEMBLY_BYTES} bytes ({} held)",
        server.reassembly_bytes()
      );
    };

    let mut junk13 = 0;
    for index in 0..DTLS13_ASSOCIATIONS {
      let remote = address(index);
      let next = dtls13_server_association(&mut server, now, remote)?;
      for ahead in 0..=MESSAGE_SEQ_WINDOW {
        let datagram =
          dtls13_junk_datagram(1000 + u64::from(ahead), next + ahead);
        let _ = server.read(now, remote, None, datagram);
        within(&server);
      }
      let conn = &server.connections[&remote];
      assert!(conn.is_dtls13());
      junk13 = conn.reassembly_bytes();
    }
    assert!(
      junk13 >= usize::from(MESSAGE_SEQ_WINDOW + 1) * MAX_PLAINTEXT_MESSAGE
    );

    let length = MAX_HANDSHAKE_MESSAGE_LENGTH;
    let messages = (MAX_BUFFERED_BYTES / length) as u16;
    let mut sent = 0;
    for index in 0..DTLS12_ASSOCIATIONS {
      let remote = address(DTLS13_ASSOCIATIONS + index);
      let mut conn = DTLSConn::accept(dtls12_config.clone(), 0, 0)?;
      server.adopt(&mut conn);
      server.connections.insert(remote, conn);
      let mut record_sequence = 0;
      for message_sequence in 1..=messages {
        // One byte short of complete.
        for offset in (0..length - 1).step_by(CHUNK) {
          let fragment_length = CHUNK.min(length - 1 - offset);
          let datagram = certificate_fragment_datagram(
            record_sequence,
            message_sequence,
            length,
            offset,
            fragment_length,
            0xee,
          );
          record_sequence += 1;
          sent += fragment_length;
          let _ = server.read(now, remote, None, datagram);
          within(&server);
        }
      }
    }
    assert!(sent > 2 * MAX_ENDPOINT_REASSEMBLY_BYTES);
    let counted: usize = server
      .connections
      .values()
      .map(DTLSConn::reassembly_bytes)
      .sum();
    assert_eq!(
      server.reassembly_bytes(),
      counted,
      "the endpoint's count is the sum of its associations', of both versions"
    );
    assert!(
      counted >= MAX_ENDPOINT_REASSEMBLY_BYTES - 2 * MAX_BUFFERED_BYTES,
      "the junk was held up to the bound ({counted} bytes held), not dropped on the way"
    );
    let held13: Vec<usize> = (0..DTLS13_ASSOCIATIONS)
      .map(|index| server.connections[&address(index)].reassembly_bytes())
      .collect();
    assert!(
      held13.iter().any(|held| *held < junk13),
      "the DTLS 1.3 associations gave up bytes once they held the most: {held13:?} \
             (each held {junk13})"
    );

    server.connections.clear();
    assert_eq!(server.reassembly_bytes(), 0);
    Ok(())
  }

  fn junk_epoch_zero_handshake_datagram(sequence_number: u64) -> BytesMut {
    use crate::content::ContentType;
    use crate::record_layer::record_layer_header::PROTOCOL_VERSION1_2;
    use crate::record_layer::record_layer_header::RecordLayerHeader;

    let header = RecordLayerHeader {
      content_type: ContentType::Handshake,
      protocol_version: PROTOCOL_VERSION1_2,
      epoch: 0,
      sequence_number,
      content_len: 16,
    };
    let mut raw = vec![];
    header.marshal(&mut raw).expect("a record header marshals");
    raw.extend_from_slice(&[
      0xff, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
      0x00, 0x00, 0x00, 0x00,
    ]);
    BytesMut::from(&raw[..])
  }

  /// The `(epoch, record sequence number)` of every record in `datagram`, read from the plaintext
  /// record headers (the epoch-1 Finished body is encrypted, but its header is not).
  fn record_sequence_numbers(datagram: &[u8]) -> Vec<(u16, u64)> {
    use crate::record_layer::record_layer_header::RecordLayerHeader;
    use crate::record_layer::unpack_datagram;

    unpack_datagram(datagram)
      .expect("a datagram splits into records")
      .into_iter()
      .map(|record| {
        let mut reader = record.as_slice();
        let header = RecordLayerHeader::unmarshal(&mut reader)
          .expect("each record has a header");
        (header.epoch, header.sequence_number)
      })
      .collect()
  }

  /// Asserts every record in `retransmit` carries a sequence number strictly greater than any
  /// record of the same epoch in `original` — i.e. the flight was regenerated, not replayed
  /// verbatim (a replay would be dropped by the peer's replay window, RFC 6347 4.1.2.6).
  fn assert_fresh_sequence_numbers(
    original: &[BytesMut],
    retransmit: &[BytesMut],
  ) {
    use std::collections::BTreeMap;

    let by_epoch = |flight: &[BytesMut]| {
      let mut per_epoch: BTreeMap<u16, Vec<u64>> = BTreeMap::new();
      for datagram in flight {
        for (epoch, sequence_number) in record_sequence_numbers(datagram) {
          per_epoch.entry(epoch).or_default().push(sequence_number);
        }
      }
      per_epoch
    };

    let original = by_epoch(original);
    let retransmit = by_epoch(retransmit);
    assert!(
      retransmit.contains_key(&1),
      "the retransmitted flight carries the encrypted Finished (epoch 1)"
    );
    for (epoch, retransmit_seqs) in &retransmit {
      if let Some(original_seqs) = original.get(epoch) {
        let max_original = original_seqs.iter().copied().max().unwrap_or(0);
        let min_retransmit = retransmit_seqs.iter().copied().min().unwrap_or(0);
        assert!(
          min_retransmit > max_original,
          "epoch {epoch}: retransmitted record seq {min_retransmit} must be fresh, not a replay of {max_original}"
        );
      }
    }
  }

  /// RFC 6347 4.2.4: the sender of the last flight has to retransmit it when the peer repeats its
  /// own final flight, because it cannot know its flight arrived. Here the server's last flight
  /// (ChangeCipherSpec + Finished) is lost in transit, the client retransmits Flight 5 on its own
  /// timer, and the server answers with a fresh flight (fresh record sequence numbers, not a
  /// replay) so the client completes.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_completed_server_retransmits_a_fresh_last_flight_so_the_client_completes()
  -> Result<()> {
    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let suites = [CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256];
    let client_config = config(provider.clone(), true, &suites)?;
    let server_config = config(provider, false, &suites)?;
    let mut client = Endpoint::new(client_addr(), TransportProtocol::UDP, None);
    let mut server =
      Endpoint::new(server_addr(), TransportProtocol::UDP, Some(server_config));
    client.connect(Instant::now(), server_addr(), client_config, None)?;

    // Drive until the server completes. Its last flight is queued at that point, not yet taken.
    let mut server_complete = false;
    for _ in 0..32 {
      for event in transfer(&mut client, &mut server, client_addr())? {
        server_complete |= matches!(event, EndpointEvent::HandshakeComplete);
      }
      if server_complete {
        break;
      }
      transfer(&mut server, &mut client, server_addr())?;
    }
    assert!(server_complete, "the server side never completed");

    // Lose it: capture the server's queued last flight (to compare sequence numbers) but
    // deliver none of it.
    let mut original_last_flight = vec![];
    while let Some(transmit) = server.poll_transmit() {
      original_last_flight.push(transmit.message);
    }
    assert!(
      !original_last_flight.is_empty(),
      "the server had a last flight to lose"
    );

    // The client is still waiting for that flight; its retransmit timer fires and it repeats
    // Flight 5.
    let deadline = client
      .poll_timeout(&server_addr())
      .expect("a client waiting for the last flight arms a retransmit timer");
    client.handle_timeout(server_addr(), deadline)?;
    let mut client_repeat = vec![];
    while let Some(transmit) = client.poll_transmit() {
      client_repeat.push(transmit);
    }
    assert!(
      !client_repeat.is_empty(),
      "the client retransmitted its own flight"
    );

    // RFC 6347 4.2.4 requires the completed server to answer with its last flight again.
    for transmit in client_repeat {
      server.read(
        deadline,
        client_addr(),
        transmit.transport.ecn,
        transmit.message,
      )?;
    }
    let mut retransmit = vec![];
    while let Some(transmit) = server.poll_transmit() {
      retransmit.push(transmit.message);
    }
    assert!(
      !retransmit.is_empty(),
      "a completed server has to retransmit its last flight when the peer repeats its own"
    );
    assert_fresh_sequence_numbers(&original_last_flight, &retransmit);

    // Feed the fresh flight back; the client must now actually complete.
    let mut client_complete = false;
    for datagram in retransmit {
      for event in client.read(deadline, server_addr(), None, datagram)? {
        client_complete |= matches!(event, EndpointEvent::HandshakeComplete);
      }
    }
    assert!(
      client_complete,
      "the client completes once the retransmitted last flight arrives"
    );
    Ok(())
  }

  // Generate the peer's genuine cached flight through the normal retransmission path,
  // including encryption and fresh record sequence numbers.
  #[cfg(feature = "crypto-ring")]
  fn repeat_cached_flight(
    endpoint: &mut Endpoint,
    peer: SocketAddr,
  ) -> Result<Vec<BytesMut>> {
    let conn = endpoint
      .connections
      .get_mut(&peer)
      .expect("the peer is connected");
    conn.handshake_timeout(Instant::now())?;
    let mut datagrams = vec![];
    while let Some(datagram) = conn.outgoing_raw_packet() {
      datagrams.push(datagram);
    }
    assert!(
      !datagrams.is_empty(),
      "the peer actually repeats its flight"
    );
    Ok(datagrams)
  }

  /// RFC 6347 4.2.4 for the client role: a completed client repeats its own last flight (Flight 5)
  /// when the peer repeats its final flight. Flight 5 carries the client certificate, so it spans
  /// epoch-0 records (certificate/key-exchange/verify/ChangeCipherSpec) plus the epoch-1 Finished,
  /// and each repeat carries fresh record sequence numbers.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_completed_client_retransmits_its_full_last_flight_with_fresh_record_sequence_numbers()
  -> Result<()> {
    let (mut client, mut server) = completed_client_and_server()?;

    for datagram in repeat_cached_flight(&mut server, client_addr())? {
      client.read(Instant::now(), server_addr(), None, datagram)?;
    }
    let mut first = vec![];
    while let Some(transmit) = client.poll_transmit() {
      first.push(transmit.message);
    }
    assert!(!first.is_empty(), "the client retransmits its last flight");
    let epochs: std::collections::BTreeSet<u16> = first
      .iter()
      .flat_map(|datagram| record_sequence_numbers(datagram))
      .map(|(epoch, _)| epoch)
      .collect();
    assert!(
      epochs.contains(&0) && epochs.contains(&1),
      "the retransmit is the full Flight 5 (epoch-0 records plus the epoch-1 Finished), not a bare answer"
    );

    for datagram in repeat_cached_flight(&mut server, client_addr())? {
      client.read(Instant::now(), server_addr(), None, datagram)?;
    }
    let mut second = vec![];
    while let Some(transmit) = client.poll_transmit() {
      second.push(transmit.message);
    }
    assert!(
      !second.is_empty(),
      "the client retransmits again on the next repeat"
    );
    assert_fresh_sequence_numbers(&first, &second);
    Ok(())
  }

  /// Unauthenticated epoch-0 handshake records must neither provoke a flight nor spend
  /// retries that the real peer may still need. They must not tear down the association.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_completed_client_neither_amplifies_nor_tears_down_when_flooded_with_handshake_records()
  -> Result<()> {
    let (mut client, _server) = completed_client_and_server()?;

    let floods = DEFAULT_MAXIMUM_RETRANSMIT_NUMBER + 5;
    let mut answered = 0usize;
    let mut silent_after_budget = true;
    for index in 0..floods {
      let datagram = junk_epoch_zero_handshake_datagram(10_000 + index as u64);
      let result = client.read(Instant::now(), server_addr(), None, datagram);
      assert!(
        result.is_ok(),
        "read {index} of a junk handshake record must not tear down an established association"
      );
      let mut produced = false;
      while client.poll_transmit().is_some() {
        produced = true;
      }
      if produced {
        answered += 1;
      }
      if index >= DEFAULT_MAXIMUM_RETRANSMIT_NUMBER {
        silent_after_budget &= !produced;
      }
    }
    assert_eq!(answered, 0, "plaintext records must not provoke a flight");
    assert_eq!(
      client.connections[&server_addr()].current_retransmit_count,
      0
    );
    assert!(
      silent_after_budget,
      "the retransmit budget must silence the flood once it is spent"
    );
    Ok(())
  }

  /// RFC 6347 4.2.4: "for at least twice the default MSL defined for [TCP], when in the
  /// FINISHED state, the node that transmits the last flight [...] MUST respond to a
  /// retransmit of the peer's last flight with a retransmit of the last flight." Twelve
  /// authenticated repeats of the peer's last flight (more than the seven of
  /// `DEFAULT_MAXIMUM_RETRANSMIT_NUMBER`), spread over the 220 s after the handshake, are
  /// each answered with one retransmission of the same size; one 245 s after it is not
  /// answered, and the association stays up. Both roles.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn authenticated_finished_repeats_are_answered_for_twice_the_msl()
  -> Result<()> {
    for client_receives in [true, false] {
      let (mut client, mut server) = completed_client_and_server()?;
      let completed = Instant::now();
      let (receiver, sender, receiver_addr, sender_addr) = if client_receives {
        (&mut client, &mut server, client_addr(), server_addr())
      } else {
        (&mut server, &mut client, server_addr(), client_addr())
      };
      let repeats = DEFAULT_MAXIMUM_RETRANSMIT_NUMBER + 5;
      // The sender makes its genuine repeats however many are asked for.
      sender
        .connections
        .get_mut(&receiver_addr)
        .unwrap()
        .maximum_retransmit_number = repeats;
      let mut answers = vec![];
      for index in 0..repeats {
        let at = completed + Duration::from_secs(20 * index as u64);
        for datagram in repeat_cached_flight(sender, receiver_addr)? {
          receiver.read(at, sender_addr, None, datagram)?;
        }
        let mut datagrams = 0;
        while receiver.poll_transmit().is_some() {
          datagrams += 1;
        }
        answers.push(datagrams);
      }
      let role = if client_receives { "client" } else { "server" };
      assert!(
        answers.iter().all(|datagrams| *datagrams > 0),
        "{role}: every repeat within 240 s is answered: {answers:?}"
      );
      assert!(
        answers.iter().all(|datagrams| *datagrams == answers[0]),
        "{role}: one retransmission per repeat: {answers:?}"
      );
      let late = completed + Duration::from_secs(245);
      for datagram in repeat_cached_flight(sender, receiver_addr)? {
        receiver.read(late, sender_addr, None, datagram)?;
      }
      assert!(
        receiver.poll_transmit().is_none(),
        "{role}: a repeat 245 s after the handshake is not answered"
      );
      assert!(receiver.connections[&sender_addr].is_handshake_completed());
    }
    Ok(())
  }

  #[cfg(feature = "crypto-ring")]
  #[test]
  fn plaintext_repeats_do_not_change_the_completed_handshake_cache()
  -> Result<()> {
    use crate::handshake::HandshakeType;
    use crate::handshake::handshake_cache::HandshakeCachePullRule;
    let (mut client, _server) = completed_client_and_server()?;
    let rules = [HandshakeCachePullRule {
      typ: HandshakeType::ServerHelloDone,
      epoch: 0,
      is_client: false,
      optional: false,
    }];
    let before = client.connections[&server_addr()]
      .v12()
      .unwrap()
      .cache
      .pull_and_merge(&rules);
    assert!(
      !before.is_empty(),
      "the server's original message is cached"
    );
    for sequence in 0u16..32 {
      let mut datagram = vec![22, 0xfe, 0xfd, 0, 0];
      datagram
        .extend_from_slice(&(1_000 + u64::from(sequence)).to_be_bytes()[2..]);
      datagram.extend_from_slice(&12u16.to_be_bytes());
      datagram.extend_from_slice(&[14, 0, 0, 0]);
      datagram.extend_from_slice(&sequence.to_be_bytes());
      datagram.extend_from_slice(&[0; 6]);
      client.read(
        Instant::now(),
        server_addr(),
        None,
        datagram.as_slice().into(),
      )?;
    }
    assert_eq!(
      client.connections[&server_addr()]
        .v12()
        .unwrap()
        .cache
        .pull_and_merge(&rules),
      before
    );
    Ok(())
  }

  /// The last-flight retransmission must be gated on this datagram carrying a handshake record,
  /// not on the persisted `handshake_rx` flag. Application data arriving after the handshake —
  /// even with `handshake_rx` left set — must be decrypted and answered with nothing, never with a
  /// spurious flight.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn application_data_does_not_retrigger_a_completed_client_even_with_a_stale_handshake_flag()
  -> Result<()> {
    let (mut client, mut server) = completed_client_and_server()?;

    // Simulate the leak finding 3 describes: a `handshake_rx` left set from an earlier datagram.
    client
      .connections
      .get_mut(&server_addr())
      .expect("the client holds the association")
      .handshake_rx = Some(());

    server.write(
      Instant::now(),
      client_addr(),
      b"post-handshake application data",
    )?;
    let events = transfer(&mut server, &mut client, server_addr())?;
    assert!(
            events.iter().any(|event| matches!(
                event,
                EndpointEvent::ApplicationData(data) if data.as_ref() == b"post-handshake application data"
            )),
            "the completed client still decrypts application data"
        );
    assert!(
      client.poll_transmit().is_none(),
      "application data must not make a completed client emit a handshake flight"
    );
    Ok(())
  }

  /// A peer's close_notify (RFC 5246 §7.2.1) ends the connection gracefully: data that arrived
  /// before it is still delivered, the close is reported as an event rather than an error, the
  /// matching close_notify reply is sent, and the connection is dropped (rtc#255).
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_peer_close_notify_is_answered_and_reported() -> Result<()> {
    use crate::content::ContentType;

    let (mut client, mut server) = completed_client_and_server()?;

    client.write(Instant::now(), server_addr(), b"before close")?;
    client.close(Instant::now())?;
    let events = transfer(&mut client, &mut server, client_addr())?;

    assert!(
      matches!(
          events.as_slice(),
          [EndpointEvent::ApplicationData(data), EndpointEvent::PeerClosed]
              if data.as_ref() == b"before close"
      ),
      "expected the data, then PeerClosed"
    );
    assert!(
      server.connections.is_empty(),
      "the closed connection is removed"
    );

    let reply = server
      .poll_transmit()
      .expect("the close_notify reply is sent");
    assert_eq!(
      ContentType::Alert as u8,
      reply.message[0],
      "the reply is an alert record"
    );
    assert!(server.poll_transmit().is_none());
    Ok(())
  }

  /// Once the handshake has completed, a genuine peer sends nothing but handshake records
  /// (repeating its final flight) in epoch 0, so any other plaintext record can only be forged
  /// or stale. None of them may close the connection, fail the read or provoke an alert:
  /// otherwise anyone able to spoof the peer's address could tear down an authenticated
  /// association with one unauthenticated datagram (RFC 6347 §4.1.2.7: invalid records are
  /// silently discarded).
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_plaintext_record_cannot_close_an_established_connection() -> Result<()> {
    use crate::alert::AlertDescription;
    use crate::alert::AlertLevel;

    let (mut client, mut server) = completed_client_and_server()?;

    let close_notify = [
      AlertLevel::Warning as u8,
      AlertDescription::CloseNotify as u8,
    ];
    let fatal = [
      AlertLevel::Fatal as u8,
      AlertDescription::HandshakeFailure as u8,
    ];
    let forgeries: [(&str, u8, &[u8]); 7] = [
      ("close_notify alert", 21, &close_notify),
      ("fatal alert", 21, &fatal),
      ("truncated alert", 21, &[AlertLevel::Fatal as u8]),
      ("application data", 23, b"forged"),
      ("change_cipher_spec", 20, &[0x01]),
      ("malformed change_cipher_spec", 20, &[0x02]),
      ("unknown content type", 99, b"forged"),
    ];
    for (sequence_number, (name, content_type, body)) in
      (1_000_000..).zip(forgeries)
    {
      let forged =
        plaintext_record_datagram(content_type, body, sequence_number);
      let events = server.read(Instant::now(), client_addr(), None, forged)?;
      assert!(
        events.is_empty(),
        "a forged {name} was reported as {} event(s)",
        events.len()
      );
      assert!(
        server.connections.contains_key(&client_addr()),
        "a forged {name} removed the connection"
      );
      assert!(
        server.poll_transmit().is_none(),
        "a forged {name} was answered"
      );
    }

    // and the connection still carries data both ways
    client.write(Instant::now(), server_addr(), b"still here")?;
    let events = transfer(&mut client, &mut server, client_addr())?;
    assert!(
      events.iter().any(|event| matches!(
          event,
          EndpointEvent::ApplicationData(data) if data.as_ref() == b"still here"
      )),
      "the connection stopped carrying data after a forged record"
    );
    server.write(Instant::now(), client_addr(), b"and back")?;
    let events = transfer(&mut server, &mut client, server_addr())?;
    assert!(
      events.iter().any(|event| matches!(
          event,
          EndpointEvent::ApplicationData(data) if data.as_ref() == b"and back"
      )),
      "the connection stopped carrying data back after a forged record"
    );
    Ok(())
  }

  /// Once a PSK handshake has completed, a record that fails to decrypt (which anyone spoofing
  /// the peer's address can send) must be silently discarded, not answered with a fatal alert
  /// (RFC 6347 §4.1.2.7).
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_record_that_fails_to_decrypt_cannot_close_an_established_psk_connection()
  -> Result<()> {
    use crate::content::ContentType;
    use crate::record_layer::record_layer_header::PROTOCOL_VERSION1_2;
    use crate::record_layer::record_layer_header::RecordLayerHeader;

    let (mut client, mut server) = completed_client_and_server_with(&[
      CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256,
    ])?;

    let body = [0x5a; 40];
    let mut forged = vec![];
    RecordLayerHeader {
      content_type: ContentType::ApplicationData,
      protocol_version: PROTOCOL_VERSION1_2,
      epoch: 1,
      sequence_number: 1_000_000,
      content_len: body.len() as u16,
    }
    .marshal(&mut forged)
    .expect("a record header marshals");
    forged.extend_from_slice(&body);

    let events = server.read(
      Instant::now(),
      client_addr(),
      None,
      BytesMut::from(&forged[..]),
    )?;
    assert!(events.is_empty());
    assert!(
      server.poll_transmit().is_none(),
      "a forged record was answered"
    );

    // the connection still carries data
    client.write(Instant::now(), server_addr(), b"still here")?;
    let events = transfer(&mut client, &mut server, client_addr())?;
    assert!(events.iter().any(|event| matches!(
        event,
        EndpointEvent::ApplicationData(data) if data.as_ref() == b"still here"
    )));
    Ok(())
  }

  /// The other half of that rule: during the handshake a PSK peer whose Finished fails to
  /// decrypt holds a different key for its identity, and is still told so with a fatal alert.
  #[cfg(feature = "crypto-ring")]
  #[test]
  fn a_psk_handshake_with_the_wrong_key_is_still_answered_with_an_alert()
  -> Result<()> {
    use crate::content::ContentType;

    let provider: Arc<dyn RTCCryptoProvider> =
      Arc::new(crypto::providers::RingProvider::new());
    let suites = [CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256];
    let client_config = Arc::new(
      ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_cipher_suites(suites.to_vec())
        .with_psk(Some(Arc::new(|_| Ok(vec![0x01, 0x02, 0x03]))))
        .with_psk_identity_hint(Some(b"rtc-dtls-test".to_vec()))
        .build(true, None)?,
    );
    let server_config = config(provider, false, &suites)?;
    let mut client = Endpoint::new(client_addr(), TransportProtocol::UDP, None);
    let mut server =
      Endpoint::new(server_addr(), TransportProtocol::UDP, Some(server_config));
    client.connect(Instant::now(), server_addr(), client_config, None)?;

    let mut rejected = None;
    for _ in 0..4 {
      if let Err(err) = transfer(&mut client, &mut server, client_addr()) {
        rejected = Some(err);
        break;
      }
      transfer(&mut server, &mut client, server_addr())?;
    }
    assert!(matches!(rejected, Some(Error::ErrAlertFatalOrClose)));
    let alert = server
      .poll_transmit()
      .expect("the server answers with an alert");
    assert_eq!(alert.message.first(), Some(&(ContentType::Alert as u8)));
    // RFC 6347 4.1.2.1: the alert for a record that fails authentication is
    // bad_record_mac(20), at fatal level (4.1.2.7).
    assert_eq!(&alert.message[13..], &[2, 20]);
    Ok(())
  }
}
