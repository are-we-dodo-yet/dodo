use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::hash::BuildHasher;
use std::hash::Hash;
use std::net::SocketAddr;
use std::ops::Index;
use std::ops::IndexMut;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::Bytes;
use log::debug;
use log::trace;
use log::warn;
use rustc_hash::FxBuildHasher;
use shared::EcnCodepoint;
use shared::TransportContext;
use shared::TransportMessage;
use shared::TransportProtocol;
use slab::Slab;
use thiserror::Error;

use crate::Payload;
use crate::association::Association;
use crate::chunk::ErrorCause;
use crate::chunk::OUT_OF_RESOURCE;
use crate::chunk::STALE_COOKIE_ERROR;
use crate::chunk::chunk_abort::ChunkAbort;
use crate::chunk::chunk_shutdown_complete::ChunkShutdownComplete;
use crate::chunk::chunk_type::CT_ABORT;
use crate::chunk::chunk_type::CT_COOKIE_ACK;
use crate::chunk::chunk_type::CT_COOKIE_ECHO;
use crate::chunk::chunk_type::CT_ERROR;
use crate::chunk::chunk_type::CT_INIT;
use crate::chunk::chunk_type::CT_SHUTDOWN_ACK;
use crate::chunk::chunk_type::CT_SHUTDOWN_COMPLETE;
use crate::config::ClientConfig;
use crate::config::EndpointConfig;
use crate::config::ServerConfig;
use crate::config::TransportConfig;
use crate::cookie::CookieSigner;
use crate::cookie::cookie_key_id;
use crate::packet::CommonHeader;
use crate::packet::Packet;
use crate::packet::PacketChunk;
use crate::packet::PacketChunks;
use crate::packet::PartialDecode;
use crate::shared::AssociationEvent;
use crate::shared::AssociationEventInner;
use crate::shared::AssociationId;
use crate::shared::EndpointEvent;
use crate::shared::EndpointEventInner;
use crate::util::AssociationIdGenerator;

/// Inline-1 map spilling to a boxed `HashMap` on the second distinct entry.
///
/// WebRTC runs a single SCTP association per DTLS transport, so keeping 1 entry inline avoids
/// three heap-allocated hash tables per peer connection while preserving full `HashMap`
/// (SipHash for peer-controlled keys) behavior whenever more than one association is present.
#[allow(clippy::box_collection)]
#[derive(Default)]
enum SmallMap<K, V, S = std::collections::hash_map::RandomState> {
  #[default]
  Empty,
  One(K, V),
  Many(Box<HashMap<K, V, S>>),
}

impl<K: fmt::Debug, V: fmt::Debug, S> fmt::Debug for SmallMap<K, V, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.debug_map().finish(),
      Self::One(k, v) => f.debug_map().entry(k, v).finish(),
      Self::Many(m) => fmt::Debug::fmt(m, f),
    }
  }
}

impl<K: Eq + Hash, V, S: BuildHasher + Default> SmallMap<K, V, S> {
  #[inline]
  fn get(&self, key: &K) -> Option<&V> {
    match self {
      Self::Empty => None,
      Self::One(k, v) => (k == key).then_some(v),
      Self::Many(m) => m.get(key),
    }
  }

  #[inline]
  fn contains_key(&self, key: &K) -> bool {
    self.get(key).is_some()
  }

  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::One(_, _) => 1,
      Self::Many(m) => m.len(),
    }
  }

  fn insert(&mut self, key: K, value: V) -> Option<V> {
    match std::mem::replace(self, Self::Empty) {
      Self::Empty => {
        *self = Self::One(key, value);
        None
      }
      Self::One(k, v) => {
        if k == key {
          *self = Self::One(k, value);
          Some(v)
        } else {
          let mut map = HashMap::with_capacity_and_hasher(4, S::default());
          map.insert(k, v);
          map.insert(key, value);
          *self = Self::Many(Box::new(map));
          None
        }
      }
      Self::Many(mut map) => {
        let prev = map.insert(key, value);
        *self = Self::Many(map);
        prev
      }
    }
  }

  fn remove(&mut self, key: &K) -> Option<V> {
    match std::mem::replace(self, Self::Empty) {
      Self::Empty => None,
      Self::One(k, v) => {
        if &k == key {
          Some(v)
        } else {
          *self = Self::One(k, v);
          None
        }
      }
      Self::Many(mut map) => {
        let prev = map.remove(key);
        if map.is_empty() {
          *self = Self::Empty;
        } else {
          *self = Self::Many(map);
        }
        prev
      }
    }
  }

  fn for_each_value(&self, mut f: impl FnMut(&V)) {
    match self {
      Self::Empty => {}
      Self::One(_, v) => f(v),
      Self::Many(m) => {
        for v in m.values() {
          f(v);
        }
      }
    }
  }

  fn for_each_value_mut(&mut self, mut f: impl FnMut(&mut V)) {
    match self {
      Self::Empty => {}
      Self::One(_, v) => f(v),
      Self::Many(m) => {
        for v in m.values_mut() {
          f(v);
        }
      }
    }
  }
}

/// The main entry point to the library
///
/// This object performs no I/O whatsoever. Instead, it generates a stream of packets to send via
/// `poll_transmit`, and consumes incoming packets and association-generated events via `handle` and
/// `handle_event`.
pub struct Endpoint {
  local_addr: SocketAddr,
  transport_protocol: TransportProtocol,
  /// Identifies associations based on the INIT Dst AID the peer utilized
  ///
  /// Uses a standard `HashMap` on overflow to protect against hash collision attacks:
  /// keys are remote-chosen initiate-tags.
  association_ids_init: SmallMap<AssociationId, AssociationHandle>,
  /// Identifies associations based on locally created CIDs
  ///
  /// Uses a cheaper hash function on overflow since keys are locally created
  association_ids: SmallMap<AssociationId, AssociationHandle, FxBuildHasher>,
  /// Identifies associations by the peer's address and the two SCTP ports, which is what an
  /// association is between (RFC 9260 1.3). An INIT with an Initiate Tag not seen before
  /// finds the association it is for here.
  ///
  /// A standard `HashMap` on overflow: the keys are the peer's.
  association_peers: SmallMap<PeerKey, AssociationHandle>,

  associations: Slab<AssociationMeta>,
  /// Associations that have not ended: what `concurrent_associations` bounds. An ended
  /// association may keep its entry in `associations` until its owner reports it drained.
  live: usize,
  local_cid_generator: Box<dyn AssociationIdGenerator>,
  endpoint_config: Arc<EndpointConfig>,
  server_config: Option<Arc<ServerConfig>>,
  /// Whether incoming associations should be unconditionally rejected by a server
  ///
  /// Equivalent to a `ServerConfig.accept_buffer` of `0`, but can be changed after the endpoint is constructed.
  reject_new_associations: bool,
  /// Answers to packets that belong to no association (RFC 9260 8.4), for `poll_transmit`.
  transmits: VecDeque<TransportMessage<Payload>>,
  /// The keys State Cookies are authenticated with, the current one first, when the server
  /// configuration gives a crypto provider (`ServerConfig::cookie_authentication`).
  cookie_signers: Vec<Arc<CookieSigner>>,
  /// The zero of the cookies' timestamps: the first time the endpoint was given.
  cookie_epoch: Option<Instant>,
}

/// How long a State Cookie key is used before another replaces it (RFC 9260 5.1.3: "it
/// SHOULD be changed reasonably frequently"). The key before the current one is kept, so a
/// cookie made just before the change is still good for its lifetime.
const COOKIE_KEY_LIFETIME: std::time::Duration =
  std::time::Duration::from_secs(3600);

/// Answers to out-of-the-blue packets kept until the owner collects them. An answer past
/// this many is not made: the endpoint must not be a store for whoever sends it packets.
const MAX_QUEUED_OOTB_RESPONSES: usize = 16;

impl fmt::Debug for Endpoint {
  fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt
      .debug_struct("Endpoint<T>")
      .field("association_ids_initial", &self.association_ids_init)
      .field("association_ids", &self.association_ids)
      .field("associations", &self.associations)
      .field("config", &self.endpoint_config)
      .field("server_config", &self.server_config)
      .field("reject_new_associations", &self.reject_new_associations)
      .finish()
  }
}

impl Endpoint {
  /// Create a new endpoint
  ///
  /// Returns `Err` if the configuration is invalid.
  pub fn new(
    local_addr: SocketAddr,
    transport_protocol: TransportProtocol,
    endpoint_config: Arc<EndpointConfig>,
    server_config: Option<Arc<ServerConfig>>,
  ) -> Self {
    Self {
      local_addr,
      transport_protocol,
      association_ids_init: SmallMap::default(),
      association_ids: SmallMap::default(),
      association_peers: SmallMap::default(),
      associations: Slab::new(),
      live: 0,
      local_cid_generator: (endpoint_config.aid_generator_factory.as_ref())(),
      reject_new_associations: false,
      transmits: VecDeque::new(),
      cookie_signers: vec![],
      cookie_epoch: None,
      endpoint_config,
      server_config,
    }
  }

  /// How many associations the endpoint holds, ended ones not yet drained included.
  #[cfg(test)]
  pub(crate) fn association_count(&self) -> usize {
    self.associations.len()
  }

  /// Replace the server configuration, affecting new incoming associations only
  pub fn set_server_config(
    &mut self,
    server_config: Option<Arc<ServerConfig>>,
  ) {
    self.server_config = server_config;
  }

  /// Process `EndpointEvent`s emitted from related `Association`s
  pub fn handle_event(&mut self, ch: AssociationHandle, event: EndpointEvent) {
    match event.0 {
      EndpointEventInner::Drained => {
        // A handle the endpoint does not hold (reported twice, or never its own) is
        // ignored: removing a vacant entry panics.
        self.release(ch);
        self.associations.try_remove(ch.0);
      }
      EndpointEventInner::Retagged {
        old_local,
        new_local,
        old_peer,
        new_peer,
      } => {
        let Some(meta) = self.associations.get_mut(ch.0) else {
          return;
        };
        if meta.released {
          return;
        }
        meta.loc_cids.for_each_value_mut(|cid| {
          if *cid == old_local {
            *cid = new_local;
          }
        });
        if self.association_ids.get(&old_local) == Some(&ch) {
          self.association_ids.remove(&old_local);
        }
        self.association_ids.insert(new_local, ch);
        if meta.init_cid == old_peer {
          if self.association_ids_init.get(&old_peer) == Some(&ch) {
            self.association_ids_init.remove(&old_peer);
          }
          meta.init_cid = new_peer;
          self.association_ids_init.insert(new_peer, ch);
        }
      }
    }
  }

  /// Stops routing to an association and frees its place under `concurrent_associations`.
  /// Its entry stays, so the handle is not given to another association while the owner
  /// may still report this one drained.
  fn release(&mut self, ch: AssociationHandle) {
    let Some(meta) = self.associations.get_mut(ch.0) else {
      return;
    };
    if meta.released {
      return;
    }
    meta.released = true;
    self.live = self.live.saturating_sub(1);
    // Only the accepting side registers its peer's Initiate Tag, and another
    // association may have registered the same tag since: remove only our own.
    if self.association_ids_init.get(&meta.init_cid) == Some(&ch) {
      self.association_ids_init.remove(&meta.init_cid);
    }
    if self.association_peers.get(&meta.peer) == Some(&ch) {
      self.association_peers.remove(&meta.peer);
    }
    meta.loc_cids.for_each_value(|cid| {
      self.association_ids.remove(cid);
    });
  }

  /// Whether the association behind `ch` has ended (RFC 9260 9.1: it is then removed from
  /// the record). Releases it if so.
  fn release_if_ended(&mut self, ch: AssociationHandle) -> bool {
    let ended = self
      .associations
      .get(ch.0)
      .is_none_or(|meta| meta.ended.load(Ordering::Relaxed));
    if ended {
      self.release(ch);
    }
    ended
  }

  /// Releases every association that has ended. Linear in the associations held, so it runs
  /// only when the endpoint would otherwise refuse a new one.
  fn release_ended(&mut self) {
    let ended: Vec<AssociationHandle> = self
      .associations
      .iter()
      .filter(|(_, meta)| !meta.released && meta.ended.load(Ordering::Relaxed))
      .map(|(id, _)| AssociationHandle(id))
      .collect();
    for ch in ended {
      self.release(ch);
    }
  }

  /// The association an INIT without a known Initiate Tag is for: the one between the same
  /// peer address and ports. An endpoint that holds a single association and can take no
  /// other (SCTP over one DTLS transport, RFC 8261) takes any INIT between the same ports as
  /// its peer's: the address is the DTLS transport's affair and may have changed under it.
  fn association_for_peer(
    &self,
    remote: SocketAddr,
    ports: (u16, u16),
  ) -> Option<AssociationHandle> {
    if let Some(ch) = self.association_peers.get(&(remote, ports.0, ports.1)) {
      return Some(*ch);
    }
    let single = self
      .server_config
      .as_ref()
      .is_some_and(|config| config.concurrent_associations == 1);
    if single && self.live == 1 {
      return self
        .associations
        .iter()
        .find(|(_, meta)| !meta.released && (meta.peer.1, meta.peer.2) == ports)
        .map(|(id, _)| AssociationHandle(id));
    }
    None
  }

  /// Process an incoming UDP datagram
  pub fn handle(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: Bytes,
  ) -> Option<(AssociationHandle, DatagramEvent)> {
    let partial_decode = match PartialDecode::unmarshal(&data) {
      Ok(x) => x,
      Err(err) => {
        trace!("malformed header: {}", err);
        return None;
      }
    };

    //
    // Handle packet on existing association, if any
    //
    let dst_cid = partial_decode.common_header.verification_tag;
    let known_ch = if dst_cid > 0 {
      // A packet whose tag is not an association's own still belongs to the association
      // between its addresses and ports (RFC 9260 8.5): that association discards it,
      // or takes it under one of the exceptions of 8.5.1 (an ABORT or SHUTDOWN COMPLETE
      // that reflects the peer's tag). It is not an out-of-the-blue packet.
      let ports = (
        partial_decode.common_header.source_port,
        partial_decode.common_header.destination_port,
      );
      self
        .association_ids
        .get(&dst_cid)
        .cloned()
        .or_else(|| self.association_for_peer(remote, ports))
    } else {
      // INIT packets arrive with verification_tag=0 (per RFC 4960 §8.5.1).
      // Full DoS hardening would require per-source-address rate limiting or
      // stateless cookie exchange (RFC 4960 §5.1.3); the global
      // server_config.concurrent_associations limit enforced during
      // first-packet handling provides coarse-grained protection in the
      // meantime.
      //
      // An INIT the peer sends again (its INIT ACK was lost, RFC 9260 5.1 C) carries the
      // Initiate Tag of the first one, and belongs to the association that INIT started:
      // that association answers it with the same INIT ACK. Treated as the first packet
      // of another association instead, it is refused by an endpoint that holds one
      // association at a time, and the handshake can never complete.
      //
      // An INIT with another Initiate Tag from a peer this endpoint has an association
      // with belongs to that association too (RFC 9260 5.2.1, 5.2.2: the association
      // answers an unexpected INIT). A peer that starts over before its COOKIE ECHO
      // would otherwise be refused for as long as the half-open association lasts.
      if partial_decode.first_chunk_type == CT_INIT {
        let ports = (
          partial_decode.common_header.source_port,
          partial_decode.common_header.destination_port,
        );
        partial_decode
          .initiate_tag
          .and_then(|initiate_tag| self.association_ids_init.get(&initiate_tag))
          .copied()
          .or_else(|| self.association_for_peer(remote, ports))
      } else {
        None
      }
    };
    // An association that has ended takes no more packets (RFC 9260 9.1).
    let known_ch = known_ch.filter(|ch| !self.release_if_ended(*ch));

    if let Some(ch) = known_ch {
      return Some((
        ch,
        DatagramEvent::AssociationEvent(AssociationEvent(
          AssociationEventInner::Datagram(TransportMessage {
            now,
            transport: TransportContext {
              local_addr: self.local_addr,
              peer_addr: remote,
              ecn,
              transport_protocol: self.transport_protocol,
            },
            message: Payload::PartialDecode(partial_decode),
          }),
        )),
      ));
    }

    // RFC 9653 5.2, 5.3: a packet for no association has a correct CRC32c (an INIT
    // always has), so one with a checksum of zero is dropped unless zero is its CRC32c.
    // Section 5.3 lets an endpoint process an out-of-the-blue packet with a zero
    // checksum, "faster SCTP association failure detection": one that announces the
    // DTLS method (it runs under DTLS, which authenticates every packet, section 6)
    // does, so that a peer that still sends to an association that ended here (a
    // handshake that ran out of retransmissions while the peer, whose COOKIE ACK was
    // lost, took the association for established) is told with an ABORT, instead of
    // sending its DATA and HEARTBEATs into the void until its own limits run out. An
    // INIT or a COOKIE ECHO always has its CRC32c (5.2 1.a, 2), so neither is taken.
    if !partial_decode.checksum_ok(false) {
      let announces_zero_checksum = self
        .server_config
        .as_ref()
        .is_some_and(|config| config.transport.zero_checksum());
      if announces_zero_checksum
        && partial_decode.first_chunk_type != CT_INIT
        && partial_decode.first_chunk_type != CT_COOKIE_ECHO
        && partial_decode.checksum_ok(true)
      {
        self.handle_out_of_the_blue(now, remote, &partial_decode);
        return None;
      }
      trace!(
        "discarding a packet with a zero checksum that belongs to no association"
      );
      return None;
    }

    // RFC 9260 5.1, 5.1.3: with authenticated State Cookies the accepting side keeps
    // nothing between the INIT and the COOKIE ECHO.
    if let Some(signer) = self.cookie_signer(now) {
      if partial_decode.first_chunk_type == CT_INIT && dst_cid == 0 {
        self.answer_init_without_state(
          now,
          remote,
          ecn,
          partial_decode,
          signer,
        );
        return None;
      }
      if partial_decode.first_chunk_type == CT_COOKIE_ECHO {
        return self
          .accept_cookie_echo(now, remote, ecn, partial_decode)
          .map(|(ch, a)| (ch, DatagramEvent::NewAssociation(a)));
      }
    }

    //
    // Potentially create a new association
    //
    if partial_decode.first_chunk_type == CT_INIT && dst_cid == 0 {
      let common_header = CommonHeader {
        source_port: partial_decode.common_header.source_port,
        destination_port: partial_decode.common_header.destination_port,
        verification_tag: 0,
      };
      let initiate_tag = partial_decode.initiate_tag;
      let accepted = self.handle_first_packet(now, remote, ecn, partial_decode);
      if accepted.is_none()
        && let Some(tag) = initiate_tag.filter(|tag| *tag != 0)
      {
        // RFC 9260 5.1, 8.4 3): an INIT that cannot be accepted is answered with an
        // ABORT sent to its Initiate Tag, T bit clear.
        self.respond(
          now,
          remote,
          &common_header,
          tag,
          PacketChunk::Abort(ChunkAbort {
            error_causes: vec![ErrorCause {
              code: OUT_OF_RESOURCE,
              ..Default::default()
            }],
            tag_reflected: false,
          }),
        );
      }
      return accepted.map(|(ch, a)| (ch, DatagramEvent::NewAssociation(a)));
    }

    self.handle_out_of_the_blue(now, remote, &partial_decode);
    None
  }

  /// The signer of State Cookies, when the server configuration asks for authenticated
  /// cookies: the current key, replaced when it has been in use for its lifetime.
  fn cookie_signer(&mut self, now: Instant) -> Option<Arc<CookieSigner>> {
    let provider = self.server_config.as_ref()?.cookie_provider.clone()?;
    let epoch = *self.cookie_epoch.get_or_insert(now);
    let expired = self.cookie_signers.first().is_none_or(|s| {
      now.saturating_duration_since(s.since) >= COOKIE_KEY_LIFETIME
    });
    if expired {
      let key_id = self
        .cookie_signers
        .first()
        .map_or(0, |s| s.key_id().wrapping_add(1));
      let signer = Arc::new(CookieSigner::new(provider, key_id, epoch, now)?);
      self.cookie_signers.insert(0, signer);
      self.cookie_signers.truncate(2);
    }
    self.cookie_signers.first().cloned()
  }

  /// Whether the endpoint has room for one more association.
  fn has_room(&mut self) -> bool {
    let Some(limit) = self
      .server_config
      .as_ref()
      .map(|config| config.concurrent_associations as usize)
    else {
      return false;
    };
    if self.live >= limit {
      // An association that ended has given its place back.
      self.release_ended();
    }
    self.live < limit && !self.reject_new_associations && !self.is_full()
  }

  /// RFC 9260 5.1 B: an INIT is answered with an INIT ACK whose State Cookie holds all the
  /// association will be made from, and nothing is kept. The answer is worked out by an
  /// association that lives for this call only.
  fn answer_init_without_state(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    partial_decode: PartialDecode,
    signer: Arc<CookieSigner>,
  ) {
    let Some(initiate_tag) = partial_decode.initiate_tag else {
      return;
    };
    let received = CommonHeader {
      source_port: partial_decode.common_header.source_port,
      destination_port: partial_decode.common_header.destination_port,
      verification_tag: 0,
    };
    if !self.has_room() {
      // RFC 9260 5.1, 8.4 3): an INIT that cannot be accepted is answered with an
      // ABORT sent to its Initiate Tag.
      if initiate_tag != 0 {
        self.respond(
          now,
          remote,
          &received,
          initiate_tag,
          PacketChunk::Abort(ChunkAbort {
            error_causes: vec![ErrorCause {
              code: OUT_OF_RESOURCE,
              ..Default::default()
            }],
            tag_reflected: false,
          }),
        );
      }
      return;
    }
    let Some(server_config) = self.server_config.clone() else {
      return;
    };
    let local_aid = self.new_aid();
    let mut association = Association::new(
      Some(server_config.clone()),
      server_config.transport.clone(),
      self.endpoint_config.get_max_payload_size(),
      local_aid,
      remote,
      self.local_addr,
      self.transport_protocol,
      now,
      self.endpoint_config.random.clone(),
    );
    association.set_cookie_signer(signer);
    association.handle_event(AssociationEvent(
      AssociationEventInner::Datagram(TransportMessage {
        now,
        transport: TransportContext {
          local_addr: self.local_addr,
          peer_addr: remote,
          ecn,
          transport_protocol: self.transport_protocol,
        },
        message: Payload::PartialDecode(partial_decode),
      }),
    ));
    // The INIT ACK, or the ABORT that refuses the INIT.
    while let Some(transmit) = association.poll_transmit(now) {
      if self.transmits.len() >= MAX_QUEUED_OOTB_RESPONSES {
        trace!("too many answers queued; not answering an INIT");
        break;
      }
      self.transmits.push_back(TransportMessage {
        now,
        transport: TransportContext {
          local_addr: self.local_addr,
          peer_addr: remote,
          ecn: None,
          transport_protocol: self.transport_protocol,
        },
        message: transmit.message,
      });
    }
  }

  /// RFC 9260 5.1.5: a COOKIE ECHO for an association this endpoint does not hold. The
  /// cookie's MAC is verified with the key it names, then its age; a good cookie makes the
  /// association, which then takes the packet (and answers COOKIE ACK).
  fn accept_cookie_echo(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    partial_decode: PartialDecode,
  ) -> Option<(AssociationHandle, Association)> {
    let header = &partial_decode.common_header;
    let received = CommonHeader {
      source_port: header.source_port,
      destination_port: header.destination_port,
      verification_tag: header.verification_tag,
    };
    let cookie = partial_decode
      .chunk_headers()
      .into_iter()
      .find(|(typ, _)| *typ == CT_COOKIE_ECHO)
      .map(|(_, value)| value)?;
    // 1), 2): a cookie whose key is gone, or whose MAC does not verify, is discarded
    // silently.
    let key_id = cookie_key_id(&cookie)?;
    let signer = self
      .cookie_signers
      .iter()
      .find(|s| s.key_id() == key_id)
      .cloned()?;
    let fields = signer.open(&cookie)?;
    // 3): the tag and the ports of the packet are those the cookie was made for.
    if fields.my_tag != received.verification_tag
      || fields.destination_port != received.source_port
      || fields.source_port != received.destination_port
    {
      return None;
    }
    let server_config = self.server_config.clone()?;
    // 4): past its lifetime the cookie is refused with an ERROR "Stale Cookie", which
    // says by how many microseconds.
    let age = signer.age(&fields, now);
    let life = server_config.transport.valid_cookie_life();
    if age > life {
      let staleness =
        u32::try_from((age - life).as_micros()).unwrap_or(u32::MAX);
      self.respond(
        now,
        remote,
        &received,
        fields.peer_tag,
        PacketChunk::Error(crate::chunk::chunk_error::ChunkError {
          error_causes: vec![ErrorCause {
            code: STALE_COOKIE_ERROR,
            raw: Bytes::copy_from_slice(&staleness.to_be_bytes()),
          }],
        }),
      );
      return None;
    }
    if self.association_ids.contains_key(&fields.my_tag) {
      return None;
    }
    if !self.has_room() {
      self.respond(
        now,
        remote,
        &received,
        fields.peer_tag,
        PacketChunk::Abort(ChunkAbort {
          error_causes: vec![ErrorCause {
            code: OUT_OF_RESOURCE,
            ..Default::default()
          }],
          tag_reflected: false,
        }),
      );
      return None;
    }

    // 5): the association is made from what the cookie says.
    let (ch, mut association) = self.add_association(
      fields.peer_tag,
      fields.my_tag,
      remote,
      (received.source_port, received.destination_port),
      now,
      Some(server_config.clone()),
      server_config.transport.clone(),
    );
    self.association_ids_init.insert(fields.peer_tag, ch);
    association.restore_from_cookie(&fields, cookie, signer, now);
    association.handle_event(AssociationEvent(
      AssociationEventInner::Datagram(TransportMessage {
        now,
        transport: TransportContext {
          local_addr: self.local_addr,
          peer_addr: remote,
          ecn,
          transport_protocol: self.transport_protocol,
        },
        message: Payload::PartialDecode(partial_decode),
      }),
    ));
    Some((ch, association))
  }

  /// RFC 9260 8.4: a packet that belongs to no association of this endpoint.
  ///
  /// Nothing is answered to a packet with an ABORT, a SHUTDOWN COMPLETE, a COOKIE ACK or a
  /// "Stale Cookie" ERROR, nor to one with Verification Tag 0 (8.5.1 A: only a lone INIT
  /// has that) or an INIT with another tag. A COOKIE ECHO is for an association made by
  /// its INIT, which this endpoint no longer has: its cookie cannot be good. A SHUTDOWN
  /// ACK is answered with SHUTDOWN COMPLETE and anything else with ABORT, each with the
  /// packet's own tag and the T bit set.
  fn handle_out_of_the_blue(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    partial_decode: &PartialDecode,
  ) {
    let header = &partial_decode.common_header;
    if header.verification_tag == 0
      || header.source_port == 0
      || header.destination_port == 0
    {
      return;
    }
    let chunks = partial_decode.chunk_headers();
    let has = |typ: crate::chunk::chunk_type::ChunkType| {
      chunks.iter().any(|(t, _)| *t == typ)
    };
    let stale_cookie = chunks.iter().any(|(typ, value)| {
      *typ == CT_ERROR
        && crate::chunk::chunk_error::ChunkError::causes(value)
          .contains(&STALE_COOKIE_ERROR)
    });
    if has(CT_ABORT) || has(CT_INIT) {
      return;
    }
    if partial_decode.first_chunk_type == CT_COOKIE_ECHO {
      return;
    }
    let response = if has(CT_SHUTDOWN_ACK) {
      PacketChunk::ShutdownComplete(ChunkShutdownComplete {
        tag_reflected: true,
      })
    } else if has(CT_SHUTDOWN_COMPLETE) || has(CT_COOKIE_ACK) || stale_cookie {
      return;
    } else {
      PacketChunk::Abort(ChunkAbort {
        error_causes: vec![],
        tag_reflected: true,
      })
    };
    let tag = header.verification_tag;
    self.respond(now, remote, header, tag, response);
  }

  /// Queues `chunk`, alone in a packet with Verification Tag `tag`, as the answer to the
  /// packet with header `received`.
  fn respond(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    received: &CommonHeader,
    tag: u32,
    chunk: PacketChunk,
  ) {
    if self.transmits.len() >= MAX_QUEUED_OOTB_RESPONSES {
      trace!(
        "too many answers to out-of-the-blue packets queued; not answering"
      );
      return;
    }
    let packet = Packet {
      common_header: CommonHeader {
        source_port: received.destination_port,
        destination_port: received.source_port,
        verification_tag: tag,
      },
      chunks: PacketChunks::single(chunk),
    };
    let Ok(raw) = packet.marshal() else {
      return;
    };
    self.transmits.push_back(TransportMessage {
      now,
      transport: TransportContext {
        local_addr: self.local_addr,
        peer_addr: remote,
        ecn: None,
        transport_protocol: self.transport_protocol,
      },
      message: Payload::RawEncode(vec![raw]),
    });
  }

  /// Returns a packet the endpoint itself has to send: the answer to a packet that belongs
  /// to none of its associations (RFC 9260 section 8.4: an ABORT or a SHUTDOWN COMPLETE
  /// that reflects the packet's Verification Tag, or the ABORT that refuses an INIT).
  ///
  /// To be polled after [`handle`](Self::handle). An owner that never polls it sends no such
  /// answers, which costs a peer that kept an association this side has lost nothing but
  /// time: its retransmissions run out instead of being cut short.
  #[must_use]
  pub fn poll_transmit(&mut self) -> Option<TransportMessage<Payload>> {
    self.transmits.pop_front()
  }

  /// Initiate an Association
  pub fn connect(
    &mut self,
    now: Instant,
    config: ClientConfig,
    remote: SocketAddr,
  ) -> Result<(AssociationHandle, Association), ConnectError> {
    if self.is_full() {
      return Err(ConnectError::TooManyAssociations);
    }
    if remote.port() == 0 {
      return Err(ConnectError::InvalidRemoteAddress(remote));
    }
    // RFC 9260 3.1: "The Source Port Number 0 MUST NOT be used" and "The Destination Port
    // Number 0 MUST NOT be used". Every packet of the association would carry these two.
    if config.transport.sctp_port() == 0
      || config.transport.remote_sctp_port() == 0
    {
      return Err(ConnectError::ZeroSctpPort);
    }

    let remote_aid = self.endpoint_config.random.nonzero_u32();
    let local_aid = self.new_aid();

    let ports = (
      config.transport.remote_sctp_port(),
      config.transport.sctp_port(),
    );
    let (ch, conn) = self.add_association(
      remote_aid,
      local_aid,
      remote,
      ports,
      now,
      None,
      config.transport,
    );
    Ok((ch, conn))
  }

  fn new_aid(&mut self) -> AssociationId {
    loop {
      let aid = self.local_cid_generator.generate_aid();
      if !self.association_ids.contains_key(&aid) {
        break aid;
      }
    }
  }

  fn handle_first_packet(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    partial_decode: PartialDecode,
  ) -> Option<(AssociationHandle, Association)> {
    if partial_decode.first_chunk_type != CT_INIT
      || (partial_decode.first_chunk_type == CT_INIT
        && partial_decode.initiate_tag.is_none())
    {
      debug!("refusing first packet with Non-INIT or empty initial_tag INIT");
      return None;
    }

    let server_config = if let Some(server_config) = self.server_config.as_ref()
    {
      server_config
    } else {
      warn!("refusing first packet due to empty server_config");
      return None;
    };

    let limit = server_config.concurrent_associations as usize;
    if self.live >= limit {
      // An association that ended has given its place back.
      self.release_ended();
    }
    let server_config = self.server_config.as_ref()?;
    if self.live >= limit || self.reject_new_associations || self.is_full() {
      debug!("refusing association");
      //TODO: self.initial_close();
      return None;
    }

    let server_config = server_config.clone();
    let transport_config = server_config.transport.clone();

    // The guard above (line ~214) already rejects packets with initiate_tag==None,
    // but use `?`-style early return here so the safety invariant is compiler-verified.
    let Some(initiate_tag) = partial_decode.initiate_tag.as_ref() else {
      debug!(
        "refusing INIT with empty initiate_tag (should have been caught above)"
      );
      return None;
    };
    let remote_aid = *initiate_tag;
    let local_aid = self.new_aid();

    let ports = (
      partial_decode.common_header.source_port,
      partial_decode.common_header.destination_port,
    );
    let (ch, mut conn) = self.add_association(
      remote_aid,
      local_aid,
      remote,
      ports,
      now,
      Some(server_config),
      transport_config,
    );
    // Where a retransmission of this INIT is routed (see `handle`).
    self.association_ids_init.insert(remote_aid, ch);

    conn.handle_event(AssociationEvent(AssociationEventInner::Datagram(
      TransportMessage {
        now,
        transport: TransportContext {
          local_addr: self.local_addr,
          peer_addr: remote,
          ecn,
          transport_protocol: self.transport_protocol,
        },
        message: Payload::PartialDecode(partial_decode),
      },
    )));

    Some((ch, conn))
  }

  #[allow(clippy::too_many_arguments)]
  fn add_association(
    &mut self,
    remote_aid: AssociationId,
    local_aid: AssociationId,
    remote_addr: SocketAddr,
    ports: (u16, u16),
    now: Instant,
    server_config: Option<Arc<ServerConfig>>,
    transport_config: Arc<TransportConfig>,
  ) -> (AssociationHandle, Association) {
    let conn = Association::new(
      server_config,
      transport_config,
      self.endpoint_config.get_max_payload_size(),
      local_aid,
      remote_addr,
      self.local_addr,
      self.transport_protocol,
      now,
      self.endpoint_config.random.clone(),
    );

    let peer = (remote_addr, ports.0, ports.1);
    if self.associations.capacity() == 0 {
      self.associations.reserve_exact(1);
    }
    let id = self.associations.insert(AssociationMeta {
      init_cid: remote_aid,
      cids_issued: 0,
      loc_cids: SmallMap::One(0, local_aid),
      initial_remote: remote_addr,
      peer,
      ended: conn.ended_flag(),
      released: false,
    });
    self.live += 1;

    let ch = AssociationHandle(id);
    self.association_ids.insert(local_aid, ch);
    self.association_peers.insert(peer, ch);

    (ch, conn)
  }

  /// Unconditionally reject future incoming associations
  pub fn reject_new_associations(&mut self) {
    self.reject_new_associations = true;
  }

  /// Access the configuration used by this endpoint
  pub fn endpoint_config(&self) -> &EndpointConfig {
    &self.endpoint_config
  }

  /// Whether we've used up 3/4 of the available AID space
  fn is_full(&self) -> bool {
    (((u32::MAX >> 1) + (u32::MAX >> 2)) as usize) < self.association_ids.len()
  }

  /// How many associations the endpoint routes to: the ones that have not ended.
  #[cfg(test)]
  pub(crate) fn live_associations(&self) -> usize {
    self.live
  }
}

#[derive(Debug)]
pub(crate) struct AssociationMeta {
  init_cid: AssociationId,
  /// Number of local association IDs.
  cids_issued: u64,
  loc_cids: SmallMap<u64, AssociationId>,
  /// Remote address the association began with
  ///
  /// Only needed to support associations with zero-length AIDs, which cannot migrate, so we don't
  /// bother keeping it up to date.
  initial_remote: SocketAddr,
  /// The peer's address, its SCTP port and this side's.
  peer: PeerKey,
  /// Set by the association when it ends.
  ended: Arc<AtomicBool>,
  /// No longer routed to nor counted; the entry only keeps the handle from being reused.
  released: bool,
}

/// The peer's address, the peer's SCTP port, this side's SCTP port.
type PeerKey = (SocketAddr, u16, u16);

/// Internal identifier for an `Association` currently associated with an endpoint
#[derive(Default, Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct AssociationHandle(pub usize);

impl From<AssociationHandle> for usize {
  fn from(x: AssociationHandle) -> usize {
    x.0
  }
}

impl Index<AssociationHandle> for Slab<AssociationMeta> {
  type Output = AssociationMeta;
  fn index(&self, ch: AssociationHandle) -> &AssociationMeta {
    &self[ch.0]
  }
}

impl IndexMut<AssociationHandle> for Slab<AssociationMeta> {
  fn index_mut(&mut self, ch: AssociationHandle) -> &mut AssociationMeta {
    &mut self[ch.0]
  }
}

/// Event resulting from processing a single datagram
#[allow(clippy::large_enum_variant)] // Not passed around extensively
#[non_exhaustive]
pub enum DatagramEvent {
  /// The datagram is redirected to its `Association`
  AssociationEvent(AssociationEvent),
  /// The datagram has resulted in starting a new `Association`
  NewAssociation(Association),
}

/// Errors in the parameters being used to create a new association
///
/// These arise before any I/O has been performed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectError {
  /// The endpoint can no longer create new associations
  ///
  /// Indicates that a necessary component of the endpoint has been dropped or otherwise disabled.
  #[error("endpoint stopping")]
  EndpointStopping,
  /// The number of active associations on the local endpoint is at the limit
  ///
  /// Try using longer association IDs.
  #[error("too many associations")]
  TooManyAssociations,
  /// The domain name supplied was malformed
  #[error("invalid DNS name: {0}")]
  InvalidDnsName(String),
  /// The remote [`SocketAddr`] supplied was malformed
  ///
  /// Examples include attempting to connect to port 0, or using an inappropriate address family.
  #[error("invalid remote address: {0}")]
  InvalidRemoteAddress(SocketAddr),
  /// No default client configuration was set up
  ///
  /// Use `Endpoint::connect_with` to specify a client configuration.
  #[error("no default client config")]
  NoDefaultClientConfig,
  /// The transport configuration names port 0 as this endpoint's SCTP port
  /// ([`with_sctp_port`](crate::TransportConfig::with_sctp_port)) or the peer's
  /// ([`with_remote_sctp_port`](crate::TransportConfig::with_remote_sctp_port)): RFC 9260
  /// section 3.1, port 0 MUST NOT be used as a source or destination port.
  #[error("SCTP port 0 must not be used (RFC 9260 section 3.1)")]
  ZeroSctpPort,
}
