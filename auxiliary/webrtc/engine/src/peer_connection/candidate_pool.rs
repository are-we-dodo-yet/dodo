//! The ICE candidate pool (`iceCandidatePoolSize`; RFC 9429 sections 3.5.4, 4.1.1, 4.1.18 and
//! 5.11; W3C webrtc-pc 4.2.1 and 4.4.1.5 "set the configuration").
//!
//! With a non-zero pool size the engine pre-gathers before the first local description what it
//! gathers itself, for the connection's first ICE component (its first transport, the one the
//! first m= section of the first description, and with BUNDLE every section, takes):
//!
//! - the TURN allocations of the configuration's `turn:` / `turns:` servers, which without a
//!   pool wait for a local description (`start_turn_links`);
//! - the server-reflexive candidates of its STUN servers, which without a pool wait for a local
//!   description too ([`RTCPeerConnection::engine_gathering_allowed`]); their bindings are kept
//!   alive as every server-reflexive binding is until ICE completes (`srflx`,
//!   `SRFLX_REFRESH`), and the TURN allocations are refreshed as always;
//! - the engine's ICE-TCP candidates.
//!
//! The engine has no sockets: it gathers from the UDP host candidates the application adds
//! (`add_local_candidate`), so an application that wants the pool adds its host candidates
//! right after building the connection (or after the `set_configuration` that gives the pool
//! its size), before `set_local_description`. What is gathered then is pooled: added to the
//! ICE agent (unpaired, since nothing was conveyed) and its `icecandidate` event held, the
//! host candidates' included. When the first local description is set the held events are
//! handed to the application at once, in the order gathered (RFC 9429 section 3.5.4: "If
//! there are candidates in the pool, they SHOULD be handed to the application immediately via
//! the ICE candidate event"), right after the transport's gathering state goes to "gathering";
//! an end of candidates the application gave while pooled follows them. Gathering then goes on
//! as usual. The pool is used for the first offer/answer exchange only.
//!
//! - A size changed to zero before the first local description discards what only the pool
//!   made: the TURN allocations are deleted (a Refresh of LIFETIME 0 over UDP, RFC 8656
//!   section 8; the connection closed over TCP, TLS and DTLS) and their relayed candidates
//!   withdrawn; the rest is handed out as it would have been without a pool. A size changed
//!   from zero starts the TURN allocations at once (RFC 9429 section 4.1.18: "any changes to
//!   the ICE candidate pool size take effect immediately").
//! - New STUN / TURN servers while the pool is open discard the pooled server-reflexive and
//!   relayed candidates and gather anew from the new servers (RFC 9429 section 4.1.18; W3C "set
//!   the configuration": "if the ICE candidate pool has a nonzero size, any existing pooled
//!   candidates will be discarded, and new candidates will be gathered from the new servers").
//! - A new ICE candidate policy filters the pooled candidates (RFC 9429 section 4.1.18:
//!   "pooled candidates are not made available to the application until a gathering phase
//!   occurs, and so any necessary filtering can still be done on any pooled candidates").
//! - A first local description that gives the pooled transport no m= section leaves the pool
//!   in place until an answer is applied, which discards it (RFC 9429 section 5.11: "If the
//!   description is of type "answer" and there are still remaining candidates in the ICE
//!   candidate pool, discard them").
//!
//! **Limit: one component.** The pool pre-gathers for the connection's first transport only,
//! whatever the size above 0. With `max-bundle` (or a description that bundles every section)
//! that is the only transport. The second and later components gather from
//! `set_local_description` on, as RFC 9429 section 3.5.4 allows when the pool is depleted: "If
//! the pool becomes depleted, either because a larger-than-expected number of ICE components
//! are used or because the pool has not had enough time to gather candidates, the remaining
//! candidates are gathered as usual." Their transports exist only once `create_offer` or an
//! applied remote offer made them, and the application has no handle to give them host
//! candidates before that.
//!
//! Without a pool nothing goes to a server before the first local description, and outside the
//! pool a candidate the engine gathers for an ICE generation no local description represents
//! yet is held (W3C webrtc-pc 5.6 `[[EarlyCandidates]]`) and released when one does: both are
//! `early_candidates`'.

use super::RTCPeerConnection;
use super::event::RTCPeerConnectionEvent;
use crate::peer_connection::configuration::RTCIceTransportPolicy;
use crate::peer_connection::handler::transport_set::TransportId;
use crate::peer_connection::transport::RTCIceCandidateType;

/// Where the pool is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolState {
  /// No local description yet: a non-zero size pre-gathers.
  Open,
  /// No local description yet, and the size went back to zero after the pool gathered: what
  /// it gathered from the servers was discarded, what it holds (the application's host
  /// candidates) waits for the description, which gathers as without a pool.
  Draining,
  /// The first local description gave the pooled transport no m= section: the pool waits for
  /// an answer, which discards it (RFC 9429 section 5.11).
  Remaining,
  /// Handed over or discarded: the pool is not used again (RFC 9429 section 3.5.4).
  Spent,
}

/// The pool's state.
pub(crate) struct CandidatePool {
  /// The transport the pool gathers for: the connection's first.
  pub(crate) transport: TransportId,
  pub(crate) state: PoolState,
  /// The `icecandidate` events of what was gathered while pooled, in order.
  held: Vec<RTCPeerConnectionEvent>,
  /// The application ended the transport's gathering while pooled.
  end_held: bool,
}

impl CandidatePool {
  pub(crate) fn new(transport: TransportId) -> Self {
    Self {
      transport,
      state: PoolState::Open,
      held: vec![],
      end_held: false,
    }
  }
}

/// The type of the candidate of a held `icecandidate` event.
fn held_type(event: &RTCPeerConnectionEvent) -> Option<RTCIceCandidateType> {
  match event {
    RTCPeerConnectionEvent::OnIceCandidateEvent(e) => {
      e.candidate.as_ref().map(|c| c.typ)
    }
    _ => None,
  }
}

impl RTCPeerConnection {
  /// Whether the pool holds what `transport` gathers: a non-zero size, the pooled transport,
  /// and no local description that took the pool yet.
  pub(crate) fn pools(&self, transport: TransportId) -> bool {
    let holding = match self.candidate_pool.state {
      PoolState::Open => self.configuration.ice_candidate_pool_size > 0,
      PoolState::Draining | PoolState::Remaining => true,
      PoolState::Spent => false,
    };
    holding && transport == self.candidate_pool.transport && !self.is_closed()
  }

  /// The pooled transport, while the pool holds its candidates.
  pub(crate) fn pooled_transport(&self) -> Option<TransportId> {
    let transport = self.candidate_pool.transport;
    self.pools(transport).then_some(transport)
  }

  /// Whether the engine pre-gathers now: the pool is open (no local description yet).
  pub(crate) fn pre_gathering(&self) -> bool {
    self.candidate_pool.state == PoolState::Open
      && self.pools(self.candidate_pool.transport)
  }

  /// Holds `event`, the `icecandidate` event of a candidate of the active transport, when the
  /// transport's candidates are pooled (the application's host candidates included); returns
  /// it otherwise (`early_candidates` then judges it).
  pub(crate) fn hold_in_pool(
    &mut self,
    event: RTCPeerConnectionEvent,
  ) -> Option<RTCPeerConnectionEvent> {
    if self.pools(self.pipeline_context.transports.active_id()) {
      self.candidate_pool.held.push(event);
      None
    } else {
      Some(event)
    }
  }

  /// Holds the end of the active transport's gathering when its candidates are pooled
  /// (given after them when the pool is handed over); returns whether it was held.
  pub(crate) fn hold_end_of_candidates_in_pool(&mut self) -> bool {
    if self.pools(self.pipeline_context.transports.active_id()) {
      self.candidate_pool.end_held = true;
      true
    } else {
      false
    }
  }

  /// `set_local_description` succeeded with a description of type `offer`, `answer` or
  /// `pranswer`: the first one takes the pool (RFC 9429 section 3.5.4). When it gives the
  /// pooled transport an m= section the held events are handed out at once; otherwise the
  /// pool remains until an answer, and a local answer discards it now (section 5.11).
  pub(crate) fn take_candidate_pool(
    &mut self,
    is_answer: bool,
    description: Option<&sdp::description::session::SessionDescription>,
  ) {
    let draining = self.candidate_pool.state == PoolState::Draining;
    if self.candidate_pool.state != PoolState::Open && !draining {
      if is_answer {
        self.discard_remaining_candidate_pool();
      }
      return;
    }
    if self.configuration.ice_candidate_pool_size == 0 && !draining {
      self.candidate_pool.state = PoolState::Spent;
      return;
    }
    if draining {
      // Gathering as without a pool, from the description on: the held candidates go
      // out with it and the engine asks its servers now.
      self.hand_out_candidate_pool();
      let transport = self.candidate_pool.transport;
      self.with_transport(transport, |pc| pc.gather_srflx_again());
      return;
    }
    let used = self.pipeline_context.transports.default_id()
      == self.candidate_pool.transport
      && description.is_some_and(|d| {
        d.media_descriptions
          .iter()
          .any(|m| !crate::peer_connection::sdp::is_rejected_media(m))
      });
    if used {
      self.hand_out_candidate_pool();
    } else if is_answer {
      self.candidate_pool.state = PoolState::Remaining;
      self.discard_remaining_candidate_pool();
    } else {
      log::debug!(
        "the first local description does not use the candidate pool yet"
      );
      self.candidate_pool.state = PoolState::Remaining;
    }
  }

  /// RFC 9429 section 5.11: an answer was applied (local or remote) while the pool remains:
  /// it is discarded.
  pub(crate) fn discard_remaining_candidate_pool(&mut self) {
    if self.candidate_pool.state != PoolState::Remaining {
      return;
    }
    log::debug!(
      "an answer was applied: the remaining candidate pool is discarded"
    );
    // Not gathered again: the transport carries no m= section of the exchange.
    self.discard_pooled_engine_candidates(true, true, false);
    self.candidate_pool.held.clear();
    self.candidate_pool.end_held = false;
    self.candidate_pool.state = PoolState::Spent;
  }

  /// Hands the held events to the application, in order, and the end of candidates held
  /// with them; the pool is spent.
  fn hand_out_candidate_pool(&mut self) {
    self.candidate_pool.state = PoolState::Spent;
    let held = std::mem::take(&mut self.candidate_pool.held);
    log::debug!("the candidate pool hands out {} candidate(s)", held.len());
    self.pipeline_context.event_outs.extend(held);
    if std::mem::take(&mut self.candidate_pool.end_held) {
      let transport = self.candidate_pool.transport;
      if self
        .pipeline_context
        .transports
        .transport(transport)
        .is_some()
      {
        self.with_transport(transport, |pc| {
          pc.finish_local_gathering_after_streams()
        });
      }
    }
  }

  /// Whether a configuration with pool size `new_size`, set now, is the pool's to take in
  /// (`reconfigure_candidate_pool`): no local description took the pool yet, and it pools
  /// before the change or after it.
  pub(crate) fn candidate_pool_reconfigurable(&self, new_size: u8) -> bool {
    !self.is_closed()
      && match self.candidate_pool.state {
        PoolState::Draining => true,
        PoolState::Open => {
          self.configuration.ice_candidate_pool_size > 0 || new_size > 0
        }
        PoolState::Remaining | PoolState::Spent => false,
      }
  }

  /// `set_configuration` stored a new configuration while the pool may be open: the size,
  /// the servers and the candidate policy before (`old_size`, `servers_changed`,
  /// `policy_changed`) take effect on the pool at once (RFC 9429 section 4.1.18).
  pub(crate) fn reconfigure_candidate_pool(
    &mut self,
    old_size: u8,
    servers_changed: bool,
    policy_changed: bool,
  ) {
    let draining = self.candidate_pool.state == PoolState::Draining;
    if (self.candidate_pool.state != PoolState::Open && !draining)
      || self.is_closed()
    {
      return;
    }
    let new_size = self.configuration.ice_candidate_pool_size;
    if new_size == 0 {
      if old_size > 0 && !draining {
        // "if decreased, the now-superfluous candidates are discarded": without a pool
        // nothing is asked of a server before the description, so what the pool
        // gathered from its servers goes (the allocations deleted); the host candidates
        // it holds wait for the description, which gathers as without a pool.
        log::debug!(
          "the candidate pool size is now zero: what it gathered goes"
        );
        self.discard_pooled_engine_candidates(true, true, true);
        self.candidate_pool.state = PoolState::Draining;
      }
      return;
    }
    if draining {
      // A pool again: it gathers anew at once.
      self.candidate_pool.state = PoolState::Open;
      if policy_changed {
        self.filter_candidate_pool_by_policy();
      }
      self.regather_candidate_pool();
      return;
    }
    if policy_changed {
      self.filter_candidate_pool_by_policy();
    }
    if servers_changed {
      log::debug!(
        "new ICE servers: the pooled candidates are gathered anew from them"
      );
      self.discard_pooled_engine_candidates(true, true, true);
      self.regather_candidate_pool();
    } else if old_size == 0 {
      // The pool opens: the probes that waited for a description and the TURN
      // allocations start now.
      let now = self.pipeline_context.now;
      self.drive_srflx(now);
      self.start_turn_links();
    }
  }

  /// Discards what the engine gathered for the pooled transport from its servers: with
  /// `srflx` the server-reflexive probes and candidates, with `relay` the TURN links (their
  /// allocations deleted) and relayed candidates. Their held events go. With `regather` the
  /// servers the transport took are forgotten, so that it gathers again from the
  /// configuration's list (at once while pre-gathering, else from its local description);
  /// without, no link is made again for the current ICE generation.
  fn discard_pooled_engine_candidates(
    &mut self,
    srflx: bool,
    relay: bool,
    regather: bool,
  ) {
    let transport = self.candidate_pool.transport;
    if self
      .pipeline_context
      .transports
      .transport(transport)
      .is_none()
    {
      return;
    }
    if relay {
      for (relay, tcp) in self.forget_turn_links_of(transport, regather) {
        self.withdraw_pooled_candidate(transport, relay, tcp);
      }
      self
        .candidate_pool
        .held
        .retain(|e| held_type(e) != Some(RTCIceCandidateType::Relay));
    }
    if srflx {
      for (mapped, tcp) in self.forget_srflx_of_transport(transport) {
        self.withdraw_pooled_candidate(transport, mapped, tcp);
      }
      self
        .candidate_pool
        .held
        .retain(|e| held_type(e) != Some(RTCIceCandidateType::Srflx));
    }
  }

  /// Withdraws a pooled candidate the engine gathered from the agent of `transport` (never
  /// conveyed, so never paired): over UDP, or the passive and active (port 9) TCP ones.
  fn withdraw_pooled_candidate(
    &mut self,
    transport: TransportId,
    addr: std::net::SocketAddr,
    tcp: bool,
  ) {
    let now = self.pipeline_context.now;
    let targets = if tcp {
      vec![
        (addr, shared::TransportProtocol::TCP),
        (
          std::net::SocketAddr::new(addr.ip(), 9),
          shared::TransportProtocol::TCP,
        ),
      ]
    } else {
      vec![(addr, shared::TransportProtocol::UDP)]
    };
    self.with_transport(transport, |pc| {
      for (addr, protocol) in targets {
        pc.forget_pooled_candidate(now, addr, protocol);
      }
    });
  }

  /// Takes a pooled candidate out of the active transport's agent: forgotten when it was
  /// never conveyed (so that the same candidate gathered again is a new one), else
  /// withdrawn.
  fn forget_pooled_candidate(
    &mut self,
    now: std::time::Instant,
    addr: std::net::SocketAddr,
    protocol: shared::TransportProtocol,
  ) {
    let agent = &mut self.ice_transport_mut().agent;
    if !agent.forget_unconveyed_local_candidate(addr, protocol) {
      agent.withdraw_local_candidate(now, addr, protocol);
    }
  }

  /// Gathers the pooled transport's server-reflexive and relayed candidates again, from its
  /// bases, with the servers in force now.
  fn regather_candidate_pool(&mut self) {
    let transport = self.candidate_pool.transport;
    self.with_transport(transport, |pc| pc.gather_srflx_again());
    self.start_turn_links();
  }

  /// RFC 9429 section 4.1.18 with section 3.5.3: under the `relay` policy only relayed
  /// candidates may be exposed, so the pooled candidates of other types are withdrawn from
  /// the agent and their held events dropped.
  fn filter_candidate_pool_by_policy(&mut self) {
    if self.configuration.ice_transport_policy != RTCIceTransportPolicy::Relay {
      return;
    }
    let mut withdrawn = vec![];
    self.candidate_pool.held.retain(|e| {
      let RTCPeerConnectionEvent::OnIceCandidateEvent(ev) = e else {
        return true;
      };
      let Some(c) = ev.candidate.as_ref() else {
        return true;
      };
      if c.typ == RTCIceCandidateType::Relay {
        return true;
      }
      if let Ok(ip) = c.address.parse::<std::net::IpAddr>() {
        let protocol = if c.protocol
          == crate::peer_connection::transport::RTCIceProtocol::Tcp
        {
          shared::TransportProtocol::TCP
        } else {
          shared::TransportProtocol::UDP
        };
        withdrawn.push((std::net::SocketAddr::new(ip, c.port), protocol));
      }
      false
    });
    let now = self.pipeline_context.now;
    let transport = self.candidate_pool.transport;
    self.with_transport(transport, |pc| {
      for (addr, protocol) in withdrawn {
        pc.forget_pooled_candidate(now, addr, protocol);
      }
    });
    // A relayed candidate gathered under another policy gives its base away in raddr /
    // rport, which the relay policy must not (RFC 8827 section 6.4): it is made again
    // under the policy in force.
    for (relay, tcp) in self.relays_of(transport) {
      self.withdraw_pooled_candidate(transport, relay, tcp);
    }
    self
      .candidate_pool
      .held
      .retain(|e| held_type(e) != Some(RTCIceCandidateType::Relay));
    self.announce_relay_candidates_of(transport);
  }
}
