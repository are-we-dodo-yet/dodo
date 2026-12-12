//! The Sans-I/O ICE agent.
//!
//! An [`Agent`] is given local and remote candidates and inbound datagrams; it produces the
//! connectivity checks to send, the state transitions to report, and eventually a selected
//! candidate pair. It owns no sockets and no clock — the caller drives time with
//! `handle_timeout`.
//!
//! Two roles exist: the controlling agent nominates the pair that will carry media, the
//! controlled agent accepts that choice. Which side controls is decided by which offered, and the
//! two must not agree — see [`Credentials`] and [`Agent::set_role`].

/// Configuration for a new [`Agent`]: servers, timeouts and role.
pub mod agent_config;
mod agent_proto;
/// Pair selection and nomination — which candidate pair becomes the selected one.
pub mod agent_selector;
/// Snapshot statistics for an agent's candidates and pairs.
pub mod agent_stats;
pub mod remote_policy;
mod restart_undo;

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use agent_config::*;
use bytes::BytesMut;
use crypto::RTCCrypto;
use crypto::RTCCryptoProvider;
use log::debug;
use log::error;
use log::info;
use log::trace;
use log::warn;
use mdns::Mdns;
use mdns::QueryId;
use remote_policy::AddressPurpose;
use remote_policy::RemotePolicy;
use sansio::Protocol;
use shared::TaggedBytesMut;
use shared::TransportContext;
use shared::TransportProtocol;
use shared::error::*;
use stun::attributes::*;
use stun::fingerprint::*;
use stun::integrity::*;
use stun::message::*;
use stun::textattrs::*;
use stun::xoraddr::*;

use crate::candidate::candidate_pair::*;
use crate::candidate::candidate_peer_reflexive::CandidatePeerReflexiveConfig;
use crate::candidate::candidate_server_reflexive::CandidateServerReflexiveConfig;
use crate::candidate::*;
use crate::external_ip_mapper::ExternalIpMapper;
use crate::mdns::MdnsOptions;
use crate::mdns::MulticastDnsMode;
use crate::mdns::MulticastDnsPublishing;
use crate::mdns::create_multicast_dns;
use crate::mdns::exposure::KnownPublicAddresses;
use crate::mdns::generate_multicast_dns_name;
use crate::mdns::is_ice_mdns_name;
use crate::mdns::is_valid_local_mdns_name;
use crate::network_type::NetworkType;
use crate::rand::*;
use crate::state::*;
use crate::tcp_type::TcpType;
use crate::url::*;

const ZERO_DURATION: Duration = Duration::from_secs(0);

#[derive(Debug, Clone)]
pub(crate) struct BindingRequest {
  pub(crate) timestamp: Instant,
  pub(crate) transaction_id: TransactionId,
  pub(crate) destination: SocketAddr,
  pub(crate) is_use_candidate: bool,
  /// The pair the request was sent on.
  pub(crate) local_index: usize,
  pub(crate) remote_index: usize,
  /// The role attribute the request carried: ICE-CONTROLLING (true) or ICE-CONTROLLED. A 487
  /// answer switches the role away from this one (RFC 8445 Section 7.2.5.1).
  pub(crate) sent_as_controlling: bool,
  /// The request as sent: a retransmission is the same message, transaction id included.
  pub(crate) raw: BytesMut,
  /// The RTO the transaction started with (RFC 8445 Section 14.3).
  pub(crate) rto: Duration,
  /// The wait before the next retransmission; doubles each time (RFC 8489 Section 6.2.1).
  pub(crate) interval: Duration,
  /// Requests sent so far, the first included.
  pub(crate) transmissions: u16,
  /// When the next retransmission is due, or, after the last one, when the transaction ends
  /// without a response.
  pub(crate) next_event: Instant,
  /// Whether the request is retransmitted: not over TCP, not a consent request.
  pub(crate) retransmit: bool,
  /// Cancelled (RFC 8445 Section 7.3.1.4): no retransmission, no failure when it times out,
  /// but a response is still taken.
  pub(crate) cancelled: bool,
  /// A consent request on the selected pair (RFC 7675), sent once.
  pub(crate) consent: bool,
  /// The PRIORITY the request carried: the priority of a local peer-reflexive candidate its
  /// response may reveal (RFC 8445 Section 7.2.5.3.1).
  pub(crate) priority: u32,
  /// A response to it arrived and was discarded because its integrity check failed: if
  /// the transaction ends without one that passes, that is an integrity violation, not a
  /// timeout (RFC 8489 Section 9.1.4).
  pub(crate) unauthentic_response: bool,
}

/// How long a consent request sent on a pair whose RTO is `rto` waits for its response, the
/// consent expiry being `expiry`: see [`ConsentResponseWait`].
pub(crate) fn consent_response_wait(
  setting: ConsentResponseWait,
  rto: Duration,
  expiry: Duration,
) -> Duration {
  match setting {
    // RFC 8489 Section 6.2.1: "If, after the last request, a duration equal to Rm times
    // the RTO has passed without a response [...], the client SHOULD consider the
    // transaction to have failed." A consent request is the first and the last of its
    // transaction. Past the consent expiry consent has either been renewed by a later
    // response or is lost, and then every transaction is discarded (RFC 7675 Section
    // 5.1): no transaction is kept longer.
    ConsentResponseWait::Rto => rto.saturating_mul(STUN_RM).min(expiry),
    ConsentResponseWait::Fixed(wait) => wait,
  }
}

impl BindingRequest {
  /// A consent-style transaction (sent once) to `destination`, waiting until `timeout`.
  #[cfg(test)]
  pub(crate) fn sent_once(
    now: Instant,
    transaction_id: TransactionId,
    destination: SocketAddr,
    timeout: Duration,
  ) -> Self {
    Self {
      timestamp: now,
      transaction_id,
      destination,
      is_use_candidate: false,
      local_index: 0,
      remote_index: 0,
      sent_as_controlling: true,
      raw: BytesMut::new(),
      rto: timeout,
      interval: timeout,
      transmissions: 1,
      next_event: now + timeout,
      retransmit: false,
      cancelled: false,
      consent: true,
      priority: 0,
      unauthentic_response: false,
    }
  }
}

/// A Binding request that arrived, authenticated, before the peer's credentials were known
/// (RFC 8445 Section 7.3). It was answered at once; the rest of its processing (Sections
/// 7.3.1.3 to 7.3.1.5) waits for the credentials.
#[derive(Debug, Clone)]
pub(crate) struct EarlyRequest {
  pub(crate) message: Message,
  pub(crate) local_addr: SocketAddr,
  pub(crate) transport_protocol: TransportProtocol,
  pub(crate) remote_addr: SocketAddr,
}

/// A candidate the peer signalled that the agent holds no pair for, but whose own checks can
/// still reach the agent and teach it a peer-reflexive candidate (RFC 8445 Section 7.3.1.3): a
/// `tcptype active` candidate (RFC 6544 Section 7.2: "STUN requests received on a passive TCP
/// candidate will typically produce a remote peer reflexive candidate"), or a `.local` name
/// the agent did not resolve (draft-ietf-mmusic-mdns-ice-candidates Section 5.3: "Through the
/// process of learning peer-reflexive candidates [...] allowing ICE to succeed even though the
/// legacy endpoint cannot resolve the mDNS names"). What the checklist's failure looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnpairedRemote {
  /// The candidate's network type; its address family is known only when `family_known`.
  pub(crate) network_type: NetworkType,
  /// The candidate's address is an IP address (not an unresolved name).
  pub(crate) family_known: bool,
  pub(crate) tcp_type: TcpType,
}

impl UnpairedRemote {
  fn of(c: &Candidate) -> Self {
    Self {
      network_type: c.network_type(),
      family_known: c.address().parse::<IpAddr>().is_ok(),
      tcp_type: c.tcp_type(),
    }
  }

  /// Adds `c`'s kind to `list` unless it is there already (the list stays a handful long).
  fn note(list: &mut Vec<Self>, c: &Candidate) {
    let kind = Self::of(c);
    if !list.contains(&kind) {
      list.push(kind);
    }
  }

  /// Whether this remote candidate's checks can arrive on `local`: same transport (and
  /// family, when known), and over TCP a candidate that dials one that listens (RFC 6544
  /// Section 6.2: an active candidate pairs with a passive one, S-O with S-O).
  fn can_reach(&self, local: &Candidate) -> bool {
    let local_type = local.network_type();
    local_type.to_protocol() == self.network_type.to_protocol()
      && (!self.family_known || local_type == self.network_type)
      && matches!(
        (self.tcp_type, local.tcp_type()),
        (TcpType::Unspecified, TcpType::Unspecified)
          | (TcpType::Active, TcpType::Passive)
          | (TcpType::SimultaneousOpen, TcpType::SimultaneousOpen)
      )
  }
}

/// What an ICE restart keeps of the generation it replaces, for as long as data still flows on
/// that generation's selected pair ([`Agent::media_path`]).
///
/// RFC 7675 Section 5.1: "an endpoint that continues to send traffic on the previously
/// validated candidate pair during ICE restart MUST continue to perform consent freshness on
/// that candidate pair". Consent on that pair is asked for, and given to the peer, with the
/// credentials the pair was validated with: the old ones, on both sides.
#[derive(Clone)]
pub(crate) struct PreviousGeneration {
  /// The local credentials of the replaced generation: the peer's consent requests on the
  /// old pair name this fragment and are signed with this password.
  pub(crate) local_credentials: ErasedCredentials,
  /// The peer's credentials of the replaced generation, for our own consent requests.
  pub(crate) remote_credentials: ErasedCredentials,
  /// The PRIORITY attribute of the consent requests.
  pub(crate) priority: u32,
  /// When the peer last consented (a lite agent: when it last sent an authenticated request).
  pub(crate) last_consent: Instant,
  pub(crate) next_consent_at: Instant,
  /// Consent requests sent on the old pair that may still be answered: those the restart
  /// found open on the selected pair, and those sent since.
  pub(crate) pending: Vec<PreviousConsentRequest>,
  /// The old pair's RTO (RFC 6298), as the pair had it at the restart and as the responses
  /// since made it: what the wait of each request is based on.
  pub(crate) rto: stun::timer::RtoEstimator,
}

/// One open consent transaction of a replaced generation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PreviousConsentRequest {
  pub(crate) transaction_id: TransactionId,
  /// When the request was sent.
  pub(crate) sent: Instant,
  /// When the transaction ends without a response: a response from then on is for a
  /// transaction that is no longer in progress (RFC 8489 Section 6.3).
  pub(crate) until: Instant,
}

/// Most consent transactions of a replaced generation kept open at a time: more than the
/// requests of one consent expiry (at least 4 seconds apart, 30 seconds), and those of
/// libwebrtc's 60 seconds ([`ConsentResponseWait::Fixed`]).
pub(crate) const MAX_PREVIOUS_GENERATION_TRANSACTIONS: usize = 16;

/// How long data is still taken on the path an ICE restart replaced, once the restart's pair
/// is selected: each side selects on its own (the controlled agent at the nomination request,
/// the controlling one at its response), so the peer may send on the previous path until its
/// own selection switches. A datagram on that path, from that peer address, is the peer's (the
/// previous generation's checks established it).
pub(crate) const RETIRED_MEDIA_PATH_GRACE: Duration = Duration::from_secs(5);

/// How long a lite agent's selected pair has held before it frees the candidates that did not
/// become selected ones (RFC 8445 Section 8.3.2 allows it "as soon as ICE processing has
/// reached the Completed state"). The three seconds of Section 8.3.1, whose reason holds for a
/// lite agent's peer too: "The three-second delay handles cases when aggressive nomination is
/// used, and the selected pairs can quickly change after ICE has completed". libwebrtc, the
/// usual full peer of a lite one, nominates its own selected connection towards a lite agent
/// (`p2p/base/basic_ice_controller.cc` `GetUseCandidateAttr`, semi-aggressive mode: "Remote is
/// in LITE ICE AND |conn| is the selected_connection"), and that connection may change while
/// its checks go on. A new selected pair starts the wait over.
pub(crate) const LITE_FREE_DELAY: Duration = Duration::from_secs(3);

/// The local candidates whose local preferences must differ (RFC 8445 Section 5.1.2.1, RFC
/// 6544 Section 4.2): type, component, TCP or not, TCP direction.
pub(crate) type RankGroup = (CandidateType, u16, bool, TcpType);

pub(crate) fn rank_group(c: &Candidate) -> RankGroup {
  (
    c.candidate_type(),
    c.component(),
    c.network_type().is_tcp(),
    c.tcp_type(),
  )
}

/// Most early requests remembered: one per (local, remote) address pair, so this bounds how
/// many paths a peer can have probed before its description arrives.
pub(crate) const MAX_EARLY_REQUESTS: usize = 16;

#[derive(Default, Clone)]
/// The ICE credentials for one side of a session, exchanged in SDP.
pub struct Credentials {
  /// The username fragment, echoed in every STUN check so a receiver can demultiplex.
  pub ufrag: String,
  /// The password, used as the `MESSAGE-INTEGRITY` key.
  pub pwd: String,
}

/// [`Credentials`] as the agent keeps them: the password (the `MESSAGE-INTEGRITY` key) is
/// overwritten when the value is dropped or replaced, so no copy the agent held is freed with
/// it (the crate's key-erasure rule, docs/key-erasure.md). The public [`Credentials`] keeps its
/// public fields; this wrapper is how the agent stores them.
#[derive(Default, Clone)]
pub(crate) struct ErasedCredentials(Credentials);

impl From<Credentials> for ErasedCredentials {
  fn from(credentials: Credentials) -> Self {
    Self(credentials)
  }
}

impl std::ops::Deref for ErasedCredentials {
  type Target = Credentials;
  fn deref(&self) -> &Credentials {
    &self.0
  }
}

/// Overwrites the passwords (TURN credentials) of `urls` in place, before they are freed.
pub(crate) fn erase_url_passwords(urls: &mut [Url]) {
  for url in urls {
    zeroize::Zeroize::zeroize(&mut url.password);
  }
}

/// Default `MdnsOptions` for an `Agent` constructed with default `AgentConfig`.
fn default_agent_mdns_options() -> MdnsOptions {
  MdnsOptions {
    first_query_delay: true,
    multi_question_delay: true,
    destination_reported: false,
    unicast_response: false,
    rate_limit: None,
  }
}

fn is_default_agent_mdns_options(options: &MdnsOptions) -> bool {
  options.first_query_delay
    && options.multi_question_delay
    && !options.destination_reported
    && !options.unicast_response
    && options.rate_limit.is_none()
}

/// Lazily-allocated mDNS state on [`Agent`]. Absent (`None`) on idle/default agents that do not
/// publish or query `.local` names and keep default mDNS options.
pub(crate) struct AgentMdnsState {
  pub(crate) mdns_queries: HashMap<QueryId, Candidate>,
  pub(crate) mdns_query_timeout: Option<Duration>,
  pub(crate) mdns_options: MdnsOptions,
  pub(crate) mdns_on_link_subnets: Vec<(IpAddr, u8)>,
  pub(crate) mdns_local_name: String,
  pub(crate) mdns_local_ip: Option<IpAddr>,
  /// `QueryAndGather` without a fixed `mdns_local_ip`: the `<uuid>.local` name each local
  /// address is published under, one per address, made when its first host candidate is added.
  pub(crate) mdns_local_names: Vec<(IpAddr, String)>,
  /// mDNS names lost to another host (RFC 6762 section 9) after this session's candidates
  /// could no longer be conveyed (end-of-candidates, or a nominated pair; RFC 8838 section
  /// 13): the lost name and its replacement. The session's candidates keep the name they
  /// were conveyed with; the next ICE restart gives the kept ones the new name.
  pub(crate) mdns_deferred_renames: Vec<(String, String)>,
  /// `QueryAndGather`: the `<uuid>.local` name each local address whose name could not be
  /// registered goes out under (never published), reused for its other candidates.
  pub(crate) mdns_unpublished_names: Vec<(IpAddr, String)>,
  /// `QueryAndGather` with [`AgentConfig::multicast_dns_fail_closed`]: the local addresses
  /// whose host candidates the agent withheld (their name could not be registered).
  pub(crate) mdns_withheld: Vec<IpAddr>,
  /// The local addresses gatherings showed to be public (draft Section 3.1.2.2), for
  /// `mdns_expose_known_public`.
  pub(crate) mdns_known_public: KnownPublicAddresses,
  /// The addresses the application marked as RFC 4941 temporary
  /// ([`Agent::set_temporary_ipv6_addresses`]).
  pub(crate) temporary_ipv6_addresses: Vec<Ipv6Addr>,
}

impl Default for AgentMdnsState {
  fn default() -> Self {
    Self {
      mdns_queries: HashMap::new(),
      mdns_query_timeout: None,
      mdns_options: default_agent_mdns_options(),
      mdns_on_link_subnets: Vec::new(),
      mdns_local_name: String::new(),
      mdns_local_ip: None,
      mdns_local_names: Vec::new(),
      mdns_deferred_renames: Vec::new(),
      mdns_unpublished_names: Vec::new(),
      mdns_withheld: Vec::new(),
      mdns_known_public: KnownPublicAddresses::default(),
      temporary_ipv6_addresses: Vec::new(),
    }
  }
}

impl AgentMdnsState {
  fn is_default_empty(&self) -> bool {
    self.mdns_queries.is_empty()
      && self.mdns_query_timeout.is_none()
      && is_default_agent_mdns_options(&self.mdns_options)
      && self.mdns_on_link_subnets.is_empty()
      && self.mdns_local_name.is_empty()
      && self.mdns_local_ip.is_none()
      && self.mdns_local_names.is_empty()
      && self.mdns_deferred_renames.is_empty()
      && self.mdns_unpublished_names.is_empty()
      && self.mdns_withheld.is_empty()
      && self.mdns_known_public.is_empty()
      && self.temporary_ipv6_addresses.is_empty()
  }
}

/// Lazily-allocated cold state on [`Agent`] for ICE restarts, lite mode, 1:1 NAT mapping,
/// address ranking plans, candidate-pair proposals, early STUN requests, and non-default
/// `software` / `candidate_types` / `urls`.
pub(crate) struct AgentCold {
  /// The selected pair's path at the moment an ICE restart was applied, kept until the
  /// restart selects a pair (or the agent fails or closes). See [`Agent::media_path`].
  pub(crate) previous_media_path: Option<MediaPath>,
  /// `previous_media_path` once the restart selected a pair, with until when data is still
  /// taken on it ([`RETIRED_MEDIA_PATH_GRACE`]). Nothing is sent on it.
  pub(crate) retired_media_path: Option<(MediaPath, Instant)>,
  /// The type of the local candidate `previous_media_path` leaves from (a learned one's: its
  /// base's), so that a later restart can tell whether the candidate types then allowed
  /// still allow it ([`Agent::set_candidate_types`]).
  pub(crate) previous_media_path_type: Option<CandidateType>,
  /// The same for `retired_media_path`.
  pub(crate) retired_media_path_type: Option<CandidateType>,
  /// Pairs whose nomination the application declined (this ICE session).
  pub(crate) declined_nominations: Vec<usize>,
  /// The pair proposed for nomination, waiting for the application's decision.
  pub(crate) nomination_proposal: Option<usize>,
  /// When the controlling agent nominated `nominated_pair`.
  pub(crate) nomination_started: Option<Instant>,
  /// The pair data goes on before any pair is selected, with
  /// [`AgentConfig::send_data_before_nomination`] (RFC 8445 Section 12.1): the "selected
  /// candidate pair" of W3C webrtc-pc until the nomination selects one. See
  /// [`Agent::update_preselection`].
  pub(crate) preselected_pair: Option<usize>,
  /// When the next consent request on `preselected_pair` goes (RFC 7675 Section 5.1: data
  /// goes on the pair, so its consent is kept fresh).
  pub(crate) preselected_consent_at: Option<Instant>,
  /// The peer's signalled candidates of this generation that are not paired but whose
  /// checks can still create a pair (each kind once).
  pub(crate) unpaired_remotes: Vec<UnpairedRemote>,
  /// Requests answered before the peer's credentials arrived, to finish processing then.
  pub(crate) early_requests: Vec<EarlyRequest>,
  /// The checks have failed, but without the indications [`Agent::may_report_failed`]
  /// needs the agent reports `Disconnected`, not `Failed`: what ended them. Cleared by any
  /// other state (a new pair makes the agent check again).
  pub(crate) failure_held: Option<HeldFailure>,
  /// Two lite agents, controlled: the local transport address an updated candidate
  /// exchange named in `a=remote-candidates` (RFC 8839 Section 4.4.2.2), which the pair
  /// takes as its local candidate. See [`Agent::replace_remote_candidates_pinning`].
  pub(crate) pinned_local_addr: Option<SocketAddr>,
  /// Ta as configured, before the peer's proposal (Section 14.2).
  pub(crate) configured_ta: Option<Duration>,
  /// The addresses of a gathering in RFC 8421 Section 4's order
  /// ([`Agent::plan_local_candidate_addresses`]): candidates on them come one at a time and
  /// are ranked in this order.
  pub(crate) rank_plan: Vec<IpAddr>,
  /// For each rank group ([`rank_group`]) a candidate of which came since the plan: the rank
  /// reserved for each address of the plan, `None` once given out.
  pub(crate) rank_plan_groups: Vec<(RankGroup, Vec<Option<u16>>)>,
  /// A lite agent with a selected pair: when it frees the candidates that did not become
  /// selected ones (RFC 8445 Section 8.3.2), [`LITE_FREE_DELAY`] after the selection.
  pub(crate) lite_free_at: Option<Instant>,
  /// [`AgentConfig::software`], resolved: `None` sends no SOFTWARE attribute.
  pub(crate) software: Option<Cow<'static, str>>,
  /// The 1:1 NAT mapping applied to the host candidates the application adds.
  pub(crate) ext_ip_mapper: Option<ExternalIpMapper>,
  /// Credentials generated for an ICE restart that has not been applied yet.
  ///
  /// JSEP requires `createOffer` to be free of side effects, so the offer advertises these
  /// while the live session keeps authenticating with `local_credentials`. They are installed
  /// by [`Agent::apply_restart`] when the local description is set. If the offer is discarded,
  /// they are simply dropped and the existing session is undisturbed.
  pub(crate) pending_local_credentials: Option<ErasedCredentials>,
  /// Custom candidate types (`None` means [`DEFAULT_CANDIDATE_TYPES`]).
  pub(crate) candidate_types: Option<Vec<CandidateType>>,
  pub(crate) urls: Vec<Url>,
}

impl Default for AgentCold {
  fn default() -> Self {
    Self {
      previous_media_path: None,
      retired_media_path: None,
      previous_media_path_type: None,
      retired_media_path_type: None,
      declined_nominations: Vec::new(),
      nomination_proposal: None,
      nomination_started: None,
      preselected_pair: None,
      preselected_consent_at: None,
      unpaired_remotes: Vec::new(),
      early_requests: Vec::new(),
      failure_held: None,
      pinned_local_addr: None,
      configured_ta: None,
      rank_plan: Vec::new(),
      rank_plan_groups: Vec::new(),
      lite_free_at: None,
      software: Some(Cow::Borrowed(DEFAULT_SOFTWARE)),
      ext_ip_mapper: None,
      pending_local_credentials: None,
      candidate_types: None,
      urls: Vec::new(),
    }
  }
}

/// The agent's copies of the TURN passwords are overwritten when its cold state is dropped (its
/// ICE passwords are in `ErasedCredentials`).
impl Drop for AgentCold {
  fn drop(&mut self) {
    erase_url_passwords(&mut self.urls);
  }
}

impl AgentCold {
  fn is_default_empty(&self) -> bool {
    self.previous_media_path.is_none()
      && self.retired_media_path.is_none()
      && self.previous_media_path_type.is_none()
      && self.retired_media_path_type.is_none()
      && self.declined_nominations.is_empty()
      && self.nomination_proposal.is_none()
      && self.nomination_started.is_none()
      && self.preselected_pair.is_none()
      && self.preselected_consent_at.is_none()
      && self.unpaired_remotes.is_empty()
      && self.early_requests.is_empty()
      && self.failure_held.is_none()
      && self.pinned_local_addr.is_none()
      && self.configured_ta.is_none()
      && self.rank_plan.is_empty()
      && self.rank_plan_groups.is_empty()
      && self.lite_free_at.is_none()
      && matches!(&self.software, Some(Cow::Borrowed(s)) if *s == DEFAULT_SOFTWARE)
      && self.ext_ip_mapper.is_none()
      && self.pending_local_credentials.is_none()
      && self.candidate_types.is_none()
      && self.urls.is_empty()
  }
}

/// Tests set a field in place; the agent itself replaces whole values, which erases the old.
#[cfg(test)]
impl std::ops::DerefMut for ErasedCredentials {
  fn deref_mut(&mut self) -> &mut Credentials {
    &mut self.0
  }
}

impl Drop for ErasedCredentials {
  fn drop(&mut self) {
    zeroize::Zeroize::zeroize(&mut self.0.pwd);
  }
}

#[derive(Default, Clone)]
pub(crate) struct UfragPwd {
  pub(crate) local_credentials: ErasedCredentials,
  pub(crate) remote_credentials: Option<ErasedCredentials>,
}

/// RFC 8445 Section 7.3: "the agent MUST consider the username to be valid if it consists of
/// two values separated by a colon, where the first value is equal to the username fragment
/// generated by the agent".
fn assert_inbound_username(m: &Message, local_ufrag: &str) -> Result<()> {
  let mut username = Username::new(ATTR_USERNAME, String::new());
  username.get_from(m)?;

  let text = username.to_string();
  match text.split_once(':') {
    Some((first, _)) if first == local_ufrag => Ok(()),
    _ => Err(Error::Other(format!(
      "{:?} expected({}:<remote fragment>) actual({})",
      Error::ErrMismatchUsername,
      local_ufrag,
      username,
    ))),
  }
}

/// The comprehension-required attributes the ICE usage understands: STUN's own and ICE's
/// (RFC 8445 Section 16.1). A request with another one is answered 420 (Unknown Attribute), a
/// response with one is discarded (RFC 8489 Section 6.3). ICE-CONTROLLED, ICE-CONTROLLING and
/// libwebrtc's NOMINATION are comprehension-optional.
fn ice_known_attributes() -> Vec<AttrType> {
  let mut known = stun::attributes::STUN_ATTRIBUTES.to_vec();
  known.extend([ATTR_PRIORITY, ATTR_USE_CANDIDATE]);
  known
}

/// What a received message is refused with, as the error the agent reports.
fn rejection_error(rejection: &stun::validated::Rejection) -> Error {
  use stun::validated::Rejection;
  match rejection {
    Rejection::IntegrityMismatch => Error::ErrIntegrityMismatch,
    Rejection::IntegrityMissing => Error::ErrAttributeNotFound,
    Rejection::FingerprintMissing | Rejection::FingerprintMismatch => {
      Error::ErrFingerprintMismatch
    }
    other => Error::Other(other.to_string()),
  }
}

/// Most remote candidates an agent holds. Browsers signal a few dozen at most; each one is paired
/// with every local candidate, so an unbounded list is quadratic work for whoever sends it.
pub(crate) const MAX_REMOTE_CANDIDATES: usize = 256;

/// Most mDNS (`.local`) remote candidates waiting on a query at once.
pub(crate) const MAX_PENDING_MDNS_QUERIES: usize = 32;

fn assert_inbound_message_integrity(
  m: &mut Message,
  key: &[u8],
  crypto: &dyn RTCCrypto,
) -> Result<()> {
  MessageIntegrity::check(m, key, crypto)
}

/// The SOFTWARE attribute the agent sends unless configured otherwise
/// ([`AgentConfig::software`]).
pub const DEFAULT_SOFTWARE: &str =
  concat!("rtci-ice ", env!("CARGO_PKG_VERSION"));

/// What the agent reports to its caller.
#[non_exhaustive]
pub enum Event {
  /// The agent's connection state changed.
  ConnectionStateChange(ConnectionState),
  /// A new pair was selected, carrying the local and remote candidates.
  ///
  /// Media should be sent on this pair from now on.
  SelectedCandidatePairChange(Box<Candidate>, Box<Candidate>),
  /// The pair data already went on before the nomination
  /// ([`AgentConfig::send_data_before_nomination`]: it was announced with
  /// [`Event::SelectedCandidatePairChange`]) was selected by the nomination (RFC 8445
  /// Section 8.1.1), local and remote candidate: the pair in use did not change, so no
  /// second `SelectedCandidatePairChange` comes; it is now nominated.
  SelectedCandidatePairNominated(Box<Candidate>, Box<Candidate>),
  /// Emitted when the ICE role switches due to a role conflict (RFC 8445 §7.3.1.1).
  /// The bool is `true` if the agent is now controlling, `false` if now controlled.
  RoleChange(bool),
  /// A local candidate is signalled differently from now on and has to be conveyed to the
  /// peer again: its mDNS name was lost to another host (RFC 6762 Section 9) and it has a
  /// new one. The candidate keeps its id.
  LocalCandidateRenamed(Box<Candidate>),
  /// Two lite agents, this one controlling, and more than one candidate pair: the agent
  /// chose this pair (local, remote), and RFC 8445 Section 8.2 has the controlling agent
  /// "send an updated candidate list to reconcile different agents selecting different
  /// candidate pairs": an updated candidate exchange with these two candidates only.
  LiteCandidateUpdate(Box<Candidate>, Box<Candidate>),
  /// A candidate pair (local, remote) was put on the agent's list of pairs: formed from a
  /// local and a remote candidate, from a peer's request, or as the valid pair a response
  /// produced (webrtc-extensions 7, `icecandidatepairadd`).
  CandidatePairAdded(Box<Candidate>, Box<Candidate>),
  /// A candidate pair (local, remote) left the agent's list: another pair took its place
  /// on a full checklist, an ICE restart dropped the pairs, or the application removed it
  /// with [`Agent::remove_candidate_pair`] (webrtc-extensions 7, `icecandidatepairremove`).
  CandidatePairRemoved(Box<Candidate>, Box<Candidate>),
  /// With [`AgentConfig::candidate_pair_proposals`]: the controlling agent picked this pair
  /// (local, remote) to nominate and waits for [`Agent::resolve_nomination_proposal`]
  /// (webrtc-extensions 7, `icecandidatepairnominate`).
  CandidatePairNominationProposed(Box<Candidate>, Box<Candidate>),
  /// A check (or consent request) on this pair (local, remote) ended without a response
  /// that passed its integrity check, and at least one response arrived that failed it:
  /// RFC 8489 Section 9.1.4 has the transaction signal "an integrity protection violation"
  /// instead of a timeout. The pair fails as it would on a timeout; the event says why.
  IntegrityViolation(Box<Candidate>, Box<Candidate>),
  /// A lite agent freed this local candidate (RFC 8445 Section 8.3.2: "A lite
  /// implementation can free candidates that did not become selected candidates as soon as
  /// ICE processing has reached the Completed state"): it did not become the selected pair's,
  /// its pairs are gone (each with `CandidatePairRemoved`), checks and data that reach it are
  /// dropped unanswered, and no later description of this session signals it. The agent keeps
  /// the candidate itself, and the next ICE restart (which keeps the local candidates unless
  /// told otherwise) takes it back into the new generation: the socket under it stays open
  /// as long as the application means to restart on it. See
  /// [`Agent::set_lite_keeps_unselected_candidates`].
  LocalCandidateFreed(Box<Candidate>),
}

/// An [`Event`] together with the instant its condition was observed at.
///
/// The agent's events are produced inside `handle_read` / `handle_timeout` / `close`, all of
/// which know the time, but they are consumed from `poll_event`, which does not. Carrying the
/// instant in the payload means the consumer is *told* when the condition happened rather than
/// having to retain an instant of its own and guess — the same channel `TaggedBytesMut` already
/// provides on the read path.
pub struct TaggedEvent {
  /// When the condition this event reports was observed.
  pub now: Instant,
  /// The event itself.
  pub event: Event,
}

/// What ended the checks of an agent that reports `Disconnected` instead of `Failed` because
/// the indication that there are no more candidates is missing (W3C webrtc-pc 5.6.4: "failed"
/// needs the transport to have "finished gathering, received an indication that there are no
/// more remote candidates"; until then, "disconnected": it "has finished checking all
/// existing candidates pairs and not found a connection (or consent checks [RFC7675] once
/// successful, have now failed), but it is still gathering and/or waiting for additional
/// remote candidates"). See [`Agent::set_failed_without_end_of_candidates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldFailure {
  /// The checking timeout (`disconnected_timeout + failed_timeout`) passed with nothing left
  /// that could produce a selected pair.
  CheckingTimeout,
  /// Consent expired on the pair in use, selected or, before the nomination, the one data
  /// goes on (RFC 7675 Section 5.1), and no pair is left to check.
  ConsentExpired,
  /// The nomination failed (RFC 8445 Section 7.2.5.3.4, `FailedNomination::FailChecklist`):
  /// the checklist is Failed.
  NominationFailed,
}

/// The addresses and transport data is sent on and accepted from. See [`Agent::media_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPath {
  /// The bound local address (a candidate's base).
  pub local_addr: SocketAddr,
  /// The remote candidate's address.
  pub peer_addr: SocketAddr,
  /// UDP or TCP.
  pub transport_protocol: TransportProtocol,
}

/// The pair data arrived on. See [`Agent::data_path`].
#[derive(Debug, Clone, Copy)]
pub enum DataPath<'a> {
  /// The path data is sent on: the selected pair's ([`Agent::media_path`]).
  InUse,
  /// Another valid pair: its local and remote candidates.
  Valid(&'a Candidate, &'a Candidate),
}

/// Represents the ICE agent.
pub struct Agent {
  pub(crate) crypto_provider: Arc<dyn RTCCryptoProvider>,
  pub(crate) tie_breaker: u64,
  /// [`AgentConfig::new_tie_breaker_on_restart`].
  pub(crate) new_tie_breaker_on_restart: bool,
  pub(crate) is_controlling: bool,
  pub(crate) lite: bool,

  pub(crate) start_time: Instant,

  pub(crate) connection_state: ConnectionState,
  pub(crate) last_connection_state: ConnectionState,

  //pub(crate) started_ch_tx: Mutex<Option<broadcast::Sender<()>>>,
  pub(crate) ufrag_pwd: UfragPwd,

  pub(crate) local_candidates: Vec<Candidate>,
  pub(crate) remote_candidates: Vec<Candidate>,
  pub(crate) candidate_pairs: Vec<CandidatePair>,
  pub(crate) nominated_pair: Option<usize>,
  /// [`AgentConfig::candidate_pair_proposals`].
  pub(crate) candidate_pair_proposals: bool,
  pub(crate) selected_pair: Option<usize>,
  /// Cached [`MediaPath`] for the currently selected (or preselected) pair so per-packet
  /// `media_path()` / `data_path()` avoid indexing `candidate_pairs`, `local_candidates`,
  /// and `remote_candidates`. Updated whenever `selected_pair`, `preselected_pair`, or
  /// candidate addresses mutate.
  pub(crate) cached_selected_media_path: Option<MediaPath>,
  /// Monotonic counter bumped whenever `selected_pair`, `preselected_pair`, or any candidate
  /// display/exposure input to `get_selected_candidate_pair` mutates.
  pub(crate) selected_pair_version: u64,
  /// Whether a pair was selected in this ICE session (since the last `start`): Section 12.1
  /// lets data go on a valid pair only "before selected pairs have been produced".
  pub(crate) selection_produced: bool,
  /// The credentials and consent state that go with `previous_media_path`.
  pub(crate) previous_generation: Option<Box<PreviousGeneration>>,
  /// The session an ICE restart replaced, while that restart can be taken back
  /// ([`Agent::apply_restart_revertible`]).
  pub(crate) restart_undo: Option<Box<restart_undo::RestartUndo>>,

  /// The open STUN transactions: one per check in flight, the consent requests, and the
  /// cancelled ones still waiting out their timeout.
  pub(crate) pending_binding_requests: Vec<BindingRequest>,
  /// The triggered-check queue (RFC 8445 Section 6.1.4.1), FIFO, a pair named by its local
  /// and remote candidate.
  pub(crate) triggered_queue: VecDeque<(usize, usize)>,
  /// Ta, the pacing of checks (Section 6.1.4.2), and when the next check may start.
  pub(crate) ta: Duration,
  pub(crate) next_check_at: Instant,
  /// The most pairs on the checklist (Section 6.1.2.5).
  pub(crate) max_candidate_pairs: usize,
  /// The peer signalled end-of-candidates for this generation (RFC 8838 Section 14).
  pub(crate) remote_end_of_candidates: bool,
  /// Local gathering is complete for this generation (RFC 8838 Section 13).
  pub(crate) local_gathering_complete: bool,
  /// The peer's descriptions say it can trickle candidates (`a=ice-options:trickle`). When
  /// they do not, its description held every candidate it has (W3C webrtc-pc 5.6.4: the
  /// indication that there are no more remote candidates can be given "by
  /// canTrickleIceCandidates being set to false"). See [`Agent::set_remote_trickles`].
  pub(crate) remote_trickles: bool,
  /// See [`Agent::set_failed_without_end_of_candidates`]. Off by default.
  pub(crate) failed_without_end_of_candidates: bool,

  // the following variables won't be changed after init_with_defaults()
  pub(crate) max_binding_requests: u16,
  pub(crate) host_acceptance_min_wait: Duration,
  pub(crate) srflx_acceptance_min_wait: Duration,
  pub(crate) prflx_acceptance_min_wait: Duration,
  pub(crate) relay_acceptance_min_wait: Duration,
  // How long connectivity checks can fail before the ICE Agent
  // goes to disconnected
  pub(crate) disconnected_timeout: Duration,
  // How long connectivity checks can fail before the ICE Agent
  // goes to failed
  pub(crate) failed_timeout: Duration,
  // The basic period of the consent checks (RFC 7675 Section 5.1), at least 5 seconds.
  // 0 means never
  pub(crate) keepalive_interval: Duration,
  /// When the next consent request goes out on the selected pair: the last one plus an
  /// interval drawn from 0.8 to 1.2 times the period. `None` until a pair is selected.
  pub(crate) next_consent_at: Option<Instant>,
  /// When the oldest consent request that no response has followed was sent. `None` while
  /// the peer answers. The agent is `Disconnected` once this is `disconnected_timeout` old.
  pub(crate) consent_unanswered_since: Option<Instant>,
  // How often should we run our internal taskLoop to check for state changes when connecting
  pub(crate) check_interval: Duration,
  pub(crate) checking_duration: Instant,
  pub(crate) last_checking_time: Instant,
  /// The latest instant the agent was given (construction, `handle_read`, `handle_timeout`):
  /// what the candidate-pair events of a call that is not given one are tagged with.
  pub(crate) clock: Instant,
  // When set, a connectivity check has been requested and must be run on the next
  // `handle_timeout`. Checks are deferred (rather than run inline) so that adding a
  // candidate can never re-enter `contact()` and mutate agent state - e.g. transition
  // to `Failed` and drop candidates - while a caller still holds indices into the
  // candidate vectors. See issue #88.
  pub(crate) force_candidate_contact: bool,

  pub(crate) mdns: Option<Box<Mdns>>,
  pub(crate) mdns_state: Option<Box<AgentMdnsState>>,

  pub(crate) mdns_mode: MulticastDnsMode,
  /// [`AgentConfig::multicast_dns_fail_closed`].
  pub(crate) mdns_fail_closed: bool,
  /// [`AgentConfig::multicast_dns_publishing`], or what [`Agent::set_multicast_dns_publishing`]
  /// set since.
  pub(crate) mdns_publishing: MulticastDnsPublishing,
  /// [`AgentConfig::multicast_dns_expose_known_public_addresses`].
  pub(crate) mdns_expose_known_public: bool,
  /// [`AgentConfig::multicast_dns_expose_temporary_ipv6_addresses`].
  pub(crate) mdns_expose_temporary_ipv6: bool,
  /// Which ICE generation the agent is in: one more at each applied restart (the first one
  /// made by `new`).
  pub(crate) ice_generation: u64,

  pub(crate) network_types: Vec<NetworkType>,

  /// Which remote addresses checks may be sent to. See [`remote_policy`].
  pub(crate) remote_policy: RemotePolicy,

  /// The peer is a lite implementation (RFC 8445 Section 6.1.1; set by the using protocol).
  pub(crate) remote_lite: bool,
  /// The `LiteCandidateUpdate` event of this generation was raised.
  pub(crate) lite_update_raised: bool,
  /// Two lite agents, controlled: the updated candidate exchange of this generation was
  /// taken ([`Agent::replace_remote_candidates`]).
  pub(crate) lite_update_taken: bool,
  /// Which of several nominations the controlled agent uses.
  pub(crate) nomination_acceptance: NominationAcceptance,
  /// What a nomination that times out leads to.
  pub(crate) failed_nomination: FailedNomination,
  pub(crate) pacing_group: Option<Arc<PacingGroup>>,
  /// The controlling agent's consent checks carry USE-CANDIDATE (libwebrtc).
  pub(crate) nominate_on_consent_checks: bool,
  /// How long a consent request waits for its response.
  pub(crate) consent_response_wait: ConsentResponseWait,
  /// Error responses to unauthenticated requests, or nothing.
  pub(crate) unauthenticated_requests: UnauthenticatedRequests,
  /// The token bucket of those error responses: tokens left, and when it was last filled.
  pub(crate) unauthenticated_response_tokens: u32,
  pub(crate) unauthenticated_response_refill: Instant,
  /// The integrity attribute of the request being answered: its responses carry the same one
  /// and no other (RFC 8489 Section 9.1.3).
  pub(crate) answer_integrity: IntegrityAlgorithm,
  /// Data only from the selected pair's remote address (not RFC 8445 Section 12.2).
  pub(crate) data_from_selected_pair_only: bool,
  /// Data on the best valid pair before a pair is selected (RFC 8445 Section 12.1).
  pub(crate) send_data_before_nomination: bool,
  /// [`AgentConfig::hold_local_candidates_until_conveyed`].
  pub(crate) hold_local_candidates_until_conveyed: bool,
  /// [`AgentConfig::path_mtu`].
  pub(crate) path_mtu: Option<usize>,
  /// [`Agent::set_lite_keeps_unselected_candidates`].
  pub(crate) lite_keeps_unselected_candidates: bool,

  /// Cold restart/lite/NAT/plan/rare-STUN state, lazily allocated.
  pub(crate) cold: Option<Box<AgentCold>>,

  pub(crate) write_outs: VecDeque<TaggedBytesMut>,
  pub(crate) event_outs: VecDeque<TaggedEvent>,
}

/// What [`Agent::mdns_name_for`] decided for a host candidate.
enum MdnsHostName {
  /// Publish it under this name.
  Hide(String),
  /// Keep its address.
  Literal,
  /// The name cannot be registered (no mDNS for the address's family, or too many names
  /// are published already): the candidate takes this name, which is not published, and so
  /// keeps its address private.
  Unpublished(String),
  /// The name cannot be registered and the agent fails closed
  /// ([`AgentConfig::multicast_dns_fail_closed`]): no candidate.
  Withhold,
}

/// RFC 8839 section 5.4: `ice-ufrag` is 4 to 256 `ice-char`s and `ice-pwd` 22 to 256, with
/// "at least 24 bits" and "at least 128 bits of randomness"; an agent "MUST NOT send" a ufrag
/// longer than 32 characters. Credentials the application supplies are held to that (the
/// generated ones are 16 and 32 letters): too short is too few bits, other characters or a
/// longer value are invalid.
pub(crate) fn check_local_credentials(ufrag: &str, pwd: &str) -> Result<()> {
  let ice_chars = |value: &str| {
    value
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
  };
  if ufrag.len() < 4 || ufrag.len() * 8 < 24 {
    return Err(Error::ErrLocalUfragInsufficientBits);
  }
  if pwd.len() < 22 || pwd.len() * 8 < 128 {
    return Err(Error::ErrLocalPwdInsufficientBits);
  }
  if ufrag.len() > 32 || !ice_chars(ufrag) {
    return Err(Error::ErrLocalUfragInvalid);
  }
  if pwd.len() > 256 || !ice_chars(pwd) {
    return Err(Error::ErrLocalPwdInvalid);
  }
  Ok(())
}

impl Agent {
  /// Creates a new Agent.
  ///
  /// The crypto provider is supplied by the caller; this crate never resolves a default.
  /// Builds an agent whose clock starts at `now`.
  ///
  /// `now` is a constructor argument rather than an `AgentConfig` field because it is a value
  /// consumed once at construction, not a setting that persists for the agent's lifetime — and
  /// because `Instant` has no `Default`, so a config field would force `AgentConfig` to drop
  /// `#[derive(Default)]` and break every `..Default::default()` in its 31 call sites.
  pub fn new(
    now: Instant,
    config: Arc<AgentConfig>,
    crypto_provider: Arc<dyn RTCCryptoProvider>,
  ) -> Result<Self> {
    let tie_breaker = match config.tie_breaker {
      Some(tie_breaker) => tie_breaker,
      None => generate_tie_breaker(crypto_provider.random())?,
    };

    let mdns_mode = config.multicast_dns_mode;
    let mut mdns_local_name = config.multicast_dns_local_name.clone();
    if !mdns_local_name.is_empty() {
      if !is_valid_local_mdns_name(&mdns_local_name) {
        return Err(Error::ErrInvalidMulticastDnshostName);
      }
    } else if mdns_mode == MulticastDnsMode::QueryAndGather {
      mdns_local_name = generate_multicast_dns_name();
    }

    let mdns_options = MdnsOptions {
      first_query_delay: config.multicast_dns_first_query_delay.unwrap_or(true),
      multi_question_delay: config
        .multicast_dns_multi_question_delay
        .unwrap_or(true),
      destination_reported: config.multicast_dns_destination_reported,
      unicast_response: config.multicast_dns_unicast_response,
      rate_limit: config.multicast_dns_rate_limit.clone(),
    };
    // In `QueryOnly` mode (the default), defer creating the `Mdns` state machine until a
    // `.local` remote candidate or port-5353 datagram arrives, keeping idle ICE agents free
    // of mDNS queues and timers.
    let mdns = if mdns_mode == MulticastDnsMode::QueryAndGather {
      create_multicast_dns(
        now,
        mdns_mode,
        &mdns_local_name,
        &config.multicast_dns_local_ip,
        &config.multicast_dns_query_timeout,
        mdns_options.clone(),
      )
      .unwrap_or_else(|err| {
        // Opportunistic mDNS: If we can't open the connection, that's ok: we
        // can continue without it.
        warn!("Failed to initialize mDNS {mdns_local_name}: {err}");
        None
      })
      .map(Box::new)
    } else {
      None
    };

    let candidate_types_slice: &[CandidateType] =
      if config.candidate_types.is_empty() {
        DEFAULT_CANDIDATE_TYPES
      } else {
        &config.candidate_types
      };

    if config.lite
      && (candidate_types_slice.len() != 1
        || candidate_types_slice[0] != CandidateType::Host)
    {
      return Err(Error::ErrLiteUsingNonHostCandidates);
    }

    if !config.urls.is_empty()
      && !contains_candidate_type(
        CandidateType::ServerReflexive,
        candidate_types_slice,
      )
      && !contains_candidate_type(CandidateType::Relay, candidate_types_slice)
    {
      return Err(Error::ErrUselessUrlsProvided);
    }

    let ext_ip_mapper =
      config.init_ext_ip_mapping(mdns_mode, candidate_types_slice)?;

    let mdns_state = if !mdns_local_name.is_empty()
      || config.multicast_dns_local_ip.is_some()
      || config.multicast_dns_query_timeout.is_some()
      || !is_default_agent_mdns_options(&mdns_options)
    {
      Some(Box::new(AgentMdnsState {
        mdns_query_timeout: config.multicast_dns_query_timeout,
        mdns_options,
        mdns_local_name,
        mdns_local_ip: config.multicast_dns_local_ip,
        ..AgentMdnsState::default()
      }))
    } else {
      None
    };

    let custom_candidate_types = (candidate_types_slice
      != DEFAULT_CANDIDATE_TYPES)
      .then(|| candidate_types_slice.to_vec());
    let software: Option<Cow<'static, str>> = match &config.software {
      None => Some(Cow::Borrowed(DEFAULT_SOFTWARE)),
      Some(s) if s.is_empty() => None,
      Some(s) if s == DEFAULT_SOFTWARE => Some(Cow::Borrowed(DEFAULT_SOFTWARE)),
      Some(s) => Some(Cow::Owned(s.clone())),
    };
    let is_default_software =
      matches!(&software, Some(Cow::Borrowed(s)) if *s == DEFAULT_SOFTWARE);
    let cold = if custom_candidate_types.is_some()
      || !config.urls.is_empty()
      || ext_ip_mapper.is_some()
      || config.ta.is_some()
      || !is_default_software
    {
      let mut c = AgentCold::default();
      c.configured_ta = config.ta;
      c.software = software;
      c.ext_ip_mapper = ext_ip_mapper;
      c.candidate_types = custom_candidate_types;
      c.urls = config.urls.clone();
      Some(Box::new(c))
    } else {
      None
    };

    let mut agent = Self {
      crypto_provider,
      tie_breaker,
      // Set once the first `restart` below has initialised the agent: that one is not
      // an ICE restart, and the configured tiebreaker must survive it.
      new_tie_breaker_on_restart: false,
      is_controlling: config.is_controlling,
      lite: config.lite,

      start_time: now,

      nominated_pair: None,
      candidate_pair_proposals: config.candidate_pair_proposals,
      selected_pair: None,
      cached_selected_media_path: None,
      selected_pair_version: 0,
      selection_produced: false,
      previous_generation: None,
      restart_undo: None,
      candidate_pairs: vec![],

      connection_state: ConnectionState::New,

      //started_ch_tx: MuteSome(started_ch_tx)),

      //won't change after init_with_defaults()
      max_binding_requests: if let Some(max_binding_requests) =
        config.max_binding_requests
      {
        max_binding_requests
      } else {
        DEFAULT_MAX_BINDING_REQUESTS
      },
      host_acceptance_min_wait: if let Some(host_acceptance_min_wait) =
        config.host_acceptance_min_wait
      {
        host_acceptance_min_wait
      } else {
        DEFAULT_HOST_ACCEPTANCE_MIN_WAIT
      },
      srflx_acceptance_min_wait: if let Some(srflx_acceptance_min_wait) =
        config.srflx_acceptance_min_wait
      {
        srflx_acceptance_min_wait
      } else {
        DEFAULT_SRFLX_ACCEPTANCE_MIN_WAIT
      },
      prflx_acceptance_min_wait: if let Some(prflx_acceptance_min_wait) =
        config.prflx_acceptance_min_wait
      {
        prflx_acceptance_min_wait
      } else {
        DEFAULT_PRFLX_ACCEPTANCE_MIN_WAIT
      },
      relay_acceptance_min_wait: if let Some(relay_acceptance_min_wait) =
        config.relay_acceptance_min_wait
      {
        relay_acceptance_min_wait
      } else {
        DEFAULT_RELAY_ACCEPTANCE_MIN_WAIT
      },

      // How long connectivity checks can fail before the ICE Agent
      // goes to disconnected
      disconnected_timeout: if let Some(disconnected_timeout) =
        config.disconnected_timeout
      {
        disconnected_timeout
      } else {
        DEFAULT_DISCONNECTED_TIMEOUT
      },

      // How long connectivity checks can fail before the ICE Agent
      // goes to failed
      failed_timeout: if let Some(failed_timeout) = config.failed_timeout {
        failed_timeout
      } else {
        DEFAULT_FAILED_TIMEOUT
      },

      // The basic period of the consent checks; 0 means never. RFC 7675 Section 5.1:
      // "Implementations MUST NOT set the period between checks to less than 4 seconds",
      // and each interval is 0.8 to 1.2 times the basic period, so the basic period is
      // at least 5 seconds.
      keepalive_interval: match config.keepalive_interval {
        Some(ZERO_DURATION) => ZERO_DURATION,
        Some(keepalive_interval) => {
          keepalive_interval.max(DEFAULT_KEEPALIVE_INTERVAL)
        }
        None => DEFAULT_KEEPALIVE_INTERVAL,
      },

      // How often should we run our internal taskLoop to check for state changes when connecting
      check_interval: if config.check_interval == Duration::from_secs(0) {
        DEFAULT_CHECK_INTERVAL
      } else {
        config.check_interval
      },
      next_consent_at: None,
      consent_unanswered_since: None,
      checking_duration: now,
      last_checking_time: now,
      clock: now,
      force_candidate_contact: false,
      last_connection_state: ConnectionState::Unspecified,

      mdns,
      mdns_state,

      mdns_mode,
      mdns_fail_closed: config.multicast_dns_fail_closed,
      mdns_publishing: config.multicast_dns_publishing,
      mdns_expose_known_public: config
        .multicast_dns_expose_known_public_addresses,
      mdns_expose_temporary_ipv6: config
        .multicast_dns_expose_temporary_ipv6_addresses,
      ice_generation: 0,

      ufrag_pwd: UfragPwd::default(),

      local_candidates: vec![],
      remote_candidates: vec![],

      pending_binding_requests: vec![],
      triggered_queue: VecDeque::new(),
      // RFC 8445 Section 14.2: 50 ms by default, never under 5 ms.
      ta: config.ta.unwrap_or(DEFAULT_TA).max(MIN_TA),
      next_check_at: now,
      max_candidate_pairs: config
        .max_candidate_pairs
        .unwrap_or(DEFAULT_MAX_CANDIDATE_PAIRS)
        .max(1),
      remote_end_of_candidates: false,
      local_gathering_complete: false,
      remote_trickles: true,
      failed_without_end_of_candidates: false,

      network_types: config.network_types.clone(),

      remote_policy: RemotePolicy {
        allow_loopback: config.allow_loopback_remote_candidates,
        allow_link_local: config.allow_link_local_remote_candidates,
        filter: config.remote_address_filter.clone(),
        address: config.address_policy.clone(),
      },

      remote_lite: false,
      lite_update_raised: false,
      lite_update_taken: false,
      nomination_acceptance: config.nomination_acceptance,
      failed_nomination: config.failed_nomination,
      pacing_group: config.pacing_group.clone(),
      nominate_on_consent_checks: config.nominate_on_consent_checks,
      consent_response_wait: config.consent_response_wait,
      unauthenticated_requests: config.unauthenticated_requests,
      unauthenticated_response_tokens: MAX_UNAUTHENTICATED_RESPONSE_BURST,
      unauthenticated_response_refill: now,
      answer_integrity: IntegrityAlgorithm::Sha1,
      data_from_selected_pair_only: config.data_from_selected_pair_only,
      send_data_before_nomination: config.send_data_before_nomination,
      hold_local_candidates_until_conveyed: config
        .hold_local_candidates_until_conveyed,
      path_mtu: config.path_mtu,
      lite_keeps_unselected_candidates: false,

      cold,

      write_outs: VecDeque::new(),
      event_outs: VecDeque::new(),
    };

    // Restart is also used to initialize the agent for the first time
    if let Err(err) = agent.restart(
      now,
      config.local_ufrag.clone(),
      config.local_pwd.clone(),
      false,
    ) {
      let _ = agent.close();
      return Err(err);
    }
    agent.new_tie_breaker_on_restart = config.new_tie_breaker_on_restart;

    Ok(agent)
  }

  #[inline]
  pub(crate) fn mdns_state(&self) -> Option<&AgentMdnsState> {
    self.mdns_state.as_deref()
  }

  #[inline]
  pub(crate) fn mdns_state_mut(&mut self) -> &mut AgentMdnsState {
    self
      .mdns_state
      .get_or_insert_with(|| Box::new(AgentMdnsState::default()))
  }

  #[inline]
  pub(crate) fn cold(&self) -> Option<&AgentCold> {
    self.cold.as_deref()
  }

  #[inline]
  pub(crate) fn cold_mut(&mut self) -> &mut AgentCold {
    self
      .cold
      .get_or_insert_with(|| Box::new(AgentCold::default()))
  }

  #[inline]
  pub(crate) fn maybe_drop_cold(&mut self) {
    if self
      .cold
      .as_deref()
      .is_some_and(AgentCold::is_default_empty)
    {
      self.cold = None;
    }
  }

  #[inline]
  pub(crate) fn maybe_drop_mdns_state(&mut self) {
    if self
      .mdns_state
      .as_deref()
      .is_some_and(AgentMdnsState::is_default_empty)
    {
      self.mdns_state = None;
    }
  }

  #[inline]
  pub(crate) fn software(&self) -> Option<&str> {
    match self.cold() {
      Some(cold) => cold.software.as_deref(),
      None => Some(DEFAULT_SOFTWARE),
    }
  }

  #[inline]
  pub(crate) fn candidate_types(&self) -> &[CandidateType] {
    self
      .cold()
      .and_then(|c| c.candidate_types.as_deref())
      .unwrap_or(DEFAULT_CANDIDATE_TYPES)
  }

  #[inline]
  pub(crate) fn preselected_pair(&self) -> Option<usize> {
    self.cold().and_then(|c| c.preselected_pair)
  }

  #[inline]
  pub(crate) fn previous_media_path(&self) -> Option<MediaPath> {
    self.cold().and_then(|c| c.previous_media_path)
  }

  #[inline]
  pub(crate) fn failure_held(&self) -> Option<HeldFailure> {
    self.cold().and_then(|c| c.failure_held)
  }

  #[inline]
  pub(crate) fn has_early_requests(&self) -> bool {
    self.cold().is_some_and(|c| !c.early_requests.is_empty())
  }

  #[inline]
  pub(crate) fn has_pending_mdns_queries(&self) -> bool {
    self
      .mdns_state()
      .is_some_and(|m| !m.mdns_queries.is_empty())
  }

  /// Adds a new local candidate that the caller conveys to the peer with this call (trickles
  /// it, or writes it into the description it sends): the agent pairs it at once.
  ///
  /// RFC 8838 Section 10: "A Trickle ICE agent MUST NOT pair a local candidate until it has
  /// been trickled to the remote party." A caller that gathers a candidate before it can
  /// convey it adds it with [`Agent::add_unconveyed_local_candidate`] and tells the agent
  /// with [`Agent::local_candidate_conveyed`] when it has.
  ///
  /// With [`AgentConfig::hold_local_candidates_until_conveyed`] this is
  /// [`Agent::add_unconveyed_local_candidate`].
  pub fn add_local_candidate(&mut self, c: Candidate) -> Result<bool> {
    let hold = self.hold_local_candidates_until_conveyed;
    self.add_gathered_local_candidate(c, hold)
  }

  /// Adds a new local candidate that is not conveyed to the peer yet: the agent holds it,
  /// answers checks that reach it, and pairs it once [`Agent::local_candidate_conveyed`]
  /// (or [`Agent::all_local_candidates_conveyed`]) says it has been trickled (RFC 8838
  /// Section 10). Otherwise as [`Agent::add_local_candidate`]; a server-reflexive candidate
  /// the agent adds next to it for a 1:1 NAT mapping is held too.
  pub fn add_unconveyed_local_candidate(
    &mut self,
    c: Candidate,
  ) -> Result<bool> {
    self.add_gathered_local_candidate(c, true)
  }

  /// The local candidate `id` has been conveyed to the peer: it is paired now with the
  /// remote candidates known (RFC 8838 Section 10, steps 2 and 3). Returns whether the
  /// agent held such a candidate unconveyed.
  pub fn local_candidate_conveyed(&mut self, id: &str) -> bool {
    let Some(local_index) = self
      .local_candidates
      .iter()
      .position(|c| c.unconveyed && c.id() == id)
    else {
      return false;
    };
    self.convey_local_candidate(local_index);
    true
  }

  /// Every local candidate the agent holds has been conveyed to the peer (a description
  /// listing them was applied, say): each one held unconveyed is paired now.
  pub fn all_local_candidates_conveyed(&mut self) {
    for local_index in 0..self.local_candidates.len() {
      if self.local_candidates[local_index].unconveyed {
        self.convey_local_candidate(local_index);
      }
    }
  }

  /// RFC 8839 Sections 4.2.5, 4.3.3 and 5.3: the answer carries `a=ice-mismatch` for the
  /// data stream this agent serves (the offer arrived at the peer with a default destination
  /// that no candidate matched), so "ICE procedures MUST NOT be used for this data stream".
  /// The agent stops: no more checks or consent requests, no candidates, state `Failed`.
  /// The RFC 3264 fallback the RFC then calls for (media to the `m=` / `c=` destination
  /// without checks) is not taken: a WebRTC endpoint sends nothing without consent (RFC
  /// 7675 Section 5.1), so the stream ends with the agent. Returns whether the agent was
  /// running.
  pub fn stop_for_ice_mismatch(&mut self, now: Instant) -> bool {
    if matches!(
      self.connection_state,
      ConnectionState::Failed | ConnectionState::Closed
    ) {
      return false;
    }
    warn!(
      "[{}]: the answer says ice-mismatch: ICE is not used for this stream",
      self.get_name()
    );
    self.update_connection_state(Some(now), ConnectionState::Failed);
    true
  }

  /// Whether the local candidate `id` is held unconveyed (and so unpaired).
  pub fn is_local_candidate_unconveyed(&self, id: &str) -> bool {
    self
      .local_candidates
      .iter()
      .any(|c| c.unconveyed && c.id() == id)
  }

  fn convey_local_candidate(&mut self, local_index: usize) {
    self.local_candidates[local_index].unconveyed = false;
    self.pair_local_candidate(local_index);
  }

  /// Pairs a conveyed local candidate with every remote candidate it can be paired with.
  fn pair_local_candidate(&mut self, local_index: usize) {
    if self.local_candidates[local_index].held_from_pairing() {
      return;
    }
    for remote_index in 0..self.remote_candidates.len() {
      if self.local_candidates[local_index]
        .can_pair_with(&self.remote_candidates[remote_index])
      {
        self.add_pair(local_index, remote_index);
      }
    }
    self.request_connectivity_check();
  }

  fn add_gathered_local_candidate(
    &mut self,
    c: Candidate,
    unconveyed: bool,
  ) -> Result<bool> {
    self.note_public_address(&c);
    self.take_local_candidate(c, unconveyed)
  }

  /// The ICE generation a local candidate added now belongs to: the next one while a
  /// restart is staged (see `add_gathered_local_candidate`'s `staged`).
  fn local_candidate_generation(&self) -> u64 {
    self.ice_generation + u64::from(self.has_pending_restart())
  }

  /// draft-ietf-mmusic-mdns-ice-candidates Section 3.1.2.2: "If the STUN response returns
  /// the same value as the local IP address, this indicates the address is in fact public".
  /// With [`AgentConfig::multicast_dns_expose_known_public_addresses`] in `QueryAndGather`,
  /// a server-reflexive candidate the application adds whose address is its base's records
  /// that base as public for this generation, when the base is the address of a host
  /// candidate the agent holds (its own interface: a STUN server cannot name another) and
  /// a global unicast address.
  fn note_public_address(&mut self, c: &Candidate) {
    if !self.mdns_expose_known_public
      || self.mdns_mode != MulticastDnsMode::QueryAndGather
      || c.candidate_type() != CandidateType::ServerReflexive
    {
      return;
    }
    let Some(base) = c
      .related_address()
      .and_then(|related| related.address.parse::<IpAddr>().ok())
    else {
      return;
    };
    if c.addr().ip() != base || !crate::mdns::is_global_unicast(base) {
      return;
    }
    let own_interface = self.local_candidates.iter().any(|h| {
      h.candidate_type() == CandidateType::Host && h.addr().ip() == base
    });
    if !own_interface {
      return;
    }
    let generation = self.local_candidate_generation();
    debug!(
      "[{}]: {} shown public by a server-reflexive candidate (generation {})",
      self.get_name(),
      base,
      generation
    );
    self
      .mdns_state_mut()
      .mdns_known_public
      .record(base, generation);
  }

  /// draft-ietf-mmusic-mdns-ice-candidates Section 3.1.1 step 1: whether the host candidate
  /// `c` is "safe to expose" under one of the two opt-in settings, and so keeps its
  /// address in `QueryAndGather`: a global unicast address (never anything
  /// [`crate::mdns::is_global_unicast`] refuses) that the gathering before this generation
  /// showed public ([`AgentConfig::multicast_dns_expose_known_public_addresses`]), or that
  /// the application marked as an RFC 4941 temporary IPv6 address
  /// ([`AgentConfig::multicast_dns_expose_temporary_ipv6_addresses`]).
  fn exposes_host_address(&self, c: &Candidate) -> bool {
    self.exposes_address(c.addr().ip(), self.local_candidate_generation())
  }

  /// [`Agent::exposes_host_address`] for an address and a generation.
  fn exposes_address(&self, ip: IpAddr, generation: u64) -> bool {
    if !crate::mdns::is_global_unicast(ip) {
      return false;
    }
    let known_public = self.mdns_expose_known_public
      && self
        .mdns_state()
        .is_some_and(|m| m.mdns_known_public.exposes(ip, generation));
    let temporary = self.mdns_expose_temporary_ipv6
      && matches!(ip, IpAddr::V6(v6) if self.mdns_state().is_some_and(|m| m.temporary_ipv6_addresses.contains(&v6)));
    known_public || temporary
  }

  /// A restart that keeps the local candidates hands them to the new generation, which is
  /// a new gathering phase (draft-ietf-mmusic-mdns-ice-candidates Section 3.1.2.2): with
  /// one of the exposure settings in `QueryAndGather`, each kept host candidate takes the
  /// form the new generation gives its address (its address, or its name again), as one
  /// gathered anew would. A kept server-reflexive candidate that becomes redundant with an
  /// unwrapped host candidate (RFC 8445 Section 5.1.3), or a kept candidate equal to one
  /// gathered while the restart was staged, is dropped; one whose name can no longer be
  /// registered under `multicast_dns_fail_closed` is withheld.
  fn reevaluate_kept_host_candidates(&mut self) {
    if self.mdns_mode != MulticastDnsMode::QueryAndGather
      || !(self.mdns_expose_known_public || self.mdns_expose_temporary_ipv6)
    {
      return;
    }
    let generation = self.ice_generation;
    let mut index = 0;
    while index < self.local_candidates.len() {
      let c = &self.local_candidates[index];
      if c.candidate_type() != CandidateType::Host {
        index += 1;
        continue;
      }
      let (ip, network_type) = (c.addr().ip(), c.network_type());
      let named = c.address().ends_with(".local");
      let address = if self.exposes_address(ip, generation) {
        (named).then(|| ip.to_string())
      } else if !named {
        match self.mdns_name_for(ip, network_type) {
          MdnsHostName::Hide(name) | MdnsHostName::Unpublished(name) => {
            Some(name)
          }
          MdnsHostName::Literal => None,
          MdnsHostName::Withhold => {
            let withheld = &mut self.mdns_state_mut().mdns_withheld;
            if !withheld.contains(&ip) {
              withheld.push(ip);
            }
            self.local_candidates.remove(index);
            continue;
          }
        }
      } else {
        None
      };
      let Some(address) = address else {
        index += 1;
        continue;
      };
      self.local_candidates[index].address = address;
      self.bump_selected_pair_version();
      let c = &self.local_candidates[index];
      let duplicate = self
        .local_candidates
        .iter()
        .enumerate()
        .any(|(other, o)| other != index && o.equal(c));
      if duplicate {
        self.local_candidates.remove(index);
        continue;
      }
      if !c.address().ends_with(".local") {
        let (addr, tcp_type) = (c.addr(), c.tcp_type());
        let redundant = |o: &Candidate| {
          o.candidate_type() == CandidateType::ServerReflexive
            && o.network_type() == network_type
            && o.tcp_type() == tcp_type
            && o.addr() == addr
            && o.base_addr() == addr
        };
        let before = self.local_candidates[..index]
          .iter()
          .filter(|o| redundant(o))
          .count();
        self.local_candidates.retain(|o| !redundant(o));
        index -= before;
      }
      index += 1;
    }
  }

  /// Marks the local addresses that are RFC 4941 temporary IPv6 addresses (replacing what
  /// was marked before). The operating system knows which they are, the engine cannot tell
  /// from the bits: the application (`rtci-stream-driver`'s `PeerDriver` does it from the
  /// interface list) says so before it adds their host candidates. Only with
  /// [`AgentConfig::multicast_dns_expose_temporary_ipv6_addresses`] in `QueryAndGather`
  /// does it change anything: host candidates added afterwards on a marked address that is
  /// a global unicast address keep the address (draft-ietf-mmusic-mdns-ice-candidates
  /// Section 3.1.2.3). Candidates added before keep their form.
  pub fn set_temporary_ipv6_addresses(&mut self, addresses: Vec<Ipv6Addr>) {
    if addresses.is_empty() {
      if let Some(m) = self.mdns_state.as_deref_mut() {
        m.temporary_ipv6_addresses.clear();
      }
      self.maybe_drop_mdns_state();
    } else {
      self.mdns_state_mut().temporary_ipv6_addresses = addresses;
    }
  }

  /// The STUN / TURN servers the application gathers with now (`AgentConfig::urls` at
  /// first). When the set differs from the one before (credentials aside), what gatherings
  /// showed about public addresses is discarded (draft-ietf-mmusic-mdns-ice-candidates
  /// Section 3.1.2.2: "if the set of STUN servers changes, any cached information SHOULD be
  /// discarded, as the new set may return different results").
  pub fn set_ice_servers(&mut self, urls: Vec<Url>) {
    fn key(url: &Url) -> (String, String, u16, String) {
      (
        url.scheme.to_string(),
        url.host.to_ascii_lowercase(),
        url.port,
        url.proto.to_string(),
      )
    }
    let mut before: Vec<_> = self
      .cold()
      .map(|c| c.urls.as_slice())
      .unwrap_or(&[])
      .iter()
      .map(key)
      .collect();
    let mut after: Vec<_> = urls.iter().map(key).collect();
    before.sort();
    before.dedup();
    after.sort();
    after.dedup();
    if before != after
      && self
        .mdns_state()
        .is_some_and(|m| !m.mdns_known_public.is_empty())
    {
      debug!(
        "[{}]: the STUN / TURN servers changed: public addresses forgotten",
        self.get_name()
      );
      if let Some(m) = self.mdns_state.as_deref_mut() {
        m.mdns_known_public.clear();
      }
      self.maybe_drop_mdns_state();
    }
    if let Some(cold) = self.cold.as_deref_mut() {
      erase_url_passwords(&mut cold.urls);
      cold.urls = urls;
    } else if !urls.is_empty() {
      self.cold_mut().urls = urls;
    }
    self.maybe_drop_cold();
  }

  fn take_local_candidate(
    &mut self,
    mut c: Candidate,
    unconveyed: bool,
  ) -> Result<bool> {
    // Filter by network type if network_types is configured
    if !self.network_types.is_empty() {
      let candidate_network_type = c.network_type();
      if !self.network_types.contains(&candidate_network_type) {
        debug!(
          "Ignoring local candidate with network type {:?} (not in configured network types: {:?})",
          candidate_network_type, self.network_types
        );
        return Ok(false);
      }
    }

    // Filter by candidate type if candidate_types is configured.
    let candidate_type = c.candidate_type();
    let candidate_types = self.candidate_types();
    if !candidate_types.is_empty() && !candidate_types.contains(&candidate_type)
    {
      debug!(
        "Ignoring local candidate with type {:?} (not in configured candidate types: {:?})",
        candidate_type, candidate_types
      );
      return Ok(false);
    }

    // RFC 8839 section 5.1: "rel-addr and rel-port ... MUST be present for server
    // reflexive, peer-reflexive and relayed candidates". A local one given without its
    // related address would be signalled as `raddr  rport 0`: it is refused.
    if matches!(
      candidate_type,
      CandidateType::ServerReflexive
        | CandidateType::Relay
        | CandidateType::PeerReflexive
    ) && c
      .related_address()
      .is_none_or(|related| related.address.is_empty())
    {
      return Err(Error::ErrLocalCandidateWithoutRelatedAddress);
    }

    if c.candidate_type() == CandidateType::Host
      && self.mdns_mode == MulticastDnsMode::QueryAndGather
      && !c.address.ends_with(".local")
      && !self.exposes_host_address(&c)
    {
      match self.mdns_name_for(c.addr().ip(), c.network_type()) {
        MdnsHostName::Hide(name) => {
          trace!("mDNS hides local ip {} with local name {}", c.address, name);
          c.address = name;
        }
        MdnsHostName::Literal => {}
        MdnsHostName::Unpublished(name) => {
          // draft-ietf-mmusic-mdns-ice-candidates Section 3.1.1: "the ICE agent
          // SHOULD still provide mDNS candidates in step 6 even if [...] mDNS
          // registration fails in step 4": the candidate goes out under a name
          // that is never published (it does not resolve), so neither its address
          // nor the failure shows.
          warn!(
            "[{}]: local host candidate {} goes out under an unpublished mDNS name: no mDNS for its address family, or {} names already published (the cap)",
            self.get_name(),
            c.address,
            mdns::MAX_LOCAL_NAMES
          );
          c.address = name;
        }
        MdnsHostName::Withhold => {
          // `multicast_dns_fail_closed`: the address is never written, and no
          // candidate the peer cannot resolve is offered either.
          warn!(
            "[{}]: local host candidate {} withheld: its mDNS name cannot be registered (fail closed)",
            self.get_name(),
            c.address
          );
          let ip = c.addr().ip();
          let withheld = &mut self.mdns_state_mut().mdns_withheld;
          if !withheld.contains(&ip) {
            withheld.push(ip);
          }
          return Ok(false);
        }
      }
    }

    // 1:1 NAT (`nat_1to1_ips`): the host candidate is advertised on, or joined by a
    // server-reflexive candidate on, the external address of its local one.
    let nat_srflx = self.apply_nat_1to1(&mut c);

    // A candidate gathered while an ICE restart is staged (the remote restart offer is
    // applied, the answer not yet; or the restart offer is created, not yet applied) is
    // the new generation's: the peer connection announces it with the new credentials
    // (W3C webrtc-pc 5.6: a candidate gathered for a generation whose description is not
    // applied yet waits for it, it is not dropped). The rules below that bind the current
    // session do not apply to it, and the restart keeps it (`apply_restart`).
    let staged = self.has_pending_restart();

    // RFC 8838 Section 13: no candidate follows the end-of-candidates indication of its
    // generation.
    if self.local_gathering_complete && !staged {
      warn!(
        "[{}]: ignoring local candidate {}: gathering was declared complete",
        self.get_name(),
        c
      );
      return Ok(false);
    }
    // RFC 8838 Section 13: "In all cases, an agent MUST NOT trickle any new candidates
    // within an ICE session after nomination of a candidate pair". A candidate gathered
    // after it is not taken (so not announced either); an ICE restart takes it. One
    // gathered for a staged restart is taken but not paired before the restart.
    let awaiting_restart = self.selected_pair.is_some();
    if awaiting_restart && !staged {
      debug!(
        "[{}]: ignoring local candidate {}: a pair has been nominated",
        self.get_name(),
        c
      );
      return Ok(false);
    }

    // RFC 8445 Section 5.2: a lite implementation has only host candidates, "zero or one
    // candidate per IP address": another type, or a second candidate on an address it
    // already has a candidate on, is not taken. RFC 6544 Section 4.4 adds TCP to it: "In
    // the lite mode, for TCP candidates, only passive host candidates are gathered, unless
    // active candidates are needed as the default candidates. Otherwise, the procedures
    // described for lite mode ... also apply to TCP candidates": one candidate per IP
    // address for each of UDP, passive TCP and active TCP (the active one is the default
    // candidate of the updated offer of two lite agents whose offerer connects, Section
    // 6.1, and a lite agent cannot add it later without a restart, RFC 8839 Section
    // 4.4.1.3); no simultaneous-open candidate.
    if self.lite
      && (c.candidate_type() != CandidateType::Host
        || c.tcp_type() == TcpType::SimultaneousOpen
        || self.local_candidates.iter().any(|cand| {
          cand.addr().ip() == c.addr().ip()
            && cand.network_type().is_tcp() == c.network_type().is_tcp()
            && cand.tcp_type() == c.tcp_type()
        }))
    {
      warn!(
        "[{}]: ignoring local candidate {}: a lite agent has one host candidate per IP address",
        self.get_name(),
        c
      );
      return Ok(false);
    }

    for index in 0..self.local_candidates.len() {
      let cand = &self.local_candidates[index];
      let equal = cand.equal(&c);
      // RFC 8445 Section 5.1.3: "A candidate is redundant if and only if its transport
      // address and base equal those of another candidate" (a server-reflexive candidate
      // equal to its host candidate, a relayed one identical to a host candidate). An
      // mDNS host candidate hides its address: a reflexive candidate on that address is
      // not redundant with it (draft-ietf-mmusic-mdns-ice-candidates Section 3.1.2.2).
      let redundant = !equal
        && cand.network_type() == c.network_type()
        && cand.tcp_type() == c.tcp_type()
        && cand.addr() == c.addr()
        && cand.base_addr() == c.base_addr()
        && !cand.addr().ip().is_unspecified()
        && !cand.address().ends_with(".local")
        && !c.address().ends_with(".local")
        && cand.address() == c.address();
      if equal || redundant {
        if redundant {
          debug!(
            "[{}]: ignoring redundant local candidate {} (same address and base as {})",
            self.get_name(),
            c,
            cand
          );
        }
        // Gathered again for a staged restart: the candidate held is the new
        // generation's too.
        if staged {
          self.local_candidates[index].restart_generation = true;
        }
        return Ok(false);
      }
    }

    self.rank_local_candidate(&mut c);

    // With host addresses hidden behind mDNS names, a reflexive or relayed candidate does
    // not give its base away in raddr / rport (mDNS draft Section 3.1.2.2). Nor does a
    // relayed candidate when only relayed candidates are gathered (the W3C "relay" ICE
    // transport policy): RFC 8827 section 6.4, the mechanism that keeps the local
    // addresses from the peer "MUST also suppress the related address".
    let relay_only = self.candidate_types() == [CandidateType::Relay];
    if (self.mdns_mode == MulticastDnsMode::QueryAndGather || relay_only)
      && c.candidate_type() != CandidateType::Host
      && c.related_address().is_some()
    {
      c.hide_related_address = true;
    }

    c.unconveyed = unconveyed;
    c.restart_generation = staged;
    c.awaiting_restart = staged && awaiting_restart;
    self.local_candidates.push(c);
    let local_index = self.local_candidates.len() - 1;

    // RFC 8838 Section 10: a candidate not yet conveyed to the peer is not paired.
    self.pair_local_candidate(local_index);

    if let Some(srflx) = nat_srflx {
      self.take_local_candidate(srflx, unconveyed)?;
    }

    Ok(true)
  }

  /// Adds local candidates gathered together: those without a priority or a rank of their
  /// own are ranked as RFC 8421 Section 4 recommends for a dual-stack host (an IPv6 head
  /// start, then the families alternating; see [`Agent::plan_local_candidate_addresses`]),
  /// around the ranks of the candidates the agent holds, and then each is added as by
  /// [`Agent::add_local_candidate`], whose results are returned in order.
  pub fn add_local_candidates(
    &mut self,
    candidates: Vec<Candidate>,
  ) -> Result<Vec<bool>> {
    let addresses: Vec<IpAddr> = candidates
      .iter()
      .filter(|c| c.priority_override == 0 && c.local_preference_rank.is_none())
      .map(|c| c.base_addr().ip())
      .collect();
    self.plan_local_candidate_addresses(&addresses);
    candidates
      .into_iter()
      .map(|c| self.add_local_candidate(c))
      .collect()
  }

  /// The local addresses of a gathering, before their candidates come one at a time (a
  /// driver binds its sockets, then adds a host candidate for each; the engine adds TCP and
  /// server-reflexive candidates on those addresses later): the candidates on these
  /// addresses (by base) that have neither a priority nor a rank of their own are ranked in
  /// RFC 8421 Section 4's order of the addresses, whatever order they come in.
  ///
  /// RFC 8421 Section 4: "Implementations should prioritize IPv6 candidates by putting some
  /// of them first in the intermingled checklist", `Hi = (N_4 + N_6) / N_4` of them, and then
  /// the families alternate; each family keeps the order given. A priority once signalled
  /// does not change (RFC 8838: a trickled candidate is not trickled again), so the agent
  /// cannot rank a candidate ahead of one it has ranked already: it reserves, in each group
  /// of candidates whose local preferences must differ (RFC 8445 Section 5.1.2.1), one rank
  /// per address of the plan, the group's most preferred free ones, when the group's first
  /// candidate after the plan comes. A candidate on an address outside the plan is ranked as
  /// [`Agent::add_local_candidate`] ranks it, past the reserved ranks. A new plan replaces
  /// the previous one; candidates ranked already keep their ranks.
  ///
  /// One address keeps 65535 (Section 5.1.2.1: "When there is only a single IP address, this
  /// value SHOULD be set to 65535").
  pub fn plan_local_candidate_addresses(&mut self, addresses: &[IpAddr]) {
    let mut unique: Vec<IpAddr> = Vec::new();
    for ip in addresses {
      if !unique.contains(ip) {
        unique.push(*ip);
      }
    }
    if unique.is_empty() {
      if let Some(cold) = self.cold.as_deref_mut() {
        cold.rank_plan.clear();
        cold.rank_plan_groups.clear();
      }
      self.maybe_drop_cold();
      return;
    }
    let cold = self.cold_mut();
    cold.rank_plan =
      crate::candidate::dual_stack_order(unique.len(), |i| unique[i].is_ipv6())
        .into_iter()
        .map(|i| unique[i])
        .collect();
    cold.rank_plan_groups.clear();
  }

  /// Gives a local candidate that has neither a priority nor a rank of its own a local
  /// preference no other local candidate of its type has (RFC 8445 Section 5.1.2.1: "If
  /// there are multiple candidates for a particular component for a particular data stream
  /// that have the same type, the local preference MUST be unique for each one"; RFC 6544
  /// Section 4.2 says the same of a TCP candidate's other-pref).
  ///
  /// A candidate on an address of the plan ([`Agent::plan_local_candidate_addresses`]) takes
  /// the rank reserved for that address: RFC 8421 Section 4's order, IPv6 first. Others are
  /// ranked in the order they are added, the two address families interleaved (RFC 8421
  /// Section 4): the family of the first candidate of a type takes the even ranks, the other
  /// family the odd ones, so neither family's candidates are all checked before the other's.
  /// The first candidate keeps the largest value (65535), as Section 5.1.2.1 asks of an agent
  /// with one address. A priority that has been signalled never changes, which is why a later
  /// candidate cannot go ahead of an earlier one: an application that adds candidates one at
  /// a time and wants RFC 8421's IPv6 head start gives the addresses first
  /// ([`Agent::plan_local_candidate_addresses`]), adds the candidates together
  /// ([`Agent::add_local_candidates`]), or ranks candidates itself with
  /// [`Candidate::set_local_preference_rank`].
  fn rank_local_candidate(&mut self, c: &mut Candidate) {
    if c.priority_override != 0 || c.local_preference_rank.is_some() {
      return;
    }
    let rank = match self.planned_rank(c) {
      Some(rank) => rank,
      None => self.arrival_rank(c),
    };
    c.local_preference_rank = Some(rank);

    // RFC 8445 Section 5.2: "If an ICE lite agent is dual-stack or IPv6-only, the local
    // preference SHOULD be set to the precedence value for IP addresses described in [RFC
    // 6724]" (an IPv4-only lite agent keeps 65535). The precedence takes the high byte, so
    // it orders the candidates, and the rank the low one, so that two candidates of one
    // precedence still have unique priorities (Section 5.2: "each candidate MUST have a
    // unique priority").
    //
    // A TCP candidate keeps RFC 6544 section 4.2's form, "local preference = (2^13) *
    // direction-pref + other-pref", the precedence going into other-pref ("the preference
    // for the particular IP address from which the candidate was obtained"), followed by
    // the rank: an active and a passive candidate on one address must not share a priority
    // (two lite agents pick their pair by it, RFC 8445 Section 8.2, and the controlling
    // one opens the connection of an active-to-passive pair, RFC 6544 Section 6.1).
    if self.lite && self.is_dual_stack_or_ipv6(c) {
      let precedence = rfc6724_precedence(c.addr().ip());
      let local_preference = if c.network_type().is_tcp() {
        (1u16 << 13) * c.tcp_direction_pref()
          + ((u16::from(precedence) << 7) | (127 - rank.min(127)))
      } else {
        (u16::from(precedence) << 8) | (255 - rank.min(255))
      };
      c.priority_override = (u32::from(c.type_preference(c.candidate_type()))
        << 24)
        + (u32::from(local_preference) << 8)
        + 256u32.saturating_sub(u32::from(c.component()));
    }
  }

  /// The ranks taken in `c`'s group: those of the local candidates the agent ranked (or the
  /// application did), a lite agent's ranked candidates included (they carry their priority
  /// as an override).
  fn taken_ranks(&self, group: RankGroup) -> Vec<u16> {
    self
      .local_candidates
      .iter()
      .filter(|other| {
        rank_group(other) == group
          && (other.priority_override == 0
            || other.local_preference_rank.is_some())
      })
      .filter_map(|other| other.local_preference_rank)
      .collect()
  }

  /// The rank the plan ([`Agent::plan_local_candidate_addresses`]) reserved for `c`'s
  /// address in its group, the group's ranks reserved at its first candidate since the plan.
  /// `None` when `c`'s address is not in the plan or its rank was given out.
  fn planned_rank(&mut self, c: &Candidate) -> Option<u16> {
    let (position, plan_len) = {
      let cold = self.cold()?;
      let pos = cold
        .rank_plan
        .iter()
        .position(|ip| *ip == c.base_addr().ip())?;
      (pos, cold.rank_plan.len())
    };
    let group = rank_group(c);
    let has_group = self.cold().is_some_and(|cold| {
      cold.rank_plan_groups.iter().any(|(g, _)| *g == group)
    });
    if !has_group {
      let taken = self.taken_ranks(group);
      let mut reserved = Vec::with_capacity(plan_len);
      let mut rank = 0u16;
      while reserved.len() < plan_len {
        if !taken.contains(&rank) {
          reserved.push(Some(rank));
        }
        rank = rank.checked_add(1)?;
      }
      self.cold_mut().rank_plan_groups.push((group, reserved));
    }
    let (_, reserved) = self
      .cold
      .as_deref_mut()?
      .rank_plan_groups
      .iter_mut()
      .find(|(g, _)| *g == group)?;
    reserved.get_mut(position)?.take()
  }

  /// The rank of a candidate outside the plan: the next free one of its family's parity, past
  /// the ranks the plan reserved in its group.
  fn arrival_rank(&self, c: &Candidate) -> u16 {
    let group = rank_group(c);
    let same_group = |other: &&Candidate| {
      rank_group(other) == group
                // (A lite agent's ranked candidates carry their priority as an override.)
                && (other.priority_override == 0 || other.local_preference_rank.is_some())
    };
    let ranked: Vec<&Candidate> =
      self.local_candidates.iter().filter(same_group).collect();
    let reserved: Vec<u16> = self
      .cold()
      .map(|c| c.rank_plan_groups.as_slice())
      .unwrap_or(&[])
      .iter()
      .filter(|(g, _)| *g == group)
      .flat_map(|(_, ranks)| ranks.iter().flatten().copied())
      .collect();
    let is_v6 = |x: &Candidate| x.network_type().is_ipv6();
    let parity = match ranked.first() {
      Some(first) if is_v6(first) != is_v6(c) => 1u16,
      _ => 0,
    };
    let mut rank = parity;
    while reserved.contains(&rank)
      || ranked
        .iter()
        .any(|other| other.local_preference_rank.unwrap_or(0) == rank)
    {
      match rank.checked_add(2) {
        Some(next) => rank = next,
        None => break,
      }
    }
    rank
  }

  /// RFC 8445 Section 5.2: "If a host is IPv6 or dual stack, the local preference value
  /// SHOULD be set to the precedence value for IP addresses ... If a host is IPv4 only, the
  /// local preference value SHOULD be set to 65535." Whether the host is IPv6 or dual stack
  /// is judged from the candidates the agent holds when `c` is ranked, `c` included (not
  /// from the configured network types, which by default allow IPv6 on any host): an
  /// IPv6 candidate, or an IPv4 one beside held IPv6 ones or beside an IPv6 address of the
  /// gathering's plan ([`Agent::plan_local_candidate_addresses`]).
  ///
  /// Candidates come one at a time, and a signalled priority does not change (re-ranking
  /// would need the candidates conveyed again): an IPv4-only host's candidates keep 65535
  /// (less their rank) after an IPv6 candidate comes; that candidate, and every one after
  /// it, take the precedence form. Priorities stay unique ("each candidate MUST be assigned a
  /// unique priority"): the IPv4-only forms (65535 less the rank for UDP; other-pref 8191
  /// less the rank for TCP) lie above the precedence forms of the same kind (at most
  /// `50 << 8 | 255`; other-pref at most `50 << 7 | 127`).
  fn is_dual_stack_or_ipv6(&self, c: &Candidate) -> bool {
    c.network_type().is_ipv6()
            || self
                .local_candidates
                .iter()
                .any(|other| other.network_type().is_ipv6())
            // A gathering's addresses given beforehand say it too
            // (`plan_local_candidate_addresses`).
            || self
                .cold()
                .is_some_and(|cold| cold.rank_plan.iter().any(IpAddr::is_ipv6))
  }

  /// Applies the 1:1 NAT mapping to a host candidate the application adds. With a `Host`
  /// mapping the candidate's advertised address becomes the external one (its base, the
  /// socket it is bound to, is kept, as an mDNS name keeps it); with a `ServerReflexive`
  /// mapping the server-reflexive candidate to add beside it is returned.
  fn apply_nat_1to1(&self, c: &mut Candidate) -> Option<Candidate> {
    let mapper = self.cold()?.ext_ip_mapper.as_ref()?;
    // An application-added `.local` candidate has no resolved address to map.
    if c.candidate_type() != CandidateType::Host
      || c.addr().ip().is_unspecified()
    {
      return None;
    }
    let local_ip = c.addr().ip();
    let external_ip = match mapper.find_external(local_ip) {
      Ok(ip) => ip,
      Err(_) => {
        warn!(
          "[{}]: 1:1 NAT mapping is enabled but no external IP is found for {}",
          self.get_name(),
          local_ip
        );
        return None;
      }
    };
    if mapper.candidate_type == CandidateType::Host {
      c.address = external_ip.to_string();
      return None;
    }
    let mut srflx = match (CandidateServerReflexiveConfig {
      base_config: CandidateConfig {
        network: c.network.clone(),
        address: external_ip.to_string(),
        port: c.port(),
        component: c.component(),
        ..CandidateConfig::default()
      },
      rel_addr: local_ip.to_string(),
      rel_port: c.port(),
      url: None,
    })
    .new_candidate_server_reflexive()
    {
      Ok(srflx) => srflx,
      Err(err) => {
        warn!(
          "[{}]: cannot make the 1:1 NAT server-reflexive candidate for {}: {}",
          self.get_name(),
          c,
          err
        );
        return None;
      }
    };
    srflx.tcp_type = c.tcp_type();
    Some(srflx)
  }

  /// The name a host candidate on `ip` is published under in `QueryAndGather` mode.
  ///
  /// With a fixed `mdns_local_ip` (the original behaviour), only that IPv4 address is hidden,
  /// behind `mdns_local_name`, for UDP and TCP alike. Without one, every local address gets its
  /// own `<uuid>.local` name, IPv4 and IPv6, as browsers publish host candidates: made when its
  /// first candidate is added, registered with the mDNS responder, reused for the address's
  /// other candidates (and across ICE restarts).
  /// The `.local` name this agent gave the host address `ip` (published or not), if it hid
  /// it behind one.
  pub(crate) fn mdns_name_of_hidden(&self, ip: IpAddr) -> Option<String> {
    let m = self.mdns_state()?;
    if m.mdns_local_ip == Some(ip) {
      return Some(m.mdns_local_name.clone());
    }
    m.mdns_local_names
      .iter()
      .chain(m.mdns_unpublished_names.iter())
      .find(|(i, _)| *i == ip)
      .map(|(_, name)| name.clone())
  }

  fn mdns_name_for(
    &mut self,
    ip: IpAddr,
    network_type: NetworkType,
  ) -> MdnsHostName {
    if let Some(m) = self.mdns_state() {
      if let Some(local_ip) = m.mdns_local_ip {
        let v4 = matches!(network_type, NetworkType::Udp4 | NetworkType::Tcp4);
        return if v4 && local_ip == ip {
          MdnsHostName::Hide(m.mdns_local_name.clone())
        } else {
          MdnsHostName::Literal
        };
      }
      if let Some((_, name)) = m.mdns_local_names.iter().find(|(i, _)| *i == ip)
      {
        return MdnsHostName::Hide(name.clone());
      }
    }
    let name = generate_multicast_dns_name();
    // Section 3.1.1 step 4, register the name: on the network only where the application
    // can send mDNS for the address's family, in a responder that has room for it.
    let registered = self.mdns_publishing.covers(ip)
      && self
        .mdns
        .as_mut()
        .is_some_and(|mdns_conn| mdns_conn.add_local_name(&name, ip));
    if registered {
      self
        .mdns_state_mut()
        .mdns_local_names
        .push((ip, name.clone()));
      return MdnsHostName::Hide(name);
    }
    if self.mdns_fail_closed {
      return MdnsHostName::Withhold;
    }
    if let Some(m) = self.mdns_state()
      && let Some((_, name)) =
        m.mdns_unpublished_names.iter().find(|(i, _)| *i == ip)
    {
      return MdnsHostName::Unpublished(name.clone());
    }
    self
      .mdns_state_mut()
      .mdns_unpublished_names
      .push((ip, name.clone()));
    MdnsHostName::Unpublished(name)
  }

  /// Tells the agent for which address families the application can send mDNS (an mDNS
  /// socket is open; both by default, [`AgentConfig::multicast_dns_publishing`]). In
  /// `QueryAndGather`, the name of a host candidate added afterwards on an address of a
  /// family it cannot send on is not registered (draft-ietf-mmusic-mdns-ice-candidates
  /// Section 3.1.1 step 4 fails): the candidate goes out under an unpublished name, or not
  /// at all with [`AgentConfig::multicast_dns_fail_closed`]. Names registered before stay.
  pub fn set_multicast_dns_publishing(
    &mut self,
    publishing: MulticastDnsPublishing,
  ) {
    self.mdns_publishing = publishing;
  }

  /// Materializes the `QueryOnly` mDNS resolver on first `.local` candidate or mDNS datagram.
  pub(crate) fn ensure_query_mdns(
    &mut self,
    now: Instant,
  ) -> Option<&mut Mdns> {
    if self.mdns.is_none() && self.mdns_mode == MulticastDnsMode::QueryOnly {
      let (local_name, local_ip, query_timeout, options) =
        match self.mdns_state() {
          Some(m) => (
            m.mdns_local_name.as_str(),
            m.mdns_local_ip,
            m.mdns_query_timeout,
            m.mdns_options.clone(),
          ),
          None => ("", None, None, default_agent_mdns_options()),
        };
      match create_multicast_dns(
        now,
        self.mdns_mode,
        local_name,
        &local_ip,
        &query_timeout,
        options,
      ) {
        Ok(Some(mut mdns_conn)) => {
          if let Some(m) = self.mdns_state()
            && !m.mdns_on_link_subnets.is_empty()
          {
            mdns_conn.set_on_link_subnets(m.mdns_on_link_subnets.clone());
          }
          self.mdns = Some(Box::new(mdns_conn));
        }
        Ok(None) => {}
        Err(err) => {
          warn!("Failed to initialize mDNS: {err}");
        }
      }
    }
    self.mdns.as_deref_mut()
  }

  /// Declares, from now on, whether the application hands each mDNS datagram to
  /// `handle_read` with its destination address in `local_addr` (as
  /// [`AgentConfig::multicast_dns_destination_reported`]): the mDNS group's for one that
  /// arrived by multicast (on the link whatever its source, RFC 6762 section 11), the host's
  /// own for a unicast one, the unspecified address when it does not know.
  pub fn set_multicast_dns_destination_reported(&mut self, reported: bool) {
    if reported || self.mdns_state.is_some() {
      self.mdns_state_mut().mdns_options.destination_reported = reported;
      self.maybe_drop_mdns_state();
    }
    if let Some(mdns_conn) = self.mdns.as_mut() {
      mdns_conn.set_destination_reported(reported);
    }
  }

  /// Feeds a datagram received on the host's mDNS socket (local port 5353) together with
  /// the destination address of its IP header, as the driver read it (`IP_PKTINFO`,
  /// `IPV6_PKTINFO`, `IP_RECVDSTADDR`): `224.0.0.251` or `ff02::fb` for one that arrived on
  /// the group, the host's own address for one sent to it by unicast. Otherwise as
  /// `handle_read`, and a datagram that is not the mDNS socket's (its local address is a
  /// local candidate's, or not on port 5353) is read as `handle_read` reads it.
  ///
  /// With the destination known, the mDNS connection applies the RFC 6762 rules that turn
  /// on it, whatever [`AgentConfig::multicast_dns_destination_reported`] says: a query
  /// received by direct unicast is answered as a "QU" question, and only when its source is
  /// on the link (section 5.5); a unicast response is taken only for a recent question that
  /// asked for one (section 6); a response that arrived on the group is on the link whatever
  /// its source (section 11). The link is the one
  /// [`set_multicast_dns_on_link_subnets`](Self::set_multicast_dns_on_link_subnets) gives,
  /// else the scope of the source address.
  pub fn handle_mdns_datagram(
    &mut self,
    msg: TaggedBytesMut,
    destination: IpAddr,
  ) -> Result<()> {
    let mdns_socket = msg.transport.local_addr.port() == mdns::MDNS_PORT
      && self
        .find_local_candidate(
          msg.transport.local_addr,
          msg.transport.transport_protocol,
        )
        .is_none();
    let now = msg.now;
    let result = self.read_datagram(msg, mdns_socket.then_some(destination));
    self.update_preselection(self.clock.max(now));
    result
  }

  /// The host's network may have changed: it woke from sleep, a link came up or changed, an
  /// address changed. The agent's mDNS responder and resolver start over
  /// (`Mdns::network_changed` of rtci-mdns): the address cache is
  /// emptied (RFC 6762 section 10.3, "cache flush on topology change"), and every published
  /// name is probed for again and announced (section 8: "whenever a Multicast DNS responder
  /// starts up, wakes up from sleep, receives an indication of a network interface 'Link
  /// Change' event, or has any other reason to believe that its network connectivity may
  /// have changed in some relevant way, it MUST perform the two startup steps"; section
  /// 10.2: the announcements after reconnection). A no-op without mDNS.
  pub fn multicast_dns_network_changed(&mut self) {
    if let Some(mdns) = self.mdns.as_mut() {
      mdns.network_changed();
    }
  }

  /// Sets the subnets of the link the mDNS socket is on, as (address, prefix length) pairs
  /// (the driver enumerates the interfaces; the agent cannot know their prefixes). RFC 6762
  /// section 5.5: a responder checks "that the source address in the query packet matches
  /// the local subnet for that link (or, in the case of IPv6, the source address has an
  /// on-link prefix) and silently ignore\[s\] the packet if not"; section 11 holds the senders
  /// of answers to the same test. Empty (the default): the scope of the source address
  /// decides (private, shared, link-local and loopback IPv4; link-local, unique-local and
  /// loopback IPv6).
  pub fn set_multicast_dns_on_link_subnets(
    &mut self,
    subnets: Vec<(IpAddr, u8)>,
  ) {
    if let Some(mdns_conn) = self.mdns.as_mut() {
      mdns_conn.set_on_link_subnets(subnets);
    } else if self.mdns_mode == MulticastDnsMode::QueryOnly {
      if subnets.is_empty() {
        if let Some(m) = self.mdns_state.as_deref_mut() {
          m.mdns_on_link_subnets.clear();
        }
        self.maybe_drop_mdns_state();
      } else {
        self.mdns_state_mut().mdns_on_link_subnets = subnets;
      }
    }
  }

  /// Whether the agent withheld the host candidates of `ip` because their mDNS name could
  /// not be registered ([`AgentConfig::multicast_dns_fail_closed`]). The application may
  /// still gather server-reflexive and relayed candidates from that address: they do not
  /// carry it (Section 3.1.2.2).
  pub fn multicast_dns_withholds(&self, ip: IpAddr) -> bool {
    self
      .mdns_state()
      .is_some_and(|m| m.mdns_withheld.contains(&ip))
  }

  /// Adds a new remote candidate.
  pub fn add_remote_candidate(&mut self, c: Candidate) -> Result<bool> {
    // RFC 8838 Section 14: "After an agent has received an end-of-candidates indication,
    // it MUST ignore any newly received candidates for that data stream".
    if self.remote_end_of_candidates {
      warn!(
        "[{}]: ignoring remote candidate {}: it follows end-of-candidates",
        self.get_name(),
        c.address()
      );
      return Ok(false);
    }
    // Bound what the remote description (or a stream of peer-reflexive checks) can make us
    // hold: every remote candidate is paired with every local one, and each `.local` name
    // is an mDNS query kept until it resolves.
    if self.remote_candidates.len() >= MAX_REMOTE_CANDIDATES {
      warn!(
        "[{}]: ignoring remote candidate {}: already holding {} (the cap)",
        self.get_name(),
        c.address(),
        MAX_REMOTE_CANDIDATES
      );
      return Ok(false);
    }

    // The agent has one component (RTP; the engine is rtcp-mux only), and candidates are
    // paired within a component (RFC 8445 Section 6.1.2.2). A peer that also signals each
    // candidate for the RTCP component (pion and webrtc-rs do, with the same address)
    // gets those ignored: held, they could never be paired, and they would stand in the
    // way of the RTP candidate with the same transport address.
    if c.component() != COMPONENT_RTP {
      debug!(
        "[{}]: ignoring remote candidate {} of component {}",
        self.get_name(),
        c.address(),
        c.component()
      );
      return Ok(false);
    }

    // Filter by network type if network_types is configured
    if !self.network_types.is_empty() {
      let candidate_network_type = c.network_type();
      if !self.network_types.contains(&candidate_network_type) {
        debug!(
          "Ignoring remote candidate with network type {:?} (not in configured network types: {:?})",
          candidate_network_type, self.network_types
        );
        return Ok(false);
      }
    }

    // A signalled TCP active candidate has no listening port (RFC 6544 §4.5: port 9): it
    // initiates connections and is reached as the peer-reflexive candidate its checks
    // create on one of our passive candidates. That peer-reflexive one, which carries the
    // connection's real source port, is kept. (RFC 6544 Section 6.2 pairs it with a passive
    // candidate and then prunes "any pair for which the local candidate is a passive TCP
    // candidate".) The agent notes that the peer may dial: its checklist does not fail
    // while that connection may still come. Two lite agents send no checks (RFC 8445
    // Section 6.1.1) and pair without them (Section 8.2): there the active candidate is
    // the remote side of a pair, whose connection the peer opens itself (RFC 6544 Section
    // 6.1); it is taken as a remote candidate, not noted as one only checks could pair.
    if c.tcp_type() == TcpType::Active
      && c.candidate_type() != CandidateType::PeerReflexive
      && !(self.lite && self.remote_lite)
    {
      debug!(
        "Ignoring remote candidate with tcptype active: {}",
        c.address()
      );
      self.note_unpaired_remote(&c);
      return Ok(false);
    }

    // If we have a mDNS Candidate lets fully resolve it before adding it locally
    if c.candidate_type() == CandidateType::Host
      && c.address().ends_with(".local")
    {
      if self.mdns_mode == MulticastDnsMode::Disabled {
        // What the application asked for (`MulticastDnsMode::Disabled`), not a fault:
        // debug, like an unresolved name.
        debug!(
          "[{}]: ignoring remote mDNS candidate {}: mDNS is disabled",
          self.get_name(),
          c.address()
        );
        // Ignored (draft Section 3.2.1, step 5), but the peer's checks from behind
        // the name still teach a peer-reflexive candidate (Section 5.3). (Not with
        // the relay-only policy: see below.)
        if self.candidate_types() != [CandidateType::Relay] {
          self.note_unpaired_remote(&c);
        }
        return Ok(false);
      }

      // draft-ietf-mmusic-mdns-ice-candidates Section 3.2.1, step 2: "If the ICE
      // candidate policy is 'relay', as defined in [RFC8829], ignore the candidate":
      // it could only be paired with a relayed candidate, which Section 3.3.2 forbids,
      // and resolving it would tell the local network who is being called.
      if self.candidate_types() == [CandidateType::Relay] {
        debug!(
          "[{}]: ignoring mDNS candidate {}: relay-only policy",
          self.get_name(),
          c.address()
        );
        return Ok(false);
      }

      if c.candidate_type() != CandidateType::Host {
        return Err(Error::ErrAddressParseFailed);
      }

      if !is_ice_mdns_name(c.address()) {
        warn!(
          "[{}]: ignoring mDNS candidate {}: not a <uuid>.local name",
          self.get_name(),
          c.address()
        );
        // Not resolved (Section 3.2.2), but its checks may come (Section 5.3).
        self.note_unpaired_remote(&c);
        return Ok(false);
      }

      // A name signalled again (the same candidate trickled twice, or repeated in a later
      // description) is not looked up again: its query is pending, or it resolved and
      // the candidate is held.
      if self.mdns_state().is_some_and(|m| {
        m.mdns_queries.values().any(|pending| pending.equal(&c))
      }) || self.remote_candidates.iter().any(|held| held.equal(&c))
      {
        debug!(
          "[{}]: ignoring mDNS candidate {}: already known",
          self.get_name(),
          c.address()
        );
        return Ok(false);
      }

      if self.mdns_state().map_or(0, |m| m.mdns_queries.len())
        >= MAX_PENDING_MDNS_QUERIES
      {
        warn!(
          "[{}]: ignoring mDNS candidate {}: {} queries already pending (the cap)",
          self.get_name(),
          c.address(),
          MAX_PENDING_MDNS_QUERIES
        );
        self.note_unpaired_remote(&c);
        return Ok(false);
      }

      let now = self.clock;
      if let Some(mdns_conn) = self.ensure_query_mdns(now) {
        let query_id = mdns_conn.schedule_query(c.address());
        self.mdns_state_mut().mdns_queries.insert(query_id, c);
      } else {
        // No mDNS connection: the name is never resolved.
        self.note_unpaired_remote(&c);
      }

      return Ok(false);
    }

    Ok(self.trigger_request_connectivity_check(vec![c]) > 0)
  }

  /// Takes remote candidates into the list and pairs them; returns how many are now held.
  fn trigger_request_connectivity_check(
    &mut self,
    remote_candidates: Vec<Candidate>,
  ) -> usize {
    let mut held = 0;
    for c in remote_candidates {
      // Every path that adds a remote candidate comes through here, mDNS-resolved ones
      // included (their query was capped, not the candidate list).
      if self.remote_candidates.len() >= MAX_REMOTE_CANDIDATES {
        warn!(
          "[{}]: ignoring remote candidate {}: already holding {} (the cap)",
          self.get_name(),
          c.address(),
          MAX_REMOTE_CANDIDATES
        );
        continue;
      }
      // RFC 8445 §5.1.1.1: a candidate is a unicast transport address. One that can't be
      // a destination, or that the application's filter or address policy refuses, is
      // never held or paired.
      if !self
        .remote_policy
        .allows_remote(c.addr(), AddressPurpose::RemoteCandidate)
      {
        warn!(
          "[{}]: ignoring remote candidate {}: its address {} is not an allowed destination",
          self.get_name(),
          c.address(),
          c.addr()
        );
        continue;
      }
      // One remote candidate per transport address: a second one could never be told
      // apart from the first by the source of what it sends.
      if let Some(known) = self.remote_candidates.iter().position(|cand| {
        cand.addr() == c.addr() && cand.network_type() == c.network_type()
      }) {
        if self.remote_candidates[known].candidate_type()
          == CandidateType::PeerReflexive
          && c.candidate_type() != CandidateType::PeerReflexive
        {
          self.replace_peer_reflexive_remote_candidate(known, c);
          held += 1;
        }
        continue;
      }
      if !self.remote_candidates.iter().any(|cand| cand.equal(&c)) {
        held += 1;
        self.remote_candidates.push(c);
        self.bump_selected_pair_version();
        let remote_index = self.remote_candidates.len() - 1;

        for local_index in 0..self.local_candidates.len() {
          if !self.local_candidates[local_index].held_from_pairing()
            && self.local_candidates[local_index]
              .can_pair_with(&self.remote_candidates[remote_index])
          {
            self.add_pair(local_index, remote_index);
          }
        }

        self.request_connectivity_check();
      }
    }
    held
  }

  /// RFC 8838 Section 11: a signalled candidate with the address of a peer-reflexive one the
  /// agent learned from a check takes its place. The pairs that candidate is in are kept,
  /// with the signalled priority (and so their place in the checklist), and the candidate
  /// is now paired with the other local candidates too.
  fn replace_peer_reflexive_remote_candidate(
    &mut self,
    remote_index: usize,
    mut c: Candidate,
  ) {
    let learned = &self.remote_candidates[remote_index];
    c.last_sent = learned.last_sent;
    c.last_received = learned.last_received;
    c.last_authenticated = learned.last_authenticated;
    c.last_consent = learned.last_consent;
    // The candidate keeps the identity its pairs are known by: the statistics of a pair
    // (and its packet counters) are keyed by the two candidates' ids, and a pair that is
    // carrying data must not become another pair because its remote candidate was
    // signalled after all.
    c.id = learned.id.clone();
    if c.tcp_type() == TcpType::Unspecified {
      c.tcp_type = learned.tcp_type();
    }
    let priority = c.priority();
    self.remote_candidates[remote_index] = c;
    self.bump_selected_pair_version();
    for index in 0..self.candidate_pairs.len() {
      if self.candidate_pairs[index].remote_index == remote_index {
        let local_index = self.candidate_pairs[index].local_index;
        let foundation = self.pair_foundation(local_index, remote_index);
        let p = &mut self.candidate_pairs[index];
        p.remote_priority = priority;
        p.foundation = foundation;
      }
    }
    for local_index in 0..self.local_candidates.len() {
      if !self.local_candidates[local_index].held_from_pairing()
        && self.local_candidates[local_index]
          .can_pair_with(&self.remote_candidates[remote_index])
      {
        self.add_pair(local_index, remote_index);
      }
    }
    self.request_connectivity_check();
  }

  /// Takes what the mDNS connection has to report: the remote candidates whose names
  /// resolved (returned), the queries that ended without an address, and the local names
  /// lost to another host, which are replaced.
  pub(crate) fn drain_mdns_events(&mut self, now: Instant) -> Vec<Candidate> {
    use mdns::MdnsEvent;

    let mut resolved = vec![];
    let mut lost = vec![];
    if let Some(mdns_conn) = &mut self.mdns {
      while let Some(event) = mdns_conn.poll_event() {
        match event {
          MdnsEvent::QueryAnswered(id, addr) => {
            if let Some(mut c) = self
              .mdns_state
              .as_deref_mut()
              .and_then(|m| m.mdns_queries.remove(&id))
              && c.set_ip(&addr).is_ok()
            {
              debug!(
                "mDNS query id {} answered Candidate {} with resolved_addr {} is added into remote candidates",
                id,
                c,
                c.addr()
              );
              resolved.push(c);
            }
          }
          MdnsEvent::QueryTimeout(id) => {
            if let Some(c) = self
              .mdns_state
              .as_deref_mut()
              .and_then(|m| m.mdns_queries.remove(&id))
            {
              // An expected outcome, not an engine error: a browser hides its
              // host addresses behind `<uuid>.local` names, and on many
              // networks they do not resolve. Logged once per query (its
              // retries log nothing), at debug.
              debug!(
                "mDNS query {} for {} ended without an address; the candidate is ignored",
                id,
                c.address()
              );
              // Unresolved, and ignored (draft Section 3.2.1, step 5); the
              // peer's checks may still come (Section 5.3).
              UnpairedRemote::note(
                &mut self
                  .cold
                  .get_or_insert_with(|| Box::new(AgentCold::default()))
                  .unpaired_remotes,
                &c,
              );
            }
          }
          MdnsEvent::LocalNameConflict(name) => lost.push(name),
          _ => {}
        }
      }
    }
    for name in lost {
      self.replace_local_mdns_name(now, &name);
    }
    resolved
  }

  /// RFC 6762 Section 9: a host that loses a name to another "MUST [...] choose a new
  /// name". The local candidates published under `lost` get a new `<uuid>.local` name,
  /// registered with the responder, and are reported with
  /// [`Event::LocalCandidateRenamed`] so that they are conveyed to the peer again: the
  /// name it holds resolves to the other host, or to nothing.
  fn replace_local_mdns_name(&mut self, now: Instant, lost: &str) {
    let ip = self.mdns_state().and_then(|m| {
      if m.mdns_local_name == lost {
        m.mdns_local_ip
      } else {
        m.mdns_local_names
          .iter()
          .find(|(_, name)| name == lost)
          .map(|(ip, _)| *ip)
      }
    });
    let (Some(ip), Some(mdns_conn)) = (ip, &mut self.mdns) else {
      return;
    };
    let name = generate_multicast_dns_name();
    if !mdns_conn.add_local_name(&name, ip) {
      warn!(
        "[{}]: the mDNS name {} was lost to another host and no new one could be registered",
        self.get_name(),
        lost
      );
      return;
    }
    warn!(
      "[{}]: the mDNS name {} was lost to another host: its candidates are now {}",
      self.get_name(),
      lost,
      name
    );
    if let Some(m) = self.mdns_state.as_deref_mut() {
      if m.mdns_local_name == lost {
        m.mdns_local_name = name.clone();
      }
      for (_, published) in &mut m.mdns_local_names {
        if published == lost {
          *published = name.clone();
        }
      }
    }
    // RFC 8838 section 13: "an agent MUST NOT trickle any new candidates within an ICE
    // session after nomination of a candidate pair", nor after its end-of-candidates. A
    // renamed candidate is a candidate the peer does not have: in a session where none
    // may be conveyed any more, the candidates keep the name they were conveyed with (the
    // path runs on addresses, not names), and the next ICE restart, which conveys a new
    // set, gives them the new one. A candidate of a staged restart is the next session's.
    let conveying_closed = (self.local_gathering_complete
      || self.selected_pair.is_some())
      && !self.has_pending_restart();
    if conveying_closed {
      if let Some(m) = self.mdns_state.as_deref_mut() {
        for (_, deferred) in &mut m.mdns_deferred_renames {
          if deferred == lost {
            *deferred = name.clone();
          }
        }
      }
      if self.local_candidates.iter().any(|c| c.address == lost) {
        warn!(
          "[{}]: the candidates named {} keep that name until an ICE restart: none may be conveyed in this session any more",
          self.get_name(),
          lost
        );
        self
          .mdns_state_mut()
          .mdns_deferred_renames
          .push((lost.to_owned(), name));
      }
      return;
    }
    for c in &mut self.local_candidates {
      if c.address == lost {
        c.address = name.clone();
        self.event_outs.push_back(TaggedEvent {
          now,
          event: Event::LocalCandidateRenamed(Box::new(c.clone())),
        });
      }
    }
  }

  /// The remote mDNS candidates whose names have not resolved yet. They are held by no
  /// pair, but they were submitted: statistics list them (mDNS draft Section 3.3.1).
  pub fn pending_mdns_candidates(&self) -> impl Iterator<Item = &Candidate> {
    self
      .mdns_state
      .as_deref()
      .into_iter()
      .flat_map(|m| m.mdns_queries.values())
  }

  /// Notes a candidate the peer signalled that is not paired but whose checks may still
  /// arrive (see [`UnpairedRemote`]).
  fn note_unpaired_remote(&mut self, c: &Candidate) {
    UnpairedRemote::note(&mut self.cold_mut().unpaired_remotes, c);
  }

  /// Whether a pair can still be formed by a check from the peer (RFC 8445 Section 7.3.1.3)
  /// although every signalled candidate is in: the peer signalled a candidate that is not
  /// paired but can reach one of the local candidates it knows, a `tcptype active` one that
  /// dials a local passive candidate, or a `.local` name the agent did not resolve. RFC 8838
  /// Section 8: "a Trickle ICE agent MUST keep each checklist in the Running state as long as
  /// it expects candidate pairs to be incrementally added to the checklist."
  pub(crate) fn pair_may_come_from_a_peer_check(&self) -> bool {
    self.cold().is_some_and(|cold| {
      cold.unpaired_remotes.iter().any(|remote| {
        self
          .local_candidates
          .iter()
          .any(|local| !local.held_from_pairing() && remote.can_reach(local))
      })
    })
  }

  /// The peer has no more candidates for this generation (an end-of-candidates indication,
  /// RFC 8838 Section 14). Remote candidates signalled after it are ignored, and a checking
  /// agent whose pairs have all failed (or that has none) fails without waiting for its
  /// timeout, once local gathering is complete too and the PAC timer has expired (RFC 8863:
  /// 39.5 s after checking began, with the defaults), unless a check from the peer may still
  /// form a pair (a `tcptype active` candidate of the peer that dials ours, a `.local` name
  /// not resolved): then its timeout ends it. With local gathering complete it is also the
  /// indication W3C webrtc-pc 5.6.4 makes "failed" and "completed" wait for (see
  /// [`Agent::set_failed_without_end_of_candidates`]). An ICE restart starts a new generation.
  pub fn set_remote_end_of_candidates(&mut self) {
    self.remote_end_of_candidates = true;
    self.request_connectivity_check();
  }

  /// RFC 9429 Section 5.7: the local description that began this agent's gathering was
  /// rolled back before any answer ("Any resources or candidates that were allocated by the
  /// abandoned local description are discarded"). Its local candidates go, with the pairs
  /// and what the checks taught; the credentials stay; local gathering starts again with
  /// the candidates added next.
  pub fn discard_gathering(&mut self) {
    self.delete_all_candidates(false);
    self.local_gathering_complete = false;
    self.remote_end_of_candidates = false;
    self.request_connectivity_check();
  }

  /// Local gathering is complete for this generation (RFC 8838 Section 13): no local
  /// candidate is accepted after it. An ICE restart starts a new generation.
  pub fn set_local_gathering_complete(&mut self) {
    self.local_gathering_complete = true;
    self.request_connectivity_check();
  }

  /// Whether the peer's description says it can trickle candidates (`a=ice-options:trickle`,
  /// RFC 9429 Sections 4.1.17 and 5.10), `true` until told otherwise. A peer that cannot
  /// trickle gave all its candidates in its description: W3C webrtc-pc 5.6.4 counts
  /// `canTrickleIceCandidates` false as the indication that there are no more remote
  /// candidates, which "failed" and "completed" need. (Candidates signalled later are still
  /// taken: only an end-of-candidates indication makes the agent ignore them, RFC 8838
  /// Section 14.)
  pub fn set_remote_trickles(&mut self, trickles: bool) {
    self.remote_trickles = trickles;
    self.request_connectivity_check();
  }

  /// Whether the agent reports `Failed` without the indications W3C webrtc-pc 5.6.4 makes
  /// "failed" wait for, once the PAC timer (RFC 8863) has expired. Off by default.
  ///
  /// By default (off) the transport is "failed" only when it "has finished gathering,
  /// received an indication that there are no more remote candidates, finished checking all
  /// candidate pairs, and all pairs have either failed connectivity checks or lost consent":
  /// local gathering complete ([`Agent::set_local_gathering_complete`]) and the peer's
  /// end-of-candidates ([`Agent::set_remote_end_of_candidates`]) or a peer that cannot
  /// trickle ([`Agent::set_remote_trickles`]). Before that, checks that have all failed (the
  /// checking timeout, a failed nomination) or consent that expired make the agent
  /// `Disconnected` ("it is still gathering and/or waiting for additional remote
  /// candidates"); it fails as soon as the indications are in, checks again (`Checking`)
  /// when a new pair is formed, and an ICE restart starts it over. A peer that never sends
  /// its end-of-candidates leaves it `Disconnected` until the application restarts or closes.
  ///
  /// On, the PAC timer serves as the end-of-candidates fallback RFC 8863 Section 5 allows
  /// ("ICE agents MAY use the PAC timer to also serve as an end-of-candidates fallback"):
  /// once it has expired (39.5 s after the checks began, with the defaults; at once for a
  /// lite agent, which has none) those events fail the agent without the indications, as
  /// libwebrtc's transports do.
  pub fn set_failed_without_end_of_candidates(&mut self, enabled: bool) {
    self.failed_without_end_of_candidates = enabled;
    self.request_connectivity_check();
  }

  /// See [`Agent::set_failed_without_end_of_candidates`].
  pub fn failed_without_end_of_candidates(&self) -> bool {
    self.failed_without_end_of_candidates
  }

  /// The peer has no more candidates for this generation: its end-of-candidates indication,
  /// or a description that says it cannot trickle (W3C webrtc-pc 5.6.4).
  pub(crate) fn no_more_remote_candidates(&self) -> bool {
    self.remote_end_of_candidates || !self.remote_trickles
  }

  /// Whether checks that have failed, or consent that was lost, may make the agent `Failed`
  /// at `now` (W3C webrtc-pc 5.6.4 "failed": the transport "has finished gathering, received
  /// an indication that there are no more remote candidates, [...] and either zero local
  /// candidates were gathered or the PAC timer has expired [RFC8863]"): local gathering is
  /// complete and the peer has no more candidates, or
  /// [`Agent::set_failed_without_end_of_candidates`]; and in both cases the PAC timer has
  /// expired or the agent has no local candidate. That holds for consent lost after a
  /// connection too: within the PAC timer the agent is `Disconnected` and fails as it
  /// expires. A lite agent has no PAC timer (RFC 8863 Section 4 is for full agents).
  pub(crate) fn may_report_failed(&self, now: Instant) -> bool {
    let pac_holds = self.pac_running(now) && !self.local_candidates.is_empty();
    !pac_holds
      && ((self.local_gathering_complete && self.no_more_remote_candidates())
        || self.failed_without_end_of_candidates)
  }

  /// The checks have failed (`why`): `Failed` when [`Agent::may_report_failed`], else
  /// `Disconnected` until it does (W3C webrtc-pc 5.6.4).
  pub(crate) fn fail_or_hold(&mut self, now: Instant, why: HeldFailure) {
    if self.may_report_failed(now) {
      self.update_connection_state(Some(now), ConnectionState::Failed);
      return;
    }
    if self.failure_held().is_none() {
      info!(
        "[{}]: {why:?}, but the indication that there are no more candidates is missing (local gathering complete: {}, remote end-of-candidates: {}): disconnected, not failed",
        self.get_name(),
        self.local_gathering_complete,
        self.no_more_remote_candidates()
      );
    }
    self.update_connection_state(Some(now), ConnectionState::Disconnected);
    self.cold_mut().failure_held.get_or_insert(why);
  }

  /// Whether this IP address is one the peer's signalling led to: the address of a candidate
  /// it signalled, or the address a `.local` name it signalled has been resolved to. A
  /// peer-reflexive remote candidate's address may be shown in statistics only then
  /// (draft-ietf-mmusic-mdns-ice-candidates Section 3.3.1: "a peer-reflexive remote
  /// candidate could be constructed from a remote host IP address as a result of an ICE
  /// connectivity check"; before the peer's name resolves, such a candidate would reveal
  /// what the name hides). Once the agent has resolved the name itself, the address is no
  /// news; the mDNS candidate's own entry still shows the name, never the address.
  pub fn is_signalled_remote_ip(&self, ip: IpAddr) -> bool {
    self.remote_candidates.iter().any(|c| {
      c.candidate_type() != CandidateType::PeerReflexive && c.addr().ip() == ip
    })
  }

  /// The local candidates to signal to the peer: the ones the application added (with their
  /// 1:1 NAT companions), not the peer-reflexive ones the agent learned from the mapped
  /// address of a response (RFC 8445 Section 7.2.5.3.1), which need no signalling.
  pub fn get_local_candidates_to_signal(&self) -> Vec<Candidate> {
    self
      .local_candidates
      .iter()
      .filter(|c| {
        c.candidate_type() != CandidateType::PeerReflexive
          && !c.withdrawn
          && !c.freed
      })
      .cloned()
      .collect()
  }

  /// Sets the credentials of the remote agent.
  pub fn set_remote_credentials(
    &mut self,
    remote_ufrag: String,
    remote_pwd: String,
  ) -> Result<()> {
    if remote_ufrag.is_empty() {
      return Err(Error::ErrRemoteUfragEmpty);
    } else if remote_pwd.is_empty() {
      return Err(Error::ErrRemotePwdEmpty);
    }

    self.ufrag_pwd.remote_credentials = Some(
      Credentials {
        ufrag: remote_ufrag,
        pwd: remote_pwd,
      }
      .into(),
    );

    // Checks can start: the pairs formed so far get their initial states (RFC 8445
    // Section 6.1.2.6).
    self.compute_initial_pair_states();

    // Requests answered before these credentials were known are processed on the next
    // `handle_timeout` (RFC 8445 Section 7.3), which is asked for at once.
    self.request_connectivity_check();

    Ok(())
  }

  /// Returns the remote credentials.
  pub fn get_remote_credentials(&self) -> Option<&Credentials> {
    self.ufrag_pwd.remote_credentials.as_deref()
  }

  /// Returns the local credentials.
  /// The credentials to advertise, which is what SDP generation wants.
  ///
  /// Returns credentials staged by [`Agent::generate_restart_credentials`] when an ICE restart
  /// is pending, so an offer carries the new ufrag/pwd. Inbound STUN validation deliberately
  /// does *not* go through here — it reads `local_credentials` directly, so the live session
  /// keeps working until [`Agent::apply_restart`] installs the new pair.
  pub fn get_local_credentials(&self) -> &Credentials {
    self
      .cold()
      .and_then(|c| c.pending_local_credentials.as_ref())
      .unwrap_or(&self.ufrag_pwd.local_credentials)
  }

  /// Queues `CandidatePairRemoved` for every listed pair, before the list is cleared.
  pub(crate) fn announce_all_pairs_removed(&mut self) {
    for index in 0..self.candidate_pairs.len() {
      self.announce_pair(index, false);
    }
  }

  /// The candidate pairs on the agent's list (webrtc-extensions 7 `[[CandidatePairs]]`):
  /// (local, remote), in the order they were formed. A pair the application removed is not
  /// listed.
  pub fn get_candidate_pairs(&self) -> Vec<(Candidate, Candidate)> {
    self
      .candidate_pairs
      .iter()
      .filter(|p| !p.removed)
      .filter_map(|p| {
        Some((
          self.local_candidates.get(p.local_index)?.clone(),
          self.remote_candidates.get(p.remote_index)?.clone(),
        ))
      })
      .collect()
  }

  fn listed_pair(
    &self,
    local: &Candidate,
    remote: &Candidate,
  ) -> Option<usize> {
    self.candidate_pairs.iter().position(|p| {
      !p.removed
        && self
          .local_candidates
          .get(p.local_index)
          .is_some_and(|c| c.equal(local))
        && self
          .remote_candidates
          .get(p.remote_index)
          .is_some_and(|c| c.equal(remote))
    })
  }

  /// The InvalidStateError checks of `selectCandidatePair` / `removeCandidatePair`: the
  /// agent is closed, or its state is new or failed.
  fn check_pair_call_state(&self) -> Result<()> {
    if matches!(
      self.connection_state,
      ConnectionState::New | ConnectionState::Failed | ConnectionState::Closed
    ) {
      return Err(Error::InvalidStateError);
    }
    Ok(())
  }

  /// Whether a nomination proposal waits for [`Self::resolve_nomination_proposal`]
  /// (webrtc-extensions 7 `[[ProposalPending]]`).
  pub fn proposal_pending(&self) -> bool {
    self.cold().is_some_and(|c| c.nomination_proposal.is_some())
  }

  /// Answers the pending nomination proposal: `accept` nominates the pair (a check with
  /// USE-CANDIDATE); otherwise the pair is not nominated and the agent keeps checking
  /// (webrtc-extensions 7, a cancelled `icecandidatepairnominate`). Nothing when no
  /// proposal is pending.
  pub fn resolve_nomination_proposal(&mut self, now: Instant, accept: bool) {
    let Some(pair_index) = self
      .cold
      .as_deref_mut()
      .and_then(|c| c.nomination_proposal.take())
    else {
      return;
    };
    if accept && self.selected_pair.is_none() && self.nominated_pair.is_none() {
      self.candidate_pairs[pair_index].nominate = true;
      self.nominated_pair = Some(pair_index);
      self.enqueue_triggered(pair_index);
    } else if !accept {
      self.cold_mut().declined_nominations.push(pair_index);
    }
    let _ = now;
  }

  /// webrtc-extensions 7 `selectCandidatePair(pair)`: the agent sends data on the pair of
  /// `local` and `remote` from now on; the selected pair changes, with its
  /// `SelectedCandidatePairChange` event, and the state with its event when it was not
  /// connected. Connectivity checks on other pairs stop, as they do once a pair is
  /// selected; consent keeps being checked on this one.
  ///
  /// # Errors
  ///
  /// `InvalidStateError` when the agent is closed, or new or failed; `NotFoundError` when
  /// the pair is not on the list ([`Self::get_candidate_pairs`]).
  pub fn select_candidate_pair(
    &mut self,
    now: Instant,
    local: &Candidate,
    remote: &Candidate,
  ) -> Result<()> {
    self.check_pair_call_state()?;
    let index = self
      .listed_pair(local, remote)
      .ok_or(Error::NotFoundError)?;
    self.clock = self.clock.max(now);
    if self.selected_pair != Some(index) {
      self.nominated_pair = Some(index);
      self.set_selected_pair(Some(now), Some(index));
    }
    Ok(())
  }

  /// webrtc-extensions 7 `removeCandidatePair(pair)`: the agent stops the checks on the
  /// pair of `local` and `remote` (an In-Progress transaction is cancelled, no check is
  /// sent or answered on it any more, data from it is not accepted through it), then
  /// queues `CandidatePairRemoved`. When it was the selected pair the best other valid pair
  /// takes its place, or none: the state then follows consent as for a lost path.
  ///
  /// # Errors
  ///
  /// As [`Self::select_candidate_pair`].
  pub fn remove_candidate_pair(
    &mut self,
    now: Instant,
    local: &Candidate,
    remote: &Candidate,
  ) -> Result<()> {
    self.check_pair_call_state()?;
    let index = self
      .listed_pair(local, remote)
      .ok_or(Error::NotFoundError)?;
    self.remove_pair_at(now, index, true);
    Ok(())
  }

  /// webrtc-extensions 7, the accepted removal of a pair the agent's freeing proposed (a
  /// cancelable `icecandidatepairremove` the application did not cancel): as
  /// [`Self::remove_candidate_pair`], without a second `CandidatePairRemoved` (the proposal
  /// was the event).
  ///
  /// # Errors
  ///
  /// As [`Self::remove_candidate_pair`].
  pub fn remove_proposed_candidate_pair(
    &mut self,
    now: Instant,
    local: &Candidate,
    remote: &Candidate,
  ) -> Result<()> {
    self.check_pair_call_state()?;
    let index = self
      .listed_pair(local, remote)
      .ok_or(Error::NotFoundError)?;
    self.remove_pair_at(now, index, false);
    Ok(())
  }

  /// Forgets the local candidate whose transport address is `addr` (of `protocol`) when it
  /// was never conveyed to the peer, and so never paired (RFC 8838 Section 10): as if it had
  /// not been gathered, so that the same candidate gathered again later is a new one. For a
  /// discarded ICE candidate pool (RFC 9429 Section 4.1.18: "any existing candidates will be
  /// discarded, and new candidates will be gathered"). Not while an ICE restart is staged
  /// (its undo record holds the candidates as they are). Returns whether it was forgotten;
  /// [`Agent::withdraw_local_candidate`] is for a candidate that was conveyed.
  pub fn forget_unconveyed_local_candidate(
    &mut self,
    addr: SocketAddr,
    protocol: TransportProtocol,
  ) -> bool {
    if self.has_pending_restart() || self.restart_undo.is_some() {
      return false;
    }
    let Some(index) = self.local_candidates.iter().position(|c| {
      c.unconveyed
        && c.addr() == addr
        && c.network_type().to_protocol() == protocol
    }) else {
      return false;
    };
    if self.candidate_pairs.iter().any(|p| p.local_index == index)
      || self
        .pending_binding_requests
        .iter()
        .any(|r| r.local_index == index)
      || self.triggered_queue.iter().any(|(l, _)| *l == index)
    {
      return false;
    }
    self.local_candidates.remove(index);
    let shift = |i: &mut usize| {
      if *i > index {
        *i -= 1;
      }
    };
    for p in self.candidate_pairs.iter_mut() {
      shift(&mut p.local_index);
    }
    for r in self.pending_binding_requests.iter_mut() {
      shift(&mut r.local_index);
    }
    for (l, _) in self.triggered_queue.iter_mut() {
      shift(l);
    }
    true
  }

  /// Withdraws the local candidate whose transport address is `addr` (of `protocol`): no
  /// session after the current one has it, and the current one keeps of it only what carries
  /// its data. For a relayed candidate whose allocation is to be let go (its server left the
  /// configuration), which a restart that keeps the local candidates would otherwise carry
  /// into the next session. Returns whether such a candidate was there (and not withdrawn
  /// already).
  ///
  /// What each part of the agent sees, whether or not a restart is staged (credentials
  /// generated, not applied: `get_local_credentials` gives the staged ones):
  ///
  /// | | from the call | after the next `apply_restart` |
  /// |---|---|---|
  /// | the candidate | held, flagged withdrawn | dropped |
  /// | its selected (or nominated) pair in the current session | kept: data and consent go on | gone with the session; the restart's previous media path still runs on it |
  /// | its other pairs in the current session | removed (as `remove_candidate_pair`) | — |
  /// | new pairs with it (remote candidates, checks that reach it) | none | — |
  /// | `get_local_candidates_to_signal` | without it | without it |
  /// | `discard_restart_credentials` | flag kept: the next restart drops it | — |
  /// | `revert_restart` | the session restored as it was when the restart was applied (a withdrawal made after that is undone; the engine withdraws again) | — |
  /// | the candidate gathered again | stays withdrawn | — |
  pub fn withdraw_local_candidate(
    &mut self,
    now: Instant,
    addr: SocketAddr,
    protocol: TransportProtocol,
  ) -> bool {
    let Some(local_index) = self.local_candidates.iter().position(|c| {
      !c.withdrawn
        && c.addr() == addr
        && c.network_type().to_protocol() == protocol
    }) else {
      return false;
    };
    self.local_candidates[local_index].withdrawn = true;
    for index in 0..self.candidate_pairs.len() {
      let pair = &self.candidate_pairs[index];
      if pair.local_index != local_index
        || pair.removed
        || self.selected_pair == Some(index)
        || self.nominated_pair == Some(index)
      {
        continue;
      }
      self.remove_pair_at(now, index, true);
    }
    true
  }

  /// Removes the pair `index` (`remove_candidate_pair`), announced with
  /// `CandidatePairRemoved` when `announce`.
  fn remove_pair_at(&mut self, now: Instant, index: usize, announce: bool) {
    self.clock = self.clock.max(now);
    let pair = self.candidate_pairs[index];
    self.cancel_pair_checks(pair.local_index, pair.remote_index);
    {
      let p = &mut self.candidate_pairs[index];
      p.state = CandidatePairState::Failed;
      p.valid = false;
      p.nominate = false;
      p.triggered = false;
      p.nomination_pending = false;
    }
    if announce {
      self.announce_pair(index, false);
    }
    self.candidate_pairs[index].removed = true;
    if self.nominated_pair == Some(index) {
      self.nominated_pair = None;
    }
    if self.selected_pair == Some(index) {
      let next = self
        .candidate_pairs
        .iter()
        .enumerate()
        .filter(|(_, p)| {
          p.valid && !p.removed && p.state == CandidatePairState::Succeeded
        })
        .max_by_key(|(_, p)| p.priority())
        .map(|(i, _)| i);
      match next {
        Some(next) => {
          self.nominated_pair = Some(next);
          self.set_selected_pair(Some(now), Some(next));
        }
        None => {
          self.selected_pair = None;
          self.bump_selected_pair_version();
          self.request_connectivity_check();
        }
      }
    }
  }

  /// Whether this agent is the controlling one, which decides nomination.
  pub fn role(&self) -> bool {
    self.is_controlling
  }

  /// Sets the role, when the roles are determined (RFC 8445 Section 6.1.1): the agent that
  /// started the ICE processing is controlling, unless exactly one of the two is lite (the
  /// full one is controlling then).
  ///
  /// "Once the roles are determined for a session, they persist throughout the lifetime of
  /// the session": an ICE restart keeps them (the agent does, by itself), and they are
  /// determined again at a restart only when an agent changed between full and lite. A role
  /// conflict is repaired by the agent (Section 7.3.1.1).
  ///
  /// The pairs the agent holds get the priority of the new role (Section 6.1.2.3), and a
  /// nomination that was being made is dropped: only the controlling agent nominates.
  pub fn set_role(&mut self, is_controlling: bool) {
    if self.is_controlling == is_controlling {
      return;
    }
    self.is_controlling = is_controlling;
    for pair in &mut self.candidate_pairs {
      pair.ice_role_controlling = is_controlling;
      pair.nominate = false;
    }
    self.nominated_pair = None;
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.nomination_proposal = None;
      cold.declined_nominations.clear();
    }
  }

  /// The tiebreaker the agent's checks carry (RFC 8445 Section 5.2).
  pub fn tie_breaker(&self) -> u64 {
    self.tie_breaker
  }

  /// A lite agent keeps answering on the local candidates that did not become the selected
  /// pair's (`true`). Off by default: once the selected pair has held for three seconds
  /// (ICE Completed, RFC 8445 Section 8.2), a lite agent frees them (Section 8.3.2: "A lite
  /// implementation can free candidates that did not become selected candidates as soon as
  /// ICE processing has reached the Completed state"; see [`Event::LocalCandidateFreed`]).
  /// Turned on, a wait already running frees nothing. A full agent is not affected.
  pub fn set_lite_keeps_unselected_candidates(&mut self, keep: bool) {
    self.lite_keeps_unselected_candidates = keep;
    if keep && let Some(cold) = self.cold.as_deref_mut() {
      cold.lite_free_at = None;
    }
  }

  /// Whether this agent is a lite implementation.
  pub fn is_lite(&self) -> bool {
    self.lite
  }

  /// Whether the peer is a lite implementation ([`Agent::set_remote_lite`]).
  pub fn is_remote_lite(&self) -> bool {
    self.remote_lite
  }

  /// Two lite agents, this one controlled, with several pairs: the controlling agent's
  /// updated candidate exchange is still to come (RFC 8445 Section 8.2: "ICE processing is
  /// complete after and only after the updated candidate exchange is complete"), and with
  /// it the pair. A TCP connection the controlling agent opened in parallel with that
  /// exchange waits for it (RFC 6544 Section 6.1).
  pub fn awaits_lite_update(&self) -> bool {
    self.lite
      && self.remote_lite
      && !self.is_controlling
      && !self.lite_update_taken
      && self.candidate_pairs.len() > 1
  }

  /// Tells the agent whether the peer is a lite implementation (in SDP, `a=ice-lite`).
  ///
  /// It matters to a lite agent: with a full peer it answers checks and waits for the
  /// nomination; with a lite peer "no connectivity checks are ever sent. Rather, once the
  /// candidates are exchanged, each agent performs the processing described in Section 8
  /// without connectivity checks" (RFC 8445 Section 6.1.1). See
  /// [`Event::LiteCandidateUpdate`] and [`Agent::replace_remote_candidates`].
  pub fn set_remote_lite(&mut self, lite: bool) {
    self.remote_lite = lite;
    self.request_connectivity_check();
  }

  /// Ta, the pacing of connectivity checks in use (RFC 8445 Section 14.2).
  pub fn pacing(&self) -> Duration {
    self.ta
  }

  /// The Ta this agent proposes to its peer, when it is not the default of 50 ms: "If an
  /// agent wants to use a Ta value other than the default value, the agent MUST indicate the
  /// proposed value to its peer during the establishment of the ICE session" (RFC 8445
  /// Section 14.2; in SDP, `a=ice-pacing`, RFC 8839 Section 5.5, in milliseconds).
  pub fn proposed_pacing(&self) -> Option<Duration> {
    self
      .cold()
      .and_then(|c| c.configured_ta)
      .map(|ta| ta.max(MIN_TA))
      .filter(|ta| *ta != DEFAULT_TA)
  }

  /// The peer's proposal for Ta (`None`: it proposed nothing, which is the default, 50 ms).
  /// "Both agents MUST use the higher out of the two proposed values" (RFC 8445 Section
  /// 14.2): from now on Ta is the larger of this agent's own and the peer's.
  ///
  /// Until this is called the agent paces by its own configuration alone: it cannot know
  /// that the peer was told. An application that configures a Ta under 50 ms and never
  /// calls this is pacing faster than the peer agreed to.
  pub fn set_remote_pacing(&mut self, proposed: Option<Duration>) {
    let own = self
      .cold()
      .and_then(|c| c.configured_ta)
      .unwrap_or(DEFAULT_TA);
    self.ta = own.max(proposed.unwrap_or(DEFAULT_TA)).max(MIN_TA);
  }

  /// Two lite agents: replaces the remote candidates with those of an updated candidate
  /// exchange (RFC 8445 Section 8.2: "the controlling agent MUST send an updated candidate
  /// list to reconcile different agents selecting different candidate pairs. ICE processing
  /// is complete after and only after the updated candidate exchange is complete"), and
  /// selects again. Returns `false`, and changes nothing, unless both agents are lite.
  pub fn replace_remote_candidates(
    &mut self,
    now: Instant,
    candidates: Vec<Candidate>,
  ) -> bool {
    self.replace_remote_candidates_pinning(now, candidates, None)
  }

  /// [`Agent::replace_remote_candidates`], with the local side of the pair given: RFC 8839
  /// Section 4.4.2.2, a lite answerer offered `a=remote-candidates` forms the pair from the
  /// offer's default destination and, as its local candidate, the transport address the
  /// attribute names (the controlling agent's remote candidate is this agent's local one).
  /// A pair with a local candidate at `local` is chosen over any other; `None` (or an
  /// address no local candidate has) leaves the choice to the RFC 6724 preference.
  pub fn replace_remote_candidates_pinning(
    &mut self,
    now: Instant,
    candidates: Vec<Candidate>,
    local: Option<SocketAddr>,
  ) -> bool {
    if !(self.lite && self.remote_lite) {
      return false;
    }
    if local.is_some() || self.cold.is_some() {
      self.cold_mut().pinned_local_addr = local;
    }
    self.lite_update_taken = true;
    self.set_selected_pair(Some(now), None);
    self.announce_all_pairs_removed();
    self.candidate_pairs = Vec::new();
    self.nominated_pair = None;
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.nomination_proposal = None;
      cold.declined_nominations.clear();
      cold.unpaired_remotes.clear();
    }
    self.triggered_queue.clear();
    self.remote_candidates.clear();
    self.remote_end_of_candidates = false;
    self.trigger_request_connectivity_check(candidates);
    self.request_connectivity_check();
    true
  }

  /// Replaces the candidate types the agent accepts as local candidates from now on
  /// (`AgentConfig::candidate_types`; empty means the default set).
  ///
  /// Candidates already added stay, and so does the pair in use: a new ICE transport policy
  /// takes effect at the next gathering (RFC 9429, Section 4.1.18; W3C webrtc-pc "set the
  /// configuration": "no action will be taken until the next gathering phase. If a script
  /// wants this to happen immediately, it should do an ICE restart"). The next ICE restart
  /// ([`Agent::apply_restart`]) drops the local candidates of a type no longer allowed, and
  /// does not keep the path in use when its local candidate is of such a type (the W3C
  /// "relay" policy: "The ICE Agent uses only media relay candidates"). A lite agent keeps
  /// host candidates only.
  pub fn set_candidate_types(&mut self, candidate_types: Vec<CandidateType>) {
    if self.lite {
      return;
    }
    let custom = if candidate_types.is_empty()
      || candidate_types == DEFAULT_CANDIDATE_TYPES
    {
      None
    } else {
      Some(candidate_types)
    };
    if custom.is_some() || self.cold.is_some() {
      self.cold_mut().candidate_types = custom;
      self.maybe_drop_cold();
    }
  }

  /// The agent's current connection state.
  pub fn state(&self) -> ConnectionState {
    self.connection_state
  }

  /// Whether a non-STUN datagram on `transport` should be accepted as media.
  ///
  /// Guards against accepting media from an address that has not passed a connectivity check.
  pub fn is_valid_non_stun_traffic(
    &mut self,
    now: Instant,
    transport: TransportContext,
  ) -> bool {
    self.remote_policy.allows_source(transport.peer_addr)
      && self
        .find_local_candidate(
          transport.local_addr,
          transport.transport_protocol,
        )
        .is_some()
      && self.validate_non_stun_traffic(now, transport.peer_addr)
  }

  fn get_timeout_interval(&self) -> Duration {
    let (
      check_interval,
      keepalive_interval,
      disconnected_timeout,
      failed_timeout,
    ) = (
      self.check_interval,
      self.keepalive_interval,
      self.disconnected_timeout,
      self.failed_timeout,
    );
    let mut interval = DEFAULT_CHECK_INTERVAL;

    let mut update_interval = |x: Duration| {
      if x != ZERO_DURATION && (interval == ZERO_DURATION || interval > x) {
        interval = x;
      }
    };

    match self.last_connection_state {
      ConnectionState::New | ConnectionState::Checking => {
        // While connecting, check candidates more frequently
        update_interval(check_interval);
      }
      ConnectionState::Connected | ConnectionState::Disconnected => {
        update_interval(keepalive_interval);
      }
      _ => {}
    };
    // Ensure we run our task loop as quickly as the minimum of our various configured timeouts
    update_interval(disconnected_timeout);
    update_interval(failed_timeout);
    interval
  }

  /// The path data (DTLS, SRTP) is sent on and accepted from: the selected pair's, and
  /// during an ICE restart, until the restart selects a pair, the one the session had when
  /// the restart was applied, if the candidate types allowed then still allow its local
  /// candidate ([`Agent::set_candidate_types`]).
  ///
  /// RFC 8445 Section 9: "during the restart, data can continue to be sent using existing
  /// data sessions". Without it every packet between
  /// `apply_restart` and the first nomination of the new generation was dropped, on both
  /// sides, for as long as the offer/answer exchange took.
  ///
  /// While the controlling agent's nomination is in flight, it is the nominated pair's. That
  /// pair is valid, so Section 12.1 allows it ("An ICE agent MAY send data on any valid pair
  /// before selected pairs have been produced for the data stream"), and it is the pair
  /// the controlled agent selected when the nomination's first request reached it: the peer
  /// sends on it from then on (its DTLS handshake starts), and Section 12.2 asks for that
  /// data to be received ("ICE implementations SHOULD by default be prepared to receive data
  /// on any of the candidates"). Without it, while the responses to the nomination were
  /// lost, the controlling agent dropped everything the peer sent and could answer nothing:
  /// the peer's DTLS retransmissions went unanswered and its timer backed off for nothing,
  /// so that after a few more losses at 10 % the data channel had not opened in 30 seconds.
  ///
  /// With [`AgentConfig::send_data_before_nomination`], and before the first pair is
  /// selected, it is the best valid pair's (Section 12.1).
  #[inline]
  pub fn media_path(&self) -> Option<MediaPath> {
    debug_assert_eq!(
      self.cached_selected_media_path,
      self.compute_selected_media_path()
    );
    if let Some(path) = self.cached_selected_media_path {
      return Some(path);
    }
    self.media_path_fallback()
  }

  #[cold]
  fn media_path_fallback(&self) -> Option<MediaPath> {
    self
      .previous_media_path()
      .or_else(|| self.nominating_media_path())
      .or_else(|| self.valid_media_path())
  }

  /// The path an ICE restart replaced, while data on it is still taken after the restart's
  /// pair was selected (`RETIRED_MEDIA_PATH_GRACE`); nothing is sent on it.
  pub fn retired_media_path(&self) -> Option<MediaPath> {
    self
      .cold()
      .and_then(|c| c.retired_media_path)
      .filter(|(_, until)| self.clock < *until)
      .map(|(path, _)| path)
  }

  /// The path of the valid pair the controlling agent is nominating, before any pair is
  /// selected, while consent on it is fresh: a Binding success response came from its
  /// remote candidate less than the consent expiry ago, as of the newest instant the agent
  /// was given (RFC 7675 Section 5.1: no data once consent has expired). A nomination's
  /// transaction lasts longer than that (39.5 seconds, RFC 8445 Section 14.3).
  fn nominating_media_path(&self) -> Option<MediaPath> {
    if !self.is_controlling || self.selected_pair.is_some() {
      return None;
    }
    let pair_index = self.nominated_pair?;
    let pair = self.candidate_pairs.get(pair_index)?;
    let consent = self.pair_consent(pair_index)?;
    (pair.valid
      && !pair.removed
      && pair.state != CandidatePairState::Failed
      && self.clock.saturating_duration_since(consent) < self.consent_expiry())
    .then(|| self.path_of(pair.local_index, pair.remote_index))
  }

  /// The best valid pair's path, when data may be sent before a pair is selected. A lite
  /// agent has no valid pair before a nomination (Section 12.1.1).
  ///
  /// Only pairs whose local candidate is not relayed carry data before the selection: a
  /// relayed pair carries data once it is selected, when its TURN channel is bound. RFC 8445
  /// Section 7.2.1 has an agent defer binding channels until ICE completes ("it is
  /// RECOMMENDED that the agent defer creation of a TURN channel until ICE completes"), and
  /// without the channel data would go as Send indications, where a 1200-byte DTLS record
  /// exceeds the 1280-byte path MTU RFC 8656 Section 3.7 has a TURN client assume over IPv6
  /// ("the application MUST assume a Path MTU (PMTU) of 1280 bytes"). A relay-only
  /// connection starts its data at the selection, as without this setting.
  fn valid_media_path(&self) -> Option<MediaPath> {
    let pair = &self.candidate_pairs[self.best_pre_selection_pair()?];
    Some(self.path_of(pair.local_index, pair.remote_index))
  }

  /// The pair [`Agent::valid_media_path`] sends on: with
  /// [`AgentConfig::send_data_before_nomination`], the highest-priority valid pair whose
  /// local candidate is not relayed (a learned one counts as its base's type), whose consent
  /// has not expired, and that was not left for its silence (`left_silent`).
  fn best_pre_selection_pair(&self) -> Option<usize> {
    self.best_pre_selection_pair_other_than(None)
  }

  /// [`Agent::best_pre_selection_pair`] among the pairs whose 5-tuple is not `except`'s.
  fn best_pre_selection_pair_other_than(
    &self,
    except: Option<usize>,
  ) -> Option<usize> {
    if !self.send_data_before_nomination {
      return None;
    }
    self
      .candidate_pairs
      .iter()
      .enumerate()
      .filter(|&(index, _)| {
        self.may_carry_data_before_selection(index)
          && except.is_none_or(|except| !self.same_five_tuple(except, index))
      })
      // The first of equal priorities, as `get_best_valid_candidate_pair`.
      .fold(None, |best: Option<(usize, u64)>, (index, p)| match best {
        Some((_, priority)) if priority >= p.priority() => best,
        _ => Some((index, p.priority())),
      })
      .map(|(index, _)| index)
  }

  /// A pair [`Agent::best_pre_selection_pair`] may choose: one that may be kept in reserve
  /// for data before the selection (`may_back_up_data_before_selection`) and, unless it is
  /// the pair in use, with no evidence that its consent is lost (`consent_lost_evidence`, the
  /// rule the nomination follows too: a consent request on it unanswered for
  /// `disconnected_timeout` or until its consent expired). RFC 7675 Section 5.1: no data on a
  /// 5-tuple without consent; W3C webrtc-pc 5.6.4: "connected" holds while a working pair is
  /// available, and a backup found silent is not one. The pair in use is judged by
  /// `validate_preselected_pair` (`Disconnected`, then its expiry), as before.
  fn may_carry_data_before_selection(&self, index: usize) -> bool {
    let in_use = self
      .preselected_pair()
      .is_some_and(|in_use| self.same_five_tuple(in_use, index));
    self.may_back_up_data_before_selection(index)
      && (in_use || !self.consent_lost_evidence(index, self.clock))
  }

  /// A pair whose consent is worth keeping for data before the selection (`backup_pairs`):
  /// valid, not removed, its local candidate not relayed, its consent not expired, and not
  /// left for its silence. A backup whose request went unanswered is still checked until its
  /// consent expires: one lost request does not end it.
  fn may_back_up_data_before_selection(&self, index: usize) -> bool {
    let p = &self.candidate_pairs[index];
    p.state == CandidatePairState::Succeeded
            && p.valid
            && !p.removed
            && self.path_local_type(p.local_index) != CandidateType::Relay
            // RFC 7675 Section 5.1: no data once consent has expired.
            && self.consent_alive(index, self.clock)
            && !self.left_silent(index)
  }

  /// Consent on the pair's 5-tuple was given less than the consent expiry before `now`.
  fn consent_alive(&self, index: usize, now: Instant) -> bool {
    self.pair_consent(index).is_some_and(|consent| {
      now.saturating_duration_since(consent) < self.consent_expiry()
    })
  }

  /// The pair (its 5-tuple) was left before the selection because its consent requests went
  /// unanswered (`CandidatePair::left_silent_at`), and no response on it has given consent
  /// since.
  fn left_silent(&self, pair_index: usize) -> bool {
    let left = (0..self.candidate_pairs.len())
      .filter(|&other| self.same_five_tuple(pair_index, other))
      .filter_map(|other| self.candidate_pairs[other].left_silent_at)
      .max();
    left.is_some_and(|left| {
      self
        .pair_consent(pair_index)
        .is_none_or(|consent| consent <= left)
    })
  }

  /// The type of the local candidate [`Agent::media_path`] leaves from, found the way
  /// `media_path` finds the path. A learned (peer-reflexive) local candidate is of its base's
  /// type: its packets leave from that candidate's base (RFC 8445 Section 7.2.5.3.1).
  fn media_path_local_type(&self) -> Option<CandidateType> {
    if let Some(pair_index) =
      self.get_selected_pair().or_else(|| self.preselected_pair())
    {
      return Some(
        self.path_local_type(self.candidate_pairs[pair_index].local_index),
      );
    }
    if let Some(cold) = self.cold()
      && cold.previous_media_path.is_some()
    {
      return cold.previous_media_path_type;
    }
    if self.nominating_media_path().is_some() {
      let pair = self.candidate_pairs[self.nominated_pair?];
      return Some(self.path_local_type(pair.local_index));
    }
    if let Some(pair_index) = self.best_pre_selection_pair() {
      let pair = self.candidate_pairs[pair_index];
      return Some(self.path_local_type(pair.local_index));
    }
    None
  }

  /// The type of local candidate `local_index`, a learned one's being its base's (see
  /// `media_path_local_type`); a learned one whose base is gone stays peer-reflexive.
  fn path_local_type(&self, local_index: usize) -> CandidateType {
    let local = &self.local_candidates[local_index];
    if local.candidate_type() != CandidateType::PeerReflexive {
      return local.candidate_type();
    }
    let (base, network_type) = (local.base_addr(), local.network_type());
    self
      .local_candidates
      .iter()
      .find(|c| {
        c.candidate_type() != CandidateType::PeerReflexive
          && c.network_type() == network_type
          && c.base_addr() == base
      })
      .map_or(CandidateType::PeerReflexive, |c| c.candidate_type())
  }

  fn path_of(&self, local_index: usize, remote_index: usize) -> MediaPath {
    let local = &self.local_candidates[local_index];
    MediaPath {
      local_addr: local.base_addr(),
      peer_addr: self.remote_candidates[remote_index].addr(),
      transport_protocol: local.network_type().to_protocol(),
    }
  }

  /// Whether data (anything that is not STUN: DTLS, SRTP) that arrived on `transport` is
  /// accepted.
  ///
  /// RFC 8445 Section 12.2: "ICE implementations SHOULD by default be prepared to receive
  /// data on any of the candidates provided in the most recent candidate exchange with the
  /// peer", and "an agent will be able to determine that a data stream is from the same peer
  /// as a consequence of the STUN exchange that proceeds media data transmission". So, once
  /// there is a path to send on ([`Agent::media_path`]), data is accepted on any local
  /// candidate, from that path's remote address and from the remote candidate of any valid
  /// pair: an address one of the agent's own checks was answered from, by someone who holds
  /// the peer's password. A source that only sent requests, or that no check reached, is
  /// not accepted.
  ///
  /// With [`AgentConfig::data_from_selected_pair_only`] only the remote address of the path
  /// data is sent on is accepted.
  #[inline]
  pub fn accepts_data(&self, transport: TransportContext) -> bool {
    self.data_path(transport).is_some()
  }

  /// As [`Agent::accepts_data`], saying which pair the data arrived on: the one in use, or
  /// another valid pair (its local and remote candidates).
  #[inline]
  pub fn data_path(&self, transport: TransportContext) -> Option<DataPath<'_>> {
    // Nothing from a source the embedder's address policy refuses.
    if !self.remote_policy.allows_source(transport.peer_addr) {
      return None;
    }
    let path = self.media_path()?;
    if self.data_from_selected_pair_only {
      // (The hardening compares the source only, as it always did.)
      return (transport.peer_addr == path.peer_addr)
        .then_some(DataPath::InUse);
    }
    if transport.peer_addr == path.peer_addr
      && transport.local_addr == path.local_addr
      && transport.transport_protocol == path.transport_protocol
    {
      return Some(DataPath::InUse);
    }
    self.data_path_slow(transport, path)
  }

  #[cold]
  fn data_path_slow(
    &self,
    transport: TransportContext,
    path: MediaPath,
  ) -> Option<DataPath<'_>> {
    // The path an ICE restart replaced, for a while after the new pair was selected: the
    // peer's packets sent before its own selection switched.
    if self.cold().and_then(|c| c.retired_media_path).is_some_and(
      |(retired, until)| {
        self.clock < until
          && transport.peer_addr == retired.peer_addr
          && transport.local_addr == retired.local_addr
          && transport.transport_protocol == retired.transport_protocol
      },
    ) {
      return Some(DataPath::InUse);
    }
    // "On any of the candidates provided": the datagram arrived on one of them.
    self.find_local_candidate(
      transport.local_addr,
      transport.transport_protocol,
    )?;
    let valid = |p: &&CandidatePair| {
      p.valid
        && p.state == CandidatePairState::Succeeded
        && self.remote_candidates[p.remote_index].addr() == transport.peer_addr
        && self.local_candidates[p.local_index]
          .network_type()
          .to_protocol()
          == transport.transport_protocol
    };
    // The valid pair it arrived on, when there is one for this local candidate too.
    let exact = self.candidate_pairs.iter().filter(valid).find(|p| {
      self.local_candidates[p.local_index].base_addr() == transport.local_addr
    });
    if let Some(p) = exact.or_else(|| self.candidate_pairs.iter().find(valid)) {
      return Some(DataPath::Valid(
        &self.local_candidates[p.local_index],
        &self.remote_candidates[p.remote_index],
      ));
    }
    // From the remote address of the path in use, on another local candidate.
    (transport.peer_addr == path.peer_addr
      && transport.transport_protocol == path.transport_protocol)
      .then_some(DataPath::InUse)
  }

  fn compute_selected_media_path(&self) -> Option<MediaPath> {
    let pair_index = self
      .get_selected_pair()
      .or_else(|| self.preselected_pair())?;
    let candidate_pair = self.candidate_pairs.get(pair_index)?;
    let local = self.local_candidates.get(candidate_pair.local_index)?;
    let remote = self.remote_candidates.get(candidate_pair.remote_index)?;
    Some(MediaPath {
      // The local candidate's base: for a (server/peer-)reflexive candidate the
      // candidate address is the NAT mapping, not a bound local socket
      // (RFC 8445 Section 5.1.1).
      local_addr: local.base_addr(),
      peer_addr: remote.addr(),
      transport_protocol: local.network_type().to_protocol(),
    })
  }

  #[inline]
  pub(crate) fn refresh_cached_media_path(&mut self) {
    self.cached_selected_media_path = self.compute_selected_media_path();
  }

  /// Whether a `poll_write` may hand out a datagram: one is queued, in the agent or in its
  /// mDNS connection (whose queued datagrams `poll_write` takes). `false` means a
  /// `poll_write` now returns `None` and changes nothing.
  pub fn may_have_write(&self) -> bool {
    !self.write_outs.is_empty()
      || self
        .mdns
        .as_ref()
        .is_some_and(|mdns| mdns.has_pending_write())
  }

  /// Whether an event is queued for `poll_event`.
  pub fn has_event(&self) -> bool {
    !self.event_outs.is_empty()
  }

  /// Releases idle scratch capacity in empty queues on quiescent agents.
  pub fn shrink_idle(&mut self) {
    if self.write_outs.is_empty() && self.write_outs.capacity() > 0 {
      self.write_outs = VecDeque::new();
    }
    if self.event_outs.is_empty() && self.event_outs.capacity() > 0 {
      self.event_outs = VecDeque::new();
    }
    if self.pending_binding_requests.is_empty()
      && self.pending_binding_requests.capacity() > 0
    {
      self.pending_binding_requests = Vec::new();
    }
    if self.triggered_queue.is_empty() && self.triggered_queue.capacity() > 0 {
      self.triggered_queue = VecDeque::new();
    }
    if self.local_candidates.capacity() > self.local_candidates.len() {
      self.local_candidates.shrink_to_fit();
    }
    if self.remote_candidates.capacity() > self.remote_candidates.len() {
      self.remote_candidates.shrink_to_fit();
    }
    if self.candidate_pairs.capacity() > self.candidate_pairs.len() {
      self.candidate_pairs.shrink_to_fit();
    }
    if let Some(cold) = self.cold.as_deref_mut() {
      if cold
        .retired_media_path
        .is_some_and(|(_, until)| self.clock >= until)
      {
        cold.retired_media_path = None;
        cold.retired_media_path_type = None;
      }
      if cold.declined_nominations.is_empty()
        && cold.declined_nominations.capacity() > 0
      {
        cold.declined_nominations = Vec::new();
      }
      if cold.unpaired_remotes.is_empty()
        && cold.unpaired_remotes.capacity() > 0
      {
        cold.unpaired_remotes = Vec::new();
      }
      if cold.early_requests.is_empty() && cold.early_requests.capacity() > 0 {
        cold.early_requests = Vec::new();
      }
      if cold.rank_plan.is_empty() && cold.rank_plan.capacity() > 0 {
        cold.rank_plan = Vec::new();
      }
      if cold.rank_plan_groups.is_empty()
        && cold.rank_plan_groups.capacity() > 0
      {
        cold.rank_plan_groups = Vec::new();
      }
      if cold.urls.is_empty() && cold.urls.capacity() > 0 {
        cold.urls = Vec::new();
      }
    }
    self.maybe_drop_cold();
    if let Some(m) = self.mdns_state.as_deref_mut() {
      if m.mdns_queries.is_empty() && m.mdns_queries.capacity() > 0 {
        m.mdns_queries = HashMap::new();
      }
      if m.mdns_on_link_subnets.is_empty()
        && m.mdns_on_link_subnets.capacity() > 0
      {
        m.mdns_on_link_subnets = Vec::new();
      }
      if m.mdns_local_names.is_empty() && m.mdns_local_names.capacity() > 0 {
        m.mdns_local_names = Vec::new();
      }
      if m.mdns_deferred_renames.is_empty()
        && m.mdns_deferred_renames.capacity() > 0
      {
        m.mdns_deferred_renames = Vec::new();
      }
      if m.mdns_unpublished_names.is_empty()
        && m.mdns_unpublished_names.capacity() > 0
      {
        m.mdns_unpublished_names = Vec::new();
      }
      if m.mdns_withheld.is_empty() && m.mdns_withheld.capacity() > 0 {
        m.mdns_withheld = Vec::new();
      }
      if m.temporary_ipv6_addresses.is_empty()
        && m.temporary_ipv6_addresses.capacity() > 0
      {
        m.temporary_ipv6_addresses = Vec::new();
      }
    }
    self.maybe_drop_mdns_state();
  }

  /// Returns the selected pair (local_candidate, remote_candidate) or none
  ///
  /// Before a pair is selected, with [`AgentConfig::send_data_before_nomination`], the pair
  /// data goes on (W3C webrtc-pc `getSelectedCandidatePair`: "the selected candidate pair on
  /// which packets are sent"; libwebrtc's selected connection, chosen before the nomination).
  /// [`Agent::get_nominated_candidate_pair`] is the pair RFC 8445 selected.
  /// Monotonic counter bumped whenever the selected or preselected candidate pair, or any
  /// candidate display/exposure input to [`Self::get_selected_candidate_pair`], changes.
  #[inline]
  pub fn selected_pair_version(&self) -> u64 {
    self.selected_pair_version
  }

  #[inline]
  pub(crate) fn bump_selected_pair_version(&mut self) {
    self.selected_pair_version = self.selected_pair_version.wrapping_add(1);
    self.refresh_cached_media_path();
  }

  /// Returns the currently selected (or preselected) candidate pair, if any.
  pub fn get_selected_candidate_pair(
    &self,
  ) -> Option<(&Candidate, &Candidate)> {
    if let Some(pair_index) =
      self.get_selected_pair().or_else(|| self.preselected_pair())
    {
      let candidate_pair = &self.candidate_pairs[pair_index];
      Some((
        &self.local_candidates[candidate_pair.local_index],
        &self.remote_candidates[candidate_pair.remote_index],
      ))
    } else {
      None
    }
  }

  /// The pair RFC 8445 selected (Section 8.1.1: a nominated valid pair), local and remote
  /// candidate; `None` before the nomination, when [`Agent::get_selected_candidate_pair`]
  /// may already name the pair data goes on.
  pub fn get_nominated_candidate_pair(
    &self,
  ) -> Option<(&Candidate, &Candidate)> {
    let pair = &self.candidate_pairs[self.get_selected_pair()?];
    Some((
      &self.local_candidates[pair.local_index],
      &self.remote_candidates[pair.remote_index],
    ))
  }

  /// The highest-priority pair that is still usable, whether or not it has been nominated.
  pub fn get_best_available_candidate_pair(
    &self,
  ) -> Option<(&Candidate, &Candidate)> {
    if let Some(pair_index) = self.get_best_available_pair() {
      let candidate_pair = &self.candidate_pairs[pair_index];
      Some((
        &self.local_candidates[candidate_pair.local_index],
        &self.remote_candidates[candidate_pair.remote_index],
      ))
    } else {
      None
    }
  }

  /// start connectivity checks
  pub fn start_connectivity_checks(
    &mut self,
    now: Instant,
    is_controlling: bool,
    remote_ufrag: String,
    remote_pwd: String,
  ) -> Result<()> {
    debug!(
      "Started agent: isControlling? {}, remoteUfrag: {}, remotePwd: {}",
      is_controlling, remote_ufrag, remote_pwd
    );
    self.set_remote_credentials(remote_ufrag, remote_pwd)?;
    self.is_controlling = is_controlling;
    self.start(now);

    self.update_connection_state(Some(now), ConnectionState::Checking);
    self.request_connectivity_check();

    Ok(())
  }

  /// Restarts the ICE Agent with the provided ufrag/pwd
  /// If no ufrag/pwd is provided the Agent will generate one itself.
  /// Stages new local credentials for an ICE restart, without disturbing the live session.
  ///
  /// This is the half of an ICE restart that an offerer needs *before* generating SDP: the offer
  /// must carry the new ufrag/pwd. It deliberately does not touch `local_credentials`,
  /// candidate pairs, or connection state, because JSEP requires `createOffer` to be free of
  /// side effects — and because inbound STUN is still being validated against the current
  /// credentials until the local description is applied.
  ///
  /// Empty `ufrag` / `pwd` are filled from the crypto provider's RNG. Call
  /// [`Agent::apply_restart`] to install them.
  pub fn generate_restart_credentials(
    &mut self,
    mut ufrag: String,
    mut pwd: String,
  ) -> Result<()> {
    if ufrag.is_empty() {
      ufrag = generate_ufrag_with_random(self.crypto_provider.random())?;
    }
    if pwd.is_empty() {
      pwd = generate_pwd_with_random(self.crypto_provider.random())?;
    }

    // RFC 8445 Section 9: an ICE restart changes both the fragment and the password. An
    // application that pins its credentials would otherwise offer the ones in use: the
    // peer sees no restart while this side has flushed its pairs. The pinned pair then
    // names the first generation only.
    let current = &self.ufrag_pwd.local_credentials;
    if !current.ufrag.is_empty()
      && (ufrag == current.ufrag || pwd == current.pwd)
    {
      warn!(
        "[{}]: an ICE restart was given the credentials in use; generating new ones",
        self.get_name()
      );
      ufrag = generate_ufrag_with_random(self.crypto_provider.random())?;
      pwd = generate_pwd_with_random(self.crypto_provider.random())?;
    }

    check_local_credentials(&ufrag, &pwd)?;

    self.cold_mut().pending_local_credentials =
      Some(Credentials { ufrag, pwd }.into());

    Ok(())
  }

  /// Whether [`Agent::generate_restart_credentials`] has staged a restart that is not yet applied.
  pub fn has_pending_restart(&self) -> bool {
    self
      .cold()
      .is_some_and(|c| c.pending_local_credentials.is_some())
  }

  /// Forgets the credentials [`Agent::generate_restart_credentials`] staged, so that no
  /// restart is pending: the description they were staged for was abandoned (a rolled-back
  /// remote offer, RFC 9429 section 5.7). The live session is untouched.
  pub fn discard_restart_credentials(&mut self) {
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.pending_local_credentials = None;
    }
    self.maybe_drop_cold();
    // What was gathered for it belongs to no generation now; a candidate that could not
    // join the current session (it had nominated) still does not.
    for c in &mut self.local_candidates {
      c.restart_generation = false;
    }
  }

  /// The local candidates gathered for the staged ICE restart (see
  /// [`Agent::generate_restart_credentials`]): added, or added again, since it was staged.
  /// The restart keeps them whether or not it keeps the others.
  pub fn get_restart_generation_local_candidates(&self) -> Vec<Candidate> {
    self
      .local_candidates
      .iter()
      .filter(|c| c.restart_generation)
      .cloned()
      .collect()
  }

  /// Applies a staged ICE restart, tearing down the old session and starting a new one at `now`.
  ///
  /// Installs the credentials staged by [`Agent::generate_restart_credentials`], if any, then
  /// discards the remote credentials, pending binding requests, candidate pairs and selected
  /// pair, and restarts the agent's timers. With nothing staged, the current credentials are
  /// kept and only the session is restarted.
  pub fn apply_restart(
    &mut self,
    now: Instant,
    keep_local_candidates: bool,
  ) -> Result<()> {
    // A closed agent has shut its mDNS connection and dropped its candidates for good; a
    // restart must not bring it back to `Checking`.
    if self.connection_state == ConnectionState::Closed {
      return Err(Error::ErrClosed);
    }
    // A restart that is not revertible commits an earlier one.
    self.restart_undo = None;
    // RFC 8445 Section 16.1: "The agent MAY change the number when an ICE restart
    // occurs", when the application asked for it.
    if self.new_tie_breaker_on_restart {
      self.tie_breaker = generate_tie_breaker(self.crypto_provider.random())?;
    }
    // A new generation: what the gathering just before showed public is what it unwraps
    // (draft-ietf-mmusic-mdns-ice-candidates Section 3.1.2.2).
    self.ice_generation += 1;
    if let Some(m) = self.mdns_state.as_deref_mut() {
      m.mdns_known_public.restarted(self.ice_generation);
    }
    // Data keeps the path it has until the new generation selects a pair (RFC 8445
    // Section 9), whether or not the local candidates are kept: discarding them forgets
    // what was signalled, not the socket the path's packets leave from. An application
    // that closed that socket (a rebind) drops what is written to it, as before.
    let previous_media_path = self.media_path();
    // Consent goes on being checked on that path (RFC 7675 Section 5.1), with the
    // credentials of the generation that validated it. A second restart before the first
    // one selected a pair keeps what the first one kept.
    let previous_generation =
      match (self.selected_pair, &self.ufrag_pwd.remote_credentials) {
        (Some(pair_index), Some(remote_credentials)) => {
          let pair = self.candidate_pairs[pair_index];
          let remote = &self.remote_candidates[pair.remote_index];
          let last_consent = if self.lite {
            remote.last_authenticated()
          } else {
            self.pair_consent(pair_index)
          };
          Some(Box::new(PreviousGeneration {
            local_credentials: self.ufrag_pwd.local_credentials.clone(),
            remote_credentials: remote_credentials.clone(),
            priority: self.local_candidates[pair.local_index]
              .peer_reflexive_priority(),
            last_consent: last_consent.unwrap_or(now),
            next_consent_at: self
              .next_consent_at
              .unwrap_or_else(|| now + self.next_consent_interval()),
            // The consent requests still open on the pair stay open on the path: the
            // peer answers them as it would have without the restart (RFC 7675
            // Section 5.1: "a response might be for a previous request").
            pending: self
              .pending_binding_requests
              .iter()
              .filter(|r| {
                r.consent
                  && r.local_index == pair.local_index
                  && r.remote_index == pair.remote_index
                  && r.next_event > now
              })
              .map(|r| PreviousConsentRequest {
                transaction_id: r.transaction_id,
                sent: r.timestamp,
                until: r.next_event,
              })
              .collect(),
            rto: pair.rto,
          }))
        }
        _ => self.previous_generation.take(),
      };
    // The candidate types allowed now: a new ICE transport policy takes effect with the
    // restart (W3C webrtc-pc "set the configuration": "If a script wants this to happen
    // immediately, it should do an ICE restart"), and the "relay" policy allows the ICE
    // agent "only media relay candidates". RFC 8445 Section 9 lets data "continue to be
    // sent using existing data sessions" during a restart, a permission: a path whose local
    // candidate is of a type no longer allowed is not kept (the peer would go on learning
    // the address the policy hides, and receiving from it), so the agent checks until the
    // new generation selects a pair. Nor is a retired one.
    let previous_media_path_type =
      previous_media_path.and(self.media_path_local_type());
    let allowed = |t: Option<CandidateType>, types: &[CandidateType]| {
      t.is_some_and(|t| types.contains(&t))
    };
    let (previous_media_path, previous_generation) = if allowed(
      previous_media_path_type,
      self.candidate_types(),
    ) {
      (previous_media_path, previous_generation)
    } else {
      if let Some(path) = previous_media_path {
        debug!(
          "[{}]: not keeping the path {} -> {} across the ICE restart: its local candidate ({:?}) is not of a type now allowed ({:?})",
          self.get_name(),
          path.local_addr,
          path.peer_addr,
          previous_media_path_type,
          self.candidate_types()
        );
      }
      (None, None)
    };
    let drop_retired = self.cold().is_some_and(|c| {
      c.retired_media_path.is_some()
        && !allowed(c.retired_media_path_type, self.candidate_types())
    });
    if drop_retired && let Some(cold) = self.cold.as_deref_mut() {
      cold.retired_media_path = None;
      cold.retired_media_path_type = None;
    }

    if let Some(credentials) = self
      .cold
      .as_deref_mut()
      .and_then(|c| c.pending_local_credentials.take())
    {
      self.ufrag_pwd.local_credentials = credentials;
    }
    self.ufrag_pwd.remote_credentials = None;

    self.pending_binding_requests = vec![];
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.early_requests = vec![];
      cold.pinned_local_addr = None;
    }
    self.triggered_queue.clear();
    // A new generation: its candidates and its end-of-candidates are still to come.
    self.lite_update_raised = false;
    self.lite_update_taken = false;
    self.remote_end_of_candidates = false;
    self.local_gathering_complete = false;

    self.announce_all_pairs_removed();
    self.candidate_pairs = Vec::new();

    self.set_selected_pair(Some(now), None);
    // The local candidates gathered while the restart was staged are the new
    // generation's: they stay when the previous generation's are discarded.
    if !keep_local_candidates {
      self.local_candidates.retain(|c| c.restart_generation);
    }
    // A withdrawn candidate is not the new session's.
    self.local_candidates.retain(|c| !c.withdrawn);
    // Nor is a kept one of a type no longer allowed (`set_candidate_types`): the restart is
    // the next gathering phase, where a new ICE transport policy takes effect (RFC 9429
    // Section 4.1.18), and the "relay" policy allows "only media relay candidates" (W3C
    // webrtc-pc `RTCIceTransportPolicy`). Kept, the new generation would pair it, check it
    // and select the very path the policy rules out.
    let candidate_types = self.candidate_types().to_vec();
    self
      .local_candidates
      .retain(|c| candidate_types.contains(&c.candidate_type()));
    self.delete_all_candidates(true);
    for c in &mut self.local_candidates {
      c.restart_generation = false;
      c.awaiting_restart = false;
      // A candidate a lite agent freed (Section 8.3.2) is the new generation's again.
      c.freed = false;
    }
    self.reevaluate_kept_host_candidates();
    // The names lost while the previous session could convey nothing: the new
    // generation's candidates take the new ones (`replace_local_mdns_name`).
    if let Some(deferred) = self
      .mdns_state
      .as_deref_mut()
      .map(|m| std::mem::take(&mut m.mdns_deferred_renames))
    {
      for (lost, name) in deferred {
        for c in &mut self.local_candidates {
          if c.address == lost {
            c.address = name.clone();
          }
        }
      }
    }
    if previous_media_path.is_some() || self.cold.is_some() {
      let cold = self.cold_mut();
      cold.previous_media_path = previous_media_path;
      cold.previous_media_path_type =
        previous_media_path.and(previous_media_path_type);
    }
    self.previous_generation = previous_media_path.and(previous_generation);
    self.start(now);

    // Restart is used by NewAgent. Accept/Connect should be used to move to checking
    // for new Agents. W3C webrtc-pc 5.6.4: "An ICE restart [...] causing a transition to
    // connected if begun in the completed state. If begun in the transient disconnected
    // state, it causes a transition to checking": a connected or completed agent that keeps
    // its path (RFC 8445 Section 9) is connected; a disconnected or failed one, or one
    // without a path, checks.
    let was_connected = matches!(
      self.connection_state,
      ConnectionState::Connected | ConnectionState::Completed
    );
    if was_connected && self.previous_media_path().is_some() {
      self.update_connection_state(Some(now), ConnectionState::Connected);
    } else if self.connection_state != ConnectionState::New {
      self.update_connection_state(Some(now), ConnectionState::Checking);
    }
    self.maybe_drop_cold();
    self.maybe_drop_mdns_state();

    Ok(())
  }

  /// Generates and immediately applies an ICE restart.
  ///
  /// Equivalent to [`Agent::generate_restart_credentials`] followed by
  /// [`Agent::apply_restart`]. A JSEP-conformant offerer wants the two halves separately —
  /// credentials at `createOffer`, application at `setLocalDescription` — but this remains the
  /// right call for anything that restarts in one step.
  pub fn restart(
    &mut self,
    now: Instant,
    ufrag: String,
    pwd: String,
    keep_local_candidates: bool,
  ) -> Result<()> {
    self.generate_restart_credentials(ufrag, pwd)?;
    self.apply_restart(now, keep_local_candidates)
  }

  /// Returns the local candidates.
  pub fn get_local_candidates(&self) -> &[Candidate] {
    &self.local_candidates
  }

  /// The remote candidates this agent has been given, in the order they were added.
  pub fn get_remote_candidates(&self) -> &[Candidate] {
    &self.remote_candidates
  }

  /// One pass over everything the agent does on its own: retransmissions and timeouts, the
  /// selected pair's consent, nomination, the next check Ta allows, and the checklist's
  /// state.
  fn contact(&mut self, now: Instant) {
    // Consume any pending deferred-check request now that we are running one.
    // Reset before the early returns below so a failed/settled agent does not
    // keep asking `poll_timeout` for an immediate wake-up.
    self.force_candidate_contact = false;

    if matches!(
      self.connection_state,
      ConnectionState::Failed | ConnectionState::Closed
    ) {
      // The connection is currently failed so don't send any checks
      // In the future it may be restarted though
      self.last_connection_state = self.connection_state;
      return;
    }
    // Checks that failed while the indications were missing: failed once they are in (W3C
    // webrtc-pc 5.6.4).
    if let Some(why) = self.failure_held()
      && self.may_report_failed(now)
    {
      self.fail_or_hold(now, why);
      self.last_connection_state = self.connection_state;
      return;
    }
    if self.connection_state == ConnectionState::Checking {
      // We have just entered checking for the first time so update our checking timer
      if self.last_connection_state != self.connection_state {
        self.checking_duration = now;
      }

      // A nomination the peer has not been heard from for the consent expiry ends: its
      // pair fails, and the next valid pair is nominated.
      self.expire_unanswered_nomination(now);

      // Past `disconnected_timeout + failed_timeout` in checking, the agent fails, but
      // only once nothing is left that may still produce a selected pair (RFC 8445
      // Sections 6.1.4.2 and 8.1.2: the checklist fails when every pair has failed). A
      // pair that is still being checked fails by its own transaction (Section 14.3), a
      // nomination by `expire_unanswered_nomination`. Nor while the PAC timer runs (RFC
      // 8863 Section 4: no Failed checklist, no Failed session, before it expires). And
      // `Failed` only with the indications that no candidate is to come (W3C webrtc-pc
      // 5.6.4); without them `Disconnected`, and the checks go on (a triggered check, a
      // new pair).
      if self.failed_timeout != ZERO_DURATION
        && now
          .checked_duration_since(self.checking_duration)
          .unwrap_or_else(|| Duration::from_secs(0))
          > self.disconnected_timeout + self.failed_timeout
        && !self.checks_in_progress(now)
        && !self.pac_running(now)
      {
        self.fail_or_hold(now, HeldFailure::CheckingTimeout);
        if self.connection_state == ConnectionState::Failed {
          self.last_connection_state = self.connection_state;
          return;
        }
      }
    }

    self.run_transactions(now);

    // Two lite agents: no checks, the pair comes from the candidate exchange (Section 8.2).
    if self.lite && self.remote_lite {
      self.conclude_lite_to_lite(now);
    }

    // Connected through the pair data goes on before the selection: the nomination still
    // runs to its end (the state is `Connected`, so the `Checking` branch above does not
    // see it), and the pair's consent is kept fresh while data goes on it.
    if self.selected_pair.is_none() && self.preselected_pair().is_some() {
      self.expire_unanswered_nomination(now);
      if self.validate_preselected_pair(now) {
        self.preselected_keepalive(now);
        self.backup_keepalive(now);
      }
    }

    if self.selected_pair.is_some() && self.validate_selected_pair(now) {
      if self.lite && (!self.is_controlling || self.remote_lite) {
        self.lite_keepalive(now);
      } else {
        self.check_keepalive(now);
      }
    }

    if !matches!(
      self.connection_state,
      ConnectionState::Failed | ConnectionState::Closed
    ) {
      self.maybe_nominate(now);
      self.run_ta(now);
      self.update_preselection(now);
      self.update_checklist_failure(now);
    }

    self.last_connection_state = self.connection_state;
    self.last_checking_time = now;
  }

  /// When `contact` next has something to do. `None` when the agent has no peer credentials
  /// or is failed or closed.
  pub(crate) fn ice_deadline(&self) -> Option<Instant> {
    if self.ufrag_pwd.remote_credentials.is_none()
      || matches!(
        self.connection_state,
        ConnectionState::Failed | ConnectionState::Closed
      )
    {
      return None;
    }
    if self.force_candidate_contact {
      // A check or a look at the state was requested: as soon as possible.
      // `last_checking_time` is in the past, so the resulting deadline is immediate.
      return Some(self.last_checking_time);
    }
    let mut deadline: Option<Instant> = None;
    let mut by =
      |at: Instant| deadline = Some(deadline.map_or(at, |d| d.min(at)));
    // A retransmission, or a transaction that ends.
    for request in &self.pending_binding_requests {
      by(request.next_event);
    }
    // Connected: the next consent request, or the moment its silence counts.
    if let Some(at) = self.selected_pair_deadline() {
      by(at);
    }
    // Connected through the pair data goes on before the selection: its next consent
    // request, and the moment its consent expires.
    if let Some(pair_index) = self.preselected_pair() {
      if let Some(at) = self.cold().and_then(|c| c.preselected_consent_at) {
        by(at);
      }
      let consent = self.pair_consent(pair_index);
      if let Some(consent) = consent {
        by(consent + self.consent_expiry());
      }
      // The moment its unanswered consent request makes the agent `Disconnected`, as on
      // a selected pair (`selected_pair_deadline`).
      if self.disconnected_timeout != ZERO_DURATION
        && self.connection_state != ConnectionState::Disconnected
      {
        let unanswered_since = if self.keepalive_interval == ZERO_DURATION {
          consent
        } else {
          self.consent_unanswered_since
        };
        if let Some(since) = unanswered_since {
          by(since + self.disconnected_timeout);
        }
      }
      // The backups' next consent requests (`backup_keepalive`); a backup not yet
      // scheduled is scheduled at once.
      for index in self.backup_pairs() {
        by(
          self.candidate_pairs[index]
            .backup_consent_at
            .unwrap_or(self.last_checking_time),
        );
      }
    }
    // Connecting (and a lite agent always): a periodic look at the state.
    if self.selected_pair.is_none() || self.lite {
      by(self.last_checking_time + self.get_timeout_interval());
    }
    // The next check, when Ta allows it.
    if self.has_check_to_start() {
      by(self.next_check_at);
    }
    deadline
  }

  pub(crate) fn update_connection_state(
    &mut self,
    now: Option<Instant>,
    new_state: ConnectionState,
  ) {
    if new_state != ConnectionState::Disconnected
      && let Some(cold) = self.cold.as_deref_mut()
    {
      cold.failure_held = None;
    }
    if self.connection_state != new_state {
      // Connection has gone to failed, release all gathered candidates
      if new_state == ConnectionState::Failed {
        self.set_selected_pair(now, None);
        self.delete_all_candidates(false);
      }
      // A failed or closed agent has no path, a restart's previous one included, and no
      // open transactions (RFC 7675 Section 5.1: "All outstanding STUN consent
      // transactions for a candidate pair MUST be discarded when consent expires").
      if matches!(new_state, ConnectionState::Failed | ConnectionState::Closed)
      {
        if let Some(cold) = self.cold.as_deref_mut() {
          cold.previous_media_path = None;
          cold.retired_media_path = None;
          cold.previous_media_path_type = None;
          cold.retired_media_path_type = None;
        }
        self.previous_generation = None;
        self.pending_binding_requests.clear();
        self.triggered_queue.clear();
        self.next_consent_at = None;
        self.consent_unanswered_since = None;
      }

      if matches!(
        new_state,
        ConnectionState::Connected | ConnectionState::Completed
      ) {
        if self.pending_binding_requests.is_empty()
          && self.pending_binding_requests.capacity() > 0
        {
          self.pending_binding_requests = Vec::new();
        }
        if self.write_outs.is_empty() && self.write_outs.capacity() > 0 {
          self.write_outs = VecDeque::new();
        }
      }

      info!(
        "[{}]: Setting new connection state: {}",
        self.get_name(),
        new_state
      );
      self.connection_state = new_state;
      if let Some(now) = now {
        self.event_outs.push_back(TaggedEvent {
          now,
          event: Event::ConnectionStateChange(new_state),
        });
      }
    }
  }

  pub(crate) fn set_selected_pair(
    &mut self,
    now: Option<Instant>,
    selected_pair: Option<usize>,
  ) {
    // The nomination ends the time before the selection (and a cleared selection with it).
    let preselected = if let Some(cold) = self.cold.as_deref_mut() {
      cold.preselected_consent_at = None;
      cold.nomination_started = None;
      cold.preselected_pair.take()
    } else {
      None
    };
    if let Some(pair_index) = selected_pair {
      // The nomination selected the pair data already went on: the pair in use is the
      // same, announced already (`update_preselection`); it is now nominated.
      let confirms =
        self.selected_pair.is_none() && preselected == Some(pair_index);
      self.selection_produced = true;
      trace!(
        "[{}]: Set selected candidate pair: {:?}",
        self.get_name(),
        self.candidate_pairs[pair_index]
      );

      self.candidate_pairs[pair_index].nominated = true;
      if self.selected_pair != Some(pair_index) {
        // Consent on the new pair was given by the response that validated it; the
        // first consent check follows one interval later. A pair the peer selects
        // long after that response (its nomination's responses were lost, so the
        // controlled agent waited) has less than 30 seconds of consent left (RFC 7675
        // section 5.1), and the check that validated it was sent at least as long
        // ago: the first consent check goes now, which keeps the period between
        // checks above the minimum.
        let interval = self.next_consent_interval();
        let last_consent = self.pair_consent(pair_index);
        self.next_consent_at = now.map(|now| match last_consent {
          Some(at) if now.saturating_duration_since(at) >= interval => now,
          _ => now + interval,
        });
        self.consent_unanswered_since = None;
      }
      if self.selected_pair != Some(pair_index)
        && self.lite
        && !self.lite_keeps_unselected_candidates
      {
        let at = now.unwrap_or(self.clock) + LITE_FREE_DELAY;
        self.cold_mut().lite_free_at = Some(at);
      }
      self.selected_pair = Some(pair_index);
      self.bump_selected_pair_version();
      // The restart (if any) has its pair: the previous generation's path is retired. The
      // peer may still send on it until its own selection switches: data on it is taken
      // a little longer (`RETIRED_MEDIA_PATH_GRACE`).
      let clock = self.clock;
      if let Some(cold) = self.cold.as_deref_mut()
        && let Some(previous) = cold.previous_media_path.take()
      {
        let now = now.unwrap_or(clock);
        cold.retired_media_path =
          Some((previous, now + RETIRED_MEDIA_PATH_GRACE));
        cold.retired_media_path_type = cold.previous_media_path_type.take();
      }
      self.previous_generation = None;

      if !matches!(
        self.connection_state,
        ConnectionState::Connected | ConnectionState::Completed
      ) {
        self.update_connection_state(now, ConnectionState::Connected);
      }

      // Notify when the selected pair changes
      let candidate_pair = &self.candidate_pairs[pair_index];
      if let Some(now) = now {
        let (local, remote) = (
          Box::new(self.local_candidates[candidate_pair.local_index].clone()),
          Box::new(self.remote_candidates[candidate_pair.remote_index].clone()),
        );
        self.event_outs.push_back(TaggedEvent {
          now,
          event: if confirms {
            Event::SelectedCandidatePairNominated(local, remote)
          } else {
            Event::SelectedCandidatePairChange(local, remote)
          },
        });
      }
    } else {
      self.selected_pair = None;
      self.bump_selected_pair_version();
      self.next_consent_at = None;
      self.consent_unanswered_since = None;
      if let Some(cold) = self.cold.as_deref_mut() {
        cold.lite_free_at = None;
      }
    }
  }

  /// RFC 8445 Section 8.3.2: "A lite implementation can free candidates that did not become
  /// selected candidates as soon as ICE processing has reached the Completed state for all
  /// ICE sessions using those candidates" (the agent is one session). Completed for a lite
  /// agent is a selected pair (Section 8.2: "Once the lite agent has produced selected pairs
  /// for all components of all data streams, the ICE session state is set to Completed"; two
  /// lite agents: after the updated candidate exchange). Called [`LITE_FREE_DELAY`] after the
  /// selection.
  ///
  /// Freed are the local candidates other than the selected pair's (and those on the path an
  /// ICE restart retired, which still takes data for a while): their pairs leave the list
  /// (`CandidatePairRemoved`) and the agent's memory, their open transactions and triggered
  /// checks go, checks and data that reach them are dropped unanswered, and no later
  /// description signals them (RFC 8839 Section 4.4.1.3: once ICE has completed a lite agent
  /// includes "a candidate attribute for each default destination"). Not while an ICE
  /// restart is staged: its candidates are the next generation's.
  pub(crate) fn free_unselected_local_candidates(&mut self, now: Instant) {
    if !self.lite
      || self.lite_keeps_unselected_candidates
      || self.has_pending_restart()
      || self.awaits_lite_update()
      || self.checklist_state() != agent_selector::ChecklistState::Completed
    {
      return;
    }
    let Some(selected) = self.selected_pair else {
      return;
    };
    self.clock = self.clock.max(now);
    let kept_local = self.candidate_pairs[selected].local_index;
    let retired = self
      .cold()
      .and_then(|c| c.retired_media_path)
      .map(|(path, _)| path);
    let mut freed = vec![false; self.local_candidates.len()];
    for (index, c) in self.local_candidates.iter_mut().enumerate() {
      let on_retired_path = retired.is_some_and(|path| {
        c.base_addr() == path.local_addr
          && c.network_type().to_protocol() == path.transport_protocol
      });
      if index == kept_local || c.freed || on_retired_path {
        continue;
      }
      c.freed = true;
      freed[index] = true;
    }
    if !freed.contains(&true) {
      return;
    }
    for index in 0..self.candidate_pairs.len() {
      if freed[self.candidate_pairs[index].local_index] {
        self.announce_pair(index, false);
      }
    }
    self
      .pending_binding_requests
      .retain(|r| !freed[r.local_index]);
    self.triggered_queue.retain(|(l, _)| !freed[*l]);
    // The pairs go from the list; the indices that name pairs follow.
    let pairs = std::mem::take(&mut self.candidate_pairs);
    let mut moved: Vec<Option<usize>> = Vec::with_capacity(pairs.len());
    for pair in pairs {
      if freed[pair.local_index] {
        moved.push(None);
      } else {
        moved.push(Some(self.candidate_pairs.len()));
        self.candidate_pairs.push(pair);
      }
    }
    let remap = |index: Option<usize>| {
      index.and_then(|i| moved.get(i).copied().flatten())
    };
    self.selected_pair = remap(self.selected_pair);
    self.bump_selected_pair_version();
    self.nominated_pair = remap(self.nominated_pair);
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.nomination_proposal = remap(cold.nomination_proposal);
      cold.declined_nominations = cold
        .declined_nominations
        .iter()
        .filter_map(|&i| remap(Some(i)))
        .collect();
    }
    for (index, was_freed) in freed.into_iter().enumerate() {
      if was_freed {
        self.event_outs.push_back(TaggedEvent {
          now,
          event: Event::LocalCandidateFreed(Box::new(
            self.local_candidates[index].clone(),
          )),
        });
      }
    }
  }

  /// Data before the selection (RFC 8445 Section 12.1: "An ICE agent MAY send data on any
  /// valid pair before selected pairs have been produced for the data stream"), with
  /// [`AgentConfig::send_data_before_nomination`]: the pair it goes on is, until the
  /// nomination selects one, the selected candidate pair of W3C webrtc-pc
  /// (`RTCIceTransport.getSelectedCandidatePair`, "the selected candidate pair on which
  /// packets are sent"), and the agent is `Connected` ("The RTCIceTransport has found a
  /// usable connection, but is still checking other candidate pairs to see if there is a
  /// better connection"). libwebrtc does the same: its selected connection is the best
  /// writable one, nominated or not (`p2p/base/basic_ice_controller.cc`
  /// `BasicIceController::ShouldSwitchConnection`, `ReadyToSend`), and
  /// `P2PTransportChannel::SwitchSelectedConnectionInternal` sends on it and announces it.
  ///
  /// Announces a new pair with [`Event::SelectedCandidatePairChange`]. When the pair goes
  /// (its consent expired, it failed or was removed) and no other is valid, the agent is
  /// `Checking` while pairs are left to check, else `Failed` (or `Disconnected` until it may
  /// fail): `no_pair_left_before_the_selection`. Its consent is judged as a selected pair's
  /// (`validate_preselected_pair`). The nomination (RFC 8445 Section 8.1.1) ends it: the
  /// nominated pair is selected (`set_selected_pair`), with
  /// [`Event::SelectedCandidatePairNominated`] when it is the same pair. Only before a pair
  /// was selected in this ICE session, never during an ICE restart that keeps its previous
  /// path (Section 9), and never on a relayed pair (`best_pre_selection_pair`).
  ///
  /// When a consent request on the pair in use has gone unanswered for
  /// `disconnected_timeout` and another valid pair with consent exists, data moves to the
  /// best such pair at once (`leave_a_silent_preselected_pair`), announced as a new selected
  /// pair, and the agent stays (or is again) `Connected`; only with no such pair is it
  /// `Disconnected` (`validate_preselected_pair`).
  pub(crate) fn update_preselection(&mut self, now: Instant) {
    // A lite agent sends nothing before its valid list has a pair (Section 12.1.1), which
    // only a nomination gives it.
    // With candidate-pair proposals (webrtc-extensions 7) the application decides the pair:
    // the agent takes none on its own before it does (`icecandidatepairnominate`, then
    // `selectCandidatePair`).
    let wanted = if self.lite
      || self.candidate_pair_proposals
      || self.selected_pair.is_some()
      || self.selection_produced
      || self.previous_media_path().is_some()
      || matches!(
        self.connection_state,
        ConnectionState::New
          | ConnectionState::Failed
          | ConnectionState::Closed
      ) {
      None
    } else {
      self.leave_a_silent_preselected_pair(now);
      self.best_pre_selection_pair()
    };
    if wanted == self.preselected_pair() {
      return;
    }
    let had = self.preselected_pair().is_some();
    if wanted.is_some() || self.cold.is_some() {
      self.cold_mut().preselected_pair = wanted;
    }
    self.bump_selected_pair_version();
    if self.selected_pair.is_none() {
      // Another pair in use (or none): its consent is judged afresh.
      self.consent_unanswered_since = None;
    }
    match wanted {
      Some(pair_index) => {
        trace!(
          "[{}]: data before the selection on {:?}",
          self.get_name(),
          self.candidate_pairs[pair_index]
        );
        // Consent was given by the response that validated the pair; the first
        // consent request follows one interval after it.
        let interval = self.next_consent_interval();
        let next_at = self
          .pair_consent(pair_index)
          .map_or(now, |at| (at + interval).max(now));
        self.cold_mut().preselected_consent_at = Some(next_at);
        if !matches!(
          self.connection_state,
          ConnectionState::Connected | ConnectionState::Completed
        ) {
          self.update_connection_state(Some(now), ConnectionState::Connected);
        }
        let pair = &self.candidate_pairs[pair_index];
        self.event_outs.push_back(TaggedEvent {
          now,
          event: Event::SelectedCandidatePairChange(
            Box::new(self.local_candidates[pair.local_index].clone()),
            Box::new(self.remote_candidates[pair.remote_index].clone()),
          ),
        });
      }
      None => {
        if let Some(cold) = self.cold.as_deref_mut() {
          cold.preselected_consent_at = None;
        }
        if had
          && self.selected_pair.is_none()
          && matches!(
            self.connection_state,
            ConnectionState::Connected | ConnectionState::Disconnected
          )
        {
          self.no_pair_left_before_the_selection(now);
        }
      }
    }
  }

  /// Before the selection, the pair data goes on stops being used once a consent request on
  /// it has gone unanswered for `disconnected_timeout` (the instant the agent would be
  /// `Disconnected`) if another valid pair whose consent has not expired can take its place:
  /// the pair is marked (`CandidatePair::left_silent_at`) and `best_pre_selection_pair` then
  /// picks the best other one by priority, as it picks the first.
  ///
  /// RFC 8445 Section 12.1: "An ICE agent MAY send data on any valid pair before selected
  /// pairs have been produced for the data stream", so the agent may change the pair before
  /// the nomination; W3C webrtc-pc 5.6.4, "connected": the state leaves "connected" only "If
  /// consent checks [RFC7675] fail on the connection in use, and there are no other
  /// successful candidate pairs available", and `selectedcandidatepairchange` fires "any
  /// time the RTCIceTransport's selected candidate pair changes". libwebrtc moves the same
  /// way: a connection whose pings go unanswered (5 pings and 5 s, `kConnectionWriteConnectFailures`,
  /// `kConnectionWriteConnectTimeout`) is no longer writable (`Connection::UpdateState`,
  /// `STATE_WRITE_UNRELIABLE`), which resorts the connections (`OnConnectionStateChange`,
  /// `CONNECT_STATE_CHANGE`), and `BasicIceController::SortAndSwitchConnection` /
  /// `ShouldSwitchConnection` switch to a writable one (`CompareConnectionStates` ranks
  /// writability above priority). Before, data stayed on the silent pair until its consent
  /// expired, 30 seconds after the last response, about 25 seconds later.
  ///
  /// Not after the nomination: "Once selected pairs have been produced for a data stream, an
  /// agent MUST send data on those pairs only" (Section 12.1), and the controlling agent
  /// "MUST NOT nominate another pair for same component of the data stream within the ICE
  /// session" (Section 8.1.1). A response on the left pair later gives it consent again, and
  /// it is a candidate once more.
  fn leave_a_silent_preselected_pair(&mut self, now: Instant) {
    let Some(in_use) = self.preselected_pair() else {
      return;
    };
    if self.selected_pair.is_some()
      || !self.preselected_pair_silent(now)
      || self
        .best_pre_selection_pair_other_than(Some(in_use))
        .is_none()
    {
      return;
    }
    info!(
      "[{}]: consent request unanswered on the pair in use before the selection {}: moving to another valid pair",
      self.get_name(),
      self.candidate_pairs[in_use]
    );
    self.candidate_pairs[in_use].left_silent_at = Some(now);
  }

  /// A consent request on the pair data goes on before the selection has gone unanswered for
  /// `disconnected_timeout` (with no consent requests, consent itself is that old).
  fn preselected_pair_silent(&self, now: Instant) -> bool {
    let Some(pair_index) = self.preselected_pair() else {
      return false;
    };
    if self.disconnected_timeout == ZERO_DURATION {
      return false;
    }
    let unanswered = if self.keepalive_interval == ZERO_DURATION {
      let last_consent =
        self.pair_consent(pair_index).unwrap_or(self.start_time);
      now.saturating_duration_since(last_consent)
    } else {
      self
        .consent_unanswered_since
        .map(|since| now.saturating_duration_since(since))
        .unwrap_or(ZERO_DURATION)
    };
    unanswered >= self.disconnected_timeout
  }

  /// The pair data went on before the selection is gone (its consent expired, or it failed
  /// or was removed) and no other valid pair may take its place. W3C webrtc-pc 5.6.4,
  /// "connected": "If consent checks [RFC7675] fail on the connection in use, and there are
  /// no other successful candidate pairs available, then the state transitions to
  /// "checking" (if there are candidate pairs remaining to be checked) or "disconnected"
  /// (if there are no candidate pairs to check, but the peer is still gathering and/or
  /// waiting for additional remote candidates)". `Checking` while a pair is still to be
  /// checked or a nomination is in flight: no pair has been nominated, so either may still
  /// produce one (RFC 8445 Section 8.1.1), which is where this differs from a nominated
  /// pair that loses consent (`lose_consent_waiting_for_candidates`: no other pair may be
  /// nominated in the session). Otherwise `Failed` at once, as a nominated pair is, or
  /// `Disconnected` until the indications are in and the PAC timer has expired
  /// ([`Agent::fail_or_hold`]). Before, the agent went `Checking` and failed only by the
  /// checking timer, a further `disconnected_timeout + failed_timeout` later.
  fn no_pair_left_before_the_selection(&mut self, now: Instant) {
    let nominating = self.is_controlling && self.nominated_pair.is_some();
    if nominating || self.pairs_left_to_check() {
      self.update_connection_state(Some(now), ConnectionState::Checking);
      self.checking_duration = now;
    } else {
      self.fail_or_hold(now, HeldFailure::ConsentExpired);
    }
  }

  /// Consent on the pair data goes on before the selection, judged as on a selected pair
  /// (`validate_selected_pair`; RFC 7675 Section 5.1 holds for any pair data is sent on,
  /// nominated or not): once a consent request has gone unanswered for
  /// `disconnected_timeout`, data moves to another valid pair with consent if there is one
  /// (`leave_a_silent_preselected_pair`), else the agent is `Disconnected`, and `Connected`
  /// again when one is answered (or another pair can take its place); at the consent expiry
  /// the pair is no longer used, its consent transactions are discarded and it is removed
  /// (Section 5.1: "the same ICE credentials MUST NOT be used on the affected 5-tuple
  /// again"), and `update_preselection` moves to another valid pair with consent or decides
  /// the state (`no_pair_left_before_the_selection`). Returns whether the pair is still in
  /// use.
  ///
  /// libwebrtc judges its selected connection the same way whether or not it was nominated:
  /// `P2PTransportChannel::ComputeIceTransportState` (p2p/base/p2p_transport_channel.cc) is
  /// "disconnected" when the selected connection is no longer writable after having been,
  /// with no nomination term, and its selected connection is chosen before the nomination
  /// (basic_ice_controller.cc). Before, the pair never reported `Disconnected` and the agent
  /// failed only by its checking timer, about 60 seconds after the path went dark.
  fn validate_preselected_pair(&mut self, now: Instant) -> bool {
    let Some(pair_index) = self.preselected_pair() else {
      return false;
    };
    let last_consent = self.pair_consent(pair_index).unwrap_or(self.start_time);
    let since_consent = now.saturating_duration_since(last_consent);
    if since_consent >= self.consent_expiry() {
      let (local_index, remote_index) = (
        self.candidate_pairs[pair_index].local_index,
        self.candidate_pairs[pair_index].remote_index,
      );
      warn!(
        "[{}]: consent expired on the pair in use before the selection {}: no longer sending on it",
        self.get_name(),
        self.candidate_pairs[pair_index]
      );
      self.pending_binding_requests.retain(|r| {
        !(r.consent
          && r.local_index == local_index
          && r.remote_index == remote_index)
      });
      self.remove_pair_at(now, pair_index, true);
      self.candidate_pairs[pair_index].consent_lost = true;
      self.update_preselection(now);
      return false;
    }
    if self.preselected_pair_silent(now) {
      // Another valid pair with consent takes its place (`leave_a_silent_preselected_pair`):
      // the agent is not `Disconnected`.
      self.update_preselection(now);
      if self.preselected_pair() != Some(pair_index) {
        return self.preselected_pair().is_some();
      }
      if self.connection_state == ConnectionState::Connected {
        self.update_connection_state(Some(now), ConnectionState::Disconnected);
      }
    } else if self.connection_state == ConnectionState::Disconnected
      && self.failure_held().is_none()
    {
      // Not `Completed`: the checks have not ended without a nomination.
      self.update_connection_state(Some(now), ConnectionState::Connected);
    }
    true
  }

  /// The consent requests on the pair data goes on before the selection (RFC 7675 Section
  /// 5.1), one per interval, each a new transaction sent once; the controlling agent's are
  /// plain Binding requests (the nomination is its own check).
  fn preselected_keepalive(&mut self, now: Instant) {
    if self.keepalive_interval == ZERO_DURATION {
      return;
    }
    let (Some(pair_index), Some(at)) = (
      self.preselected_pair(),
      self.cold().and_then(|c| c.preselected_consent_at),
    ) else {
      return;
    };
    if now < at {
      return;
    }
    let next_at = now + self.next_consent_interval();
    self.cold_mut().preselected_consent_at = Some(next_at);
    self.consent_unanswered_since.get_or_insert(now);
    self.candidate_pairs[pair_index].on_consent_request_sent_at(now);
    self.send_check(now, pair_index, false, true);
  }

  /// The valid pairs whose consent is kept while data goes on another one before the
  /// selection (`backup_keepalive`): pairs [`Agent::best_pre_selection_pair`] could move data
  /// to, not of the 5-tuple in use, one per 5-tuple, the [`MAX_BACKUP_CONSENT_PAIRS`] of
  /// highest priority (the first of equal priorities). None after the selection, for a lite
  /// agent, or without consent requests (`keepalive_interval` zero). A pair whose consent has
  /// expired, or that was left for its silence, is not one: its consent is kept, not sought.
  fn backup_pairs(&self) -> Vec<usize> {
    let Some(in_use) = self.preselected_pair() else {
      return Vec::new();
    };
    if self.lite
      || self.keepalive_interval == ZERO_DURATION
      || self.selected_pair.is_some()
      || self.selection_produced
    {
      return Vec::new();
    }
    let mut eligible: Vec<usize> = (0..self.candidate_pairs.len())
      .filter(|&index| {
        !self.same_five_tuple(in_use, index)
          && self.may_back_up_data_before_selection(index)
      })
      .collect();
    // Highest priority first; the sort is stable, so the first of equal priorities leads.
    eligible.sort_by_key(|&index| {
      std::cmp::Reverse(self.candidate_pairs[index].priority())
    });
    let mut backups = Vec::with_capacity(MAX_BACKUP_CONSENT_PAIRS);
    for index in eligible {
      if backups.len() == MAX_BACKUP_CONSENT_PAIRS {
        break;
      }
      if backups
        .iter()
        .all(|&backup| !self.same_five_tuple(backup, index))
      {
        backups.push(index);
      }
    }
    backups
  }

  /// Consent requests on the backup pairs (`backup_pairs`) before the selection, at the
  /// consent period, each a new transaction sent once, as on the pair in use
  /// (`preselected_keepalive`), so that when the pair in use goes silent data can move to
  /// one of them (`leave_a_silent_preselected_pair`) however long the nomination takes.
  /// Without them a valid pair's consent was its check's response alone, and expired 30
  /// seconds later: a pair in use that went silent after that had nothing to move to.
  ///
  /// RFC 8445 Section 12.1 lets data go on any valid pair before selected pairs are
  /// produced, and RFC 7675 Section 5.1 lets none go on a 5-tuple whose consent has expired;
  /// keeping a backup's consent is what keeps the first usable. libwebrtc pings every
  /// writable connection before ICE completes (`BasicIceController::IsPingable`; 2.5 s apart
  /// once stable, `kStrongAndStableWritableConnectionPingInterval`, p2p_constants.h); these
  /// requests are fewer: [`MAX_BACKUP_CONSENT_PAIRS`] pairs at the RFC 7675 period (4 to 6
  /// seconds, never under 4). Not after the selection: data then goes on the selected pair
  /// only (Section 12.1) and no other pair is nominated (Section 8.1.1), so a backup's
  /// consent has no use (Section 8.3 lets an agent free the other candidates).
  fn backup_keepalive(&mut self, now: Instant) {
    let backups = self.backup_pairs();
    for (index, pair) in self.candidate_pairs.iter_mut().enumerate() {
      if !backups.contains(&index) {
        pair.backup_consent_at = None;
      }
    }
    for index in backups {
      let at = match self.candidate_pairs[index].backup_consent_at {
        Some(at) => at,
        None => {
          // Its consent was given by its last response; the first request follows
          // one interval after it, as on the pair in use (`update_preselection`).
          let interval = self.next_consent_interval();
          let at = self
            .pair_consent(index)
            .map_or(now, |consent| (consent + interval).max(now));
          self.candidate_pairs[index].backup_consent_at = Some(at);
          at
        }
      };
      if now < at {
        continue;
      }
      let next = now + self.next_consent_interval();
      self.candidate_pairs[index].backup_consent_at = Some(next);
      self.candidate_pairs[index].on_consent_request_sent_at(now);
      self.send_check(now, index, false, true);
    }
  }

  /// The state of a connected agent whose consent is fresh: `Completed` once both sides
  /// have said they have no more candidates (W3C `RTCIceTransportState`: "finished
  /// gathering, received an indication that there are no more remote candidates, finished
  /// checking all candidate pairs and found a connection"; a peer that cannot trickle has
  /// none to come either), `Connected` until then.
  fn healthy_state(&self) -> ConnectionState {
    if self.no_more_remote_candidates() && self.local_gathering_complete {
      ConnectionState::Completed
    } else {
      ConnectionState::Connected
    }
  }

  /// One interval between two consent checks: 0.8 to 1.2 times the basic period, drawn from
  /// the crypto provider's RNG, and never under 4 seconds (RFC 7675 Section 5.1: "To prevent
  /// synchronization of consent checks, each interval MUST be randomized from between 0.8
  /// and 1.2 times the basic period. [...] Implementations MUST NOT set the period between
  /// checks to less than 4 seconds").
  pub(crate) fn next_consent_interval(&self) -> Duration {
    let mut bytes = [0_u8; 4];
    // Without randomness the period itself is the interval.
    let r = match self.crypto_provider.random().fill(&mut bytes) {
      Ok(()) => u64::from(u32::from_be_bytes(bytes)),
      Err(_) => u64::from(u32::MAX / 2),
    };
    // 0.8 + 0.4 * r / (2^32 - 1), in millionths.
    let factor = 800_000 + (r * 400_000) / u64::from(u32::MAX);
    let nanos =
      self.keepalive_interval.as_nanos() * u128::from(factor) / 1_000_000;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
      .max(MIN_CONSENT_INTERVAL)
  }

  /// How long after the last consent response the agent stops sending: the configured
  /// `disconnected_timeout + failed_timeout`, and 30 seconds at most (RFC 7675 Section 5.1:
  /// "Consent expires after 30 seconds. That is, if a valid STUN binding response has not
  /// been received from the remote peer's transport address in 30 seconds, the endpoint MUST
  /// cease transmission on that 5-tuple"). A `failed_timeout` of zero, which keeps a
  /// checking agent from failing, does not keep consent alive.
  pub(crate) fn consent_expiry(&self) -> Duration {
    if self.failed_timeout == ZERO_DURATION {
      CONSENT_EXPIRY
    } else {
      (self.disconnected_timeout + self.failed_timeout).min(CONSENT_EXPIRY)
    }
  }

  /// Checks if the selected pair is (still) valid.
  /// Re-evaluates the selected pair's liveness as of `now`.
  ///
  /// `now` comes from the caller so that this decision and the keepalive decision below are
  /// made against the same instant as the `contact(now)` that reached them.
  pub(crate) fn validate_selected_pair(&mut self, now: Instant) -> bool {
    let Some(pair_index) = self.selected_pair else {
      return false;
    };
    let remote_index = self.candidate_pairs[pair_index].remote_index;
    let remote = &self.remote_candidates[remote_index];

    if self.lite && self.remote_lite {
      // Two lite agents exchange no Binding requests at all (Section 6.1.1: "no
      // connectivity checks are ever sent"): ICE has no sign of life to judge by.
      self.update_connection_state(Some(now), self.healthy_state());
      return true;
    }

    if self.lite {
      // A lite agent sends no checks (RFC 8445 §2.5), so for it an authenticated request
      // from the peer is the only sign of life, judged by the configured timeouts.
      let last_received =
        remote.last_authenticated().unwrap_or(self.start_time);
      let disconnected_time = now.saturating_duration_since(last_received);

      // Only allow transitions to fail if a.failedTimeout is non-zero
      let mut total_time_to_failure = self.failed_timeout;
      if total_time_to_failure != ZERO_DURATION {
        total_time_to_failure += self.disconnected_timeout;
      }

      // Failed only with the indications that no candidate is to come (W3C webrtc-pc
      // 5.6.4); until then the silence is a loss of connectivity: Disconnected.
      let failed = total_time_to_failure != ZERO_DURATION
        && disconnected_time > total_time_to_failure;
      if failed && self.may_report_failed(now) {
        self.update_connection_state(Some(now), ConnectionState::Failed);
      } else if failed
        || (self.disconnected_timeout != ZERO_DURATION
          && disconnected_time > self.disconnected_timeout)
      {
        self.update_connection_state(Some(now), ConnectionState::Disconnected);
      } else {
        self.update_connection_state(Some(now), self.healthy_state());
      }
      return true;
    }

    // Consent (RFC 7675 §5.1) is refreshed only by an authenticated success response to
    // one of our own checks: not by non-STUN datagrams, not by unauthenticated
    // indications, and not by the peer's own requests, which say the peer is there but not
    // that it still wants our traffic.
    let last_consent = self.pair_consent(pair_index).unwrap_or(self.start_time);
    let since_consent = now.saturating_duration_since(last_consent);

    // Disconnected: a consent request has gone unanswered for `disconnected_timeout`.
    // (Consent requests are at least 4 seconds apart, so "no response for 5 seconds" alone
    // would be true between two answered requests.) With keepalives off nothing is ever
    // asked, and the time since the last response decides.
    let unanswered = if self.keepalive_interval == ZERO_DURATION {
      since_consent
    } else {
      self
        .consent_unanswered_since
        .map(|since| now.saturating_duration_since(since))
        .unwrap_or(ZERO_DURATION)
    };

    if since_consent >= self.consent_expiry() {
      if self.may_report_failed(now) {
        self.update_connection_state(Some(now), ConnectionState::Failed);
      } else {
        self.lose_consent_waiting_for_candidates(now, pair_index);
      }
    } else if self.disconnected_timeout != ZERO_DURATION
      && unanswered >= self.disconnected_timeout
    {
      let was = self.connection_state;
      self.update_connection_state(Some(now), ConnectionState::Disconnected);
      if was != ConnectionState::Disconnected {
        self.fall_back_to_another_nominated_pair(now);
      }
    } else {
      self.update_connection_state(Some(now), self.healthy_state());
    }

    true
  }

  /// Consent expired on the selected pair `pair_index` (RFC 7675 Section 5.1) while the agent
  /// may not report `Failed` yet ([`Agent::may_report_failed`]): more candidates may still
  /// come (local gathering not complete, or no end-of-candidates from the peer), or the PAC
  /// timer runs. W3C webrtc-pc 5.6.4, "connected": "If consent checks [RFC7675] fail on the
  /// connection in use, and there are no other successful candidate pairs available, then
  /// the state transitions to "checking" (if there are candidate pairs remaining to be
  /// checked) or "disconnected" (if there are no candidate pairs to check, but the peer is
  /// still gathering and/or waiting for additional remote candidates)"; "completed": "If
  /// consent checks [RFC7675] subsequently fail on all successful candidate pairs, the state
  /// transitions to "failed"", which also waits for the PAC timer (`Disconnected` until
  /// then). The pairs the nomination took out of the checklist (RFC 8445 Section 8.1.2,
  /// Failed since) are not "remaining to be checked". The pair is no longer used: its consent transactions are discarded and it
  /// is removed, so that nothing is sent or answered on it again (RFC 7675 Section 5.1); no
  /// other valid pair takes over without a nomination. The agent keeps its candidates and
  /// the other pairs, and fails once the indications are in and the PAC timer has expired
  /// ([`Agent::fail_or_hold`]).
  fn lose_consent_waiting_for_candidates(
    &mut self,
    now: Instant,
    pair_index: usize,
  ) {
    let (local_index, remote_index) = (
      self.candidate_pairs[pair_index].local_index,
      self.candidate_pairs[pair_index].remote_index,
    );
    warn!(
      "[{}]: consent expired on the selected pair {}: no longer sending on it",
      self.get_name(),
      self.candidate_pairs[pair_index]
    );
    self.pending_binding_requests.retain(|r| {
      !(r.consent
        && r.local_index == local_index
        && r.remote_index == remote_index)
    });
    // "After consent is lost, the same ICE credentials MUST NOT be used on the affected
    // 5-tuple again" (RFC 7675 Section 5.1): the pair is removed, so that no check is
    // sent on it, and marked, so that no request on it is answered. No other pair takes
    // over: the pair in use changes only by a nomination (RFC 8445 Sections 8.1.1 and
    // 8.1.2) or an ICE restart, so the selection is cleared first and `remove_pair_at`
    // (whose fallback is for a pair the application removes) selects nothing.
    self.set_selected_pair(Some(now), None);
    self.remove_pair_at(now, pair_index, true);
    self.candidate_pairs[pair_index].consent_lost = true;
    // The pairs the nomination took out of the checklist are Failed (RFC 8445 Section
    // 8.1.2, `conclude`): not left to check, and none of them could be nominated in this
    // ICE session (Section 8.1.1: "the agent MUST NOT nominate another pair for same
    // component of the data stream within the ICE session. Doing so requires an ICE
    // restart").
    if self.pairs_left_to_check() {
      self.update_connection_state(Some(now), ConnectionState::Checking);
      self.checking_duration = now;
    } else {
      self.fail_or_hold(now, HeldFailure::ConsentExpired);
    }
  }

  /// Whether a pair is still to be checked (W3C webrtc-pc 5.6.4 "candidate pairs remaining
  /// to be checked"): a triggered check queued, or a pair Frozen, Waiting or In Progress.
  fn pairs_left_to_check(&self) -> bool {
    !self.triggered_queue.is_empty()
      || self.candidate_pairs.iter().any(|p| {
        matches!(
          p.state,
          CandidatePairState::Frozen
            | CandidatePairState::Waiting
            | CandidatePairState::InProgress
        )
      })
  }

  /// Sends a STUN Binding request on the selected pair when the consent interval has run
  /// out (RFC 7675). Each one is a new transaction, sent once.
  pub(crate) fn check_keepalive(&mut self, now: Instant) {
    if self.keepalive_interval == ZERO_DURATION {
      return;
    }
    let Some(pair_index) = self.selected_pair else {
      return;
    };
    match self.next_consent_at {
      None => self.next_consent_at = Some(now + self.next_consent_interval()),
      Some(at) if now >= at => {
        self.next_consent_at = Some(now + self.next_consent_interval());
        self.consent_unanswered_since.get_or_insert(now);
        self.candidate_pairs[pair_index].on_consent_request_sent_at(now);
        // A consent check is a plain Binding request (RFC 7675 Section 5.1); RFC 8445
        // Section 7.1.2 asks for USE-CANDIDATE "in order to nominate a candidate
        // pair", which was done. libwebrtc's controlling agent repeats it on every
        // check of its selected pair: `nominate_on_consent_checks`.
        let use_candidate =
          self.is_controlling && self.nominate_on_consent_checks;
        self.send_check(now, pair_index, use_candidate, true);
      }
      Some(_) => {}
    }
  }

  /// When the agent next has something to do for its selected pair: send a consent request,
  /// notice that one went unanswered, or let consent expire. `None` without a selected pair
  /// and for a lite agent, whose timer is the periodic one.
  pub(crate) fn selected_pair_deadline(&self) -> Option<Instant> {
    let pair_index = self.selected_pair?;
    if self.lite {
      return None;
    }
    let last_consent = self.pair_consent(pair_index).unwrap_or(self.start_time);

    let mut deadline = last_consent + self.consent_expiry();
    if self.keepalive_interval != ZERO_DURATION {
      // Before the first `handle_timeout` after selection there is no schedule yet.
      deadline =
        deadline.min(self.next_consent_at.unwrap_or(self.last_checking_time));
    }
    if self.disconnected_timeout != ZERO_DURATION
      && self.connection_state != ConnectionState::Disconnected
    {
      let unanswered_since = if self.keepalive_interval == ZERO_DURATION {
        Some(last_consent)
      } else {
        self.consent_unanswered_since
      };
      if let Some(since) = unanswered_since {
        deadline = deadline.min(since + self.disconnected_timeout);
      }
    }
    Some(deadline)
  }

  /// Consent on the path an ICE restart left in use (RFC 7675 Section 5.1): sends the consent
  /// requests of the replaced generation, and retires the path when its consent expires.
  pub(crate) fn maintain_previous_generation(&mut self, now: Instant) {
    let Some(path) = self.previous_media_path() else {
      self.previous_generation = None;
      return;
    };
    let expiry = self.consent_expiry();
    let interval = self.next_consent_interval();
    let (lite, keepalive, controlling, tie_breaker, response_wait) = (
      self.lite,
      self.keepalive_interval != ZERO_DURATION,
      self.is_controlling,
      self.tie_breaker,
      self.consent_response_wait,
    );
    let Some(previous) = &mut self.previous_generation else {
      return;
    };
    // The transactions that ended without a response.
    previous.pending.retain(|r| r.until > now);

    if now.saturating_duration_since(previous.last_consent) >= expiry {
      warn!(
        "consent expired on the path kept across the ICE restart ({} -> {}): no longer sending on it",
        path.local_addr, path.peer_addr
      );
      if let Some(cold) = self.cold.as_deref_mut() {
        cold.previous_media_path = None;
        cold.previous_media_path_type = None;
      }
      self.previous_generation = None;
      // The kept path was what made the agent connected through the restart; without it
      // and with no pair of the new generation selected, the agent is checking.
      if self.selected_pair.is_none()
        && self.connection_state == ConnectionState::Connected
      {
        self.update_connection_state(Some(now), ConnectionState::Checking);
      }
      return;
    }

    if lite || !keepalive || now < previous.next_consent_at {
      return;
    }
    previous.next_consent_at = now + interval;

    let mut msg = Message::new();
    let built = (|| -> Result<()> {
      msg.reset();
      msg.write_header();
      apply_setter(&mut msg, &BINDING_REQUEST)?;
      apply_setter(&mut msg, &TransactionId::new())?;
      add_username_parts(
        &mut msg,
        &previous.remote_credentials.ufrag,
        &previous.local_credentials.ufrag,
      )?;
      if controlling {
        apply_setter(
          &mut msg,
          &crate::attributes::control::AttrControlling(tie_breaker),
        )?;
      } else {
        apply_setter(
          &mut msg,
          &crate::attributes::control::AttrControlled(tie_breaker),
        )?;
      }
      apply_setter(
        &mut msg,
        &crate::attributes::priority::PriorityAttr(previous.priority),
      )?;
      let integrity = MessageIntegrity::new_short_term_integrity_with_provider(
        previous.remote_credentials.pwd.clone(),
        self.crypto_provider.crypto(),
      );
      apply_setter(&mut msg, &integrity)?;
      apply_setter(&mut msg, &FINGERPRINT)?;
      Ok(())
    })();
    if let Err(err) = built {
      error!("{}", err);
      return;
    }
    if previous.pending.len() >= MAX_PREVIOUS_GENERATION_TRANSACTIONS {
      previous.pending.remove(0);
    }
    let wait =
      consent_response_wait(response_wait, previous.rto.start(now), expiry);
    previous.pending.push(PreviousConsentRequest {
      transaction_id: msg.transaction_id,
      sent: now,
      until: now + wait,
    });
    self.write_outs.push_back(TaggedBytesMut {
      now,
      transport: TransportContext {
        local_addr: path.local_addr,
        peer_addr: path.peer_addr,
        ecn: None,
        transport_protocol: path.transport_protocol,
      },
      message: BytesMut::from(&msg.raw[..]),
    });
  }

  /// When `maintain_previous_generation` next has something to do.
  pub(crate) fn previous_generation_deadline(&self) -> Option<Instant> {
    let previous = self.previous_generation.as_ref()?;
    self.previous_media_path()?;
    let expires = previous.last_consent + self.consent_expiry();
    if self.lite || self.keepalive_interval == ZERO_DURATION {
      Some(expires)
    } else {
      Some(expires.min(previous.next_consent_at))
    }
  }

  /// STUN on the path an ICE restart left in use that belongs to the replaced generation:
  /// the peer's consent requests, which name the old local fragment and are answered with
  /// the old password, and the responses to ours. Returns whether `msg` was one of them.
  pub(crate) fn handle_previous_generation(
    &mut self,
    msg: &TaggedBytesMut,
  ) -> bool {
    let (Some(path), Some(previous)) =
      (self.previous_media_path(), &self.previous_generation)
    else {
      return false;
    };
    if msg.transport.local_addr != path.local_addr
      || msg.transport.peer_addr != path.peer_addr
      || msg.transport.transport_protocol != path.transport_protocol
      || !is_stun_message(&msg.message)
    {
      return false;
    }
    let mut m = Message {
      raw: msg.message.to_vec(),
      ..Message::default()
    };
    if m.decode().is_err() || m.typ.method != METHOD_BINDING {
      return false;
    }

    if m.typ.class == CLASS_REQUEST {
      if assert_inbound_username(&m, &previous.local_credentials.ufrag).is_err()
        || assert_inbound_message_integrity(
          &mut m,
          previous.local_credentials.pwd.as_bytes(),
          self.crypto_provider.crypto(),
        )
        .is_err()
      {
        return false;
      }
      let mut out = Message::new();
      let built = (|| -> Result<()> {
        out.reset();
        out.write_header();
        apply_setter(&mut out, &m.transaction_id)?;
        apply_setter(&mut out, &BINDING_SUCCESS)?;
        apply_setter(
          &mut out,
          &XorMappedAddress {
            ip: path.peer_addr.ip(),
            port: path.peer_addr.port(),
          },
        )?;
        let integrity =
          MessageIntegrity::new_short_term_integrity_with_provider(
            previous.local_credentials.pwd.clone(),
            self.crypto_provider.crypto(),
          );
        apply_setter(&mut out, &integrity)?;
        apply_setter(&mut out, &FINGERPRINT)?;
        Ok(())
      })();
      if let Err(err) = built {
        error!("{}", err);
        return true;
      }
      self.write_outs.push_back(TaggedBytesMut {
        now: msg.now,
        transport: TransportContext {
          local_addr: path.local_addr,
          peer_addr: path.peer_addr,
          ecn: None,
          transport_protocol: path.transport_protocol,
        },
        message: BytesMut::from(&out.raw[..]),
      });
      if self.lite
        && let Some(previous) = &mut self.previous_generation
      {
        previous.last_consent = msg.now;
      }
      return true;
    }

    if m.typ.class == CLASS_SUCCESS_RESPONSE
      || m.typ.class == CLASS_ERROR_RESPONSE
    {
      // Matched by transaction id, to a transaction that is still in progress (RFC
      // 8489 Section 6.3).
      let Some(position) = previous.pending.iter().position(|r| {
        r.transaction_id == m.transaction_id && r.until > msg.now
      }) else {
        return false;
      };
      if assert_inbound_message_integrity(
        &mut m,
        previous.remote_credentials.pwd.as_bytes(),
        self.crypto_provider.crypto(),
      )
      .is_err()
      {
        // Claims to answer our transaction but is not signed by the peer: dropped.
        return true;
      }
      let is_success = m.typ.class == CLASS_SUCCESS_RESPONSE;
      if is_success && !m.contains(stun::attributes::ATTR_XORMAPPED_ADDRESS) {
        // RFC 8489 Section 6.3.3: a Binding success response without
        // XOR-MAPPED-ADDRESS fails the client's checks; discarded, no consent.
        return true;
      }
      if let Some(previous) = &mut self.previous_generation {
        let request = previous.pending.remove(position);
        if is_success {
          previous.last_consent = msg.now;
          // Each consent request is sent once: its response gives the round trip.
          previous
            .rto
            .sample(msg.now.saturating_duration_since(request.sent), msg.now);
        }
      }
      return true;
    }

    false
  }

  pub(crate) fn request_connectivity_check(&mut self) {
    // Defer the connectivity check to `handle_timeout` instead of running it
    // inline. Running `contact()` here is re-entrant: it can advance the state
    // to `Failed`, which calls `delete_all_candidates()` and wipes the candidate
    // and pair vectors while a caller still holds indices into them (for example
    // `handle_inbound` while adding a peer-reflexive candidate). See issue #88.
    self.force_candidate_contact = true;
  }

  /// Remove all candidates.
  /// This closes any listening sockets and removes both the local and remote candidate lists.
  ///
  /// This is used for restarts, failures and on close.
  pub(crate) fn delete_all_candidates(&mut self, keep_local_candidates: bool) {
    if !keep_local_candidates {
      self.local_candidates.clear();
    } else {
      // What the agent learned from the mapped addresses of the old generation's
      // responses goes with that generation.
      self
        .local_candidates
        .retain(|c| c.candidate_type() != CandidateType::PeerReflexive);
    }
    self.remote_candidates.clear();
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.unpaired_remotes.clear();
    }
    self.triggered_queue.clear();
    // The names the old generation's candidates gave are not looked up any more: a query
    // left pending would keep the failed-check gate open and its answer would add a
    // candidate of the old generation.
    if let Some(m) = self.mdns_state.as_deref_mut() {
      for (query_id, _) in m.mdns_queries.drain() {
        if let Some(mdns_conn) = &mut self.mdns {
          mdns_conn.cancel_query(query_id);
        }
      }
    }

    // Candidate pairs reference candidates by index, so once the candidates are
    // removed every pair - and the `selected_pair`/`nominated_pair` indices into
    // the pair list - is dangling and must be dropped to avoid out-of-bounds
    // access. `remote_candidates` is always cleared here, so no pair can remain
    // valid even when the local candidates are kept. See issue #88.
    self.announce_all_pairs_removed();
    self.candidate_pairs = Vec::new();
    self.selected_pair = None;
    self.nominated_pair = None;
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.preselected_pair = None;
      cold.preselected_consent_at = None;
      cold.nomination_proposal = None;
      cold.declined_nominations.clear();
    }
    self.bump_selected_pair_version();
  }

  pub(crate) fn find_remote_candidate(
    &self,
    addr: SocketAddr,
  ) -> Option<usize> {
    for (index, c) in self.remote_candidates.iter().enumerate() {
      if c.addr() == addr {
        return Some(index);
      }
    }
    None
  }

  /// The local candidate a datagram that arrived on `addr` belongs to.
  ///
  /// RFC 8445 Section 7.3.1.4: "The local candidate will be either a host candidate [...] or
  /// a relayed candidate [...]. The local candidate can never be a server-reflexive
  /// candidate." A reflexive candidate is returned only when the application never added
  /// the host candidate that is its base.
  pub(crate) fn find_local_candidate(
    &self,
    addr: SocketAddr,
    transport_protocol: TransportProtocol,
  ) -> Option<usize> {
    // An exact address match wins over the TCP active candidates' IP-only match: a
    // connection accepted on a passive candidate arrives on that candidate's own address,
    // and must not be credited to an active candidate on the same IP that happens to be
    // listed first.
    let mut active_on_ip = None;
    let mut reflexive_on_base = None;
    for (index, c) in self.local_candidates.iter().enumerate() {
      // A freed candidate (RFC 8445 Section 8.3.2) no longer receives.
      if c.freed || c.network_type().to_protocol() != transport_protocol {
        continue;
      }
      let reflexive = matches!(
        c.candidate_type(),
        CandidateType::ServerReflexive | CandidateType::PeerReflexive
      );

      // TCP active candidates use port 9 as a placeholder in signalling, but each
      // connection they open has its own ephemeral port: they match by IP alone.
      if c.tcp_type() == TcpType::Active
        && transport_protocol == TransportProtocol::TCP
      {
        if active_on_ip.is_none() && !reflexive && c.addr().ip() == addr.ip() {
          active_on_ip = Some(index);
        }
      } else if reflexive {
        if reflexive_on_base.is_none()
          && c.candidate_type() == CandidateType::ServerReflexive
          && c.related_address().is_some_and(|related| {
            related.address == addr.ip().to_string()
              && related.port == addr.port()
          })
        {
          reflexive_on_base = Some(index);
        }
      } else if c.addr() == addr {
        return Some(index);
      }
    }
    active_on_ip.or(reflexive_on_base)
  }

  /// Answers the Binding request `m`, which arrived on `local_index` from `remote_addr`, with
  /// a success response: XOR-MAPPED-ADDRESS is the request's source (RFC 8445 Section
  /// 7.3.1.2), MESSAGE-INTEGRITY uses the local password, FINGERPRINT closes it.
  pub(crate) fn send_binding_success(
    &mut self,
    now: Instant,
    m: &Message,
    local_index: usize,
    remote_addr: SocketAddr,
  ) {
    let (ip, port) = (remote_addr.ip(), remote_addr.port());

    let mut out = Message::new();
    let result = (|| -> Result<()> {
      out.reset();
      out.write_header();
      apply_setter(&mut out, &m.transaction_id)?;
      apply_setter(&mut out, &BINDING_SUCCESS)?;
      apply_setter(&mut out, &XorMappedAddress { ip, port })?;
      // RFC 8489 Section 6.3.1.1: a success response SHOULD carry SOFTWARE.
      if let Some(software) = self.software() {
        add_software(&mut out, software)?;
      }
      self.add_answer_integrity(&mut out)?;
      apply_setter(&mut out, &FINGERPRINT)?;
      Ok(())
    })();

    if let Err(err) = result {
      warn!(
        "[{}]: Failed to handle inbound ICE from: {} to: {} error: {}",
        self.get_name(),
        self.local_candidates[local_index],
        remote_addr,
        err
      );
    } else {
      // Track response sent on the candidate pair
      if let Some(remote_index) = self.find_remote_candidate(remote_addr)
        && let Some(pair_index) = self.find_pair(local_index, remote_index)
      {
        self.candidate_pairs[pair_index].on_response_sent();
      }
      self.send_stun_to(now, &out, local_index, remote_addr);
    }
  }

  /// Appends the response integrity attribute directly onto `out` without boxing a `Setter`.
  fn add_answer_integrity(&self, out: &mut Message) -> Result<()> {
    let local_pwd = &self.ufrag_pwd.local_credentials.pwd;
    let crypto = self.crypto_provider.crypto();
    match self.answer_integrity {
      IntegrityAlgorithm::Sha1 => {
        let integrity =
          MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd.clone(),
            crypto,
          );
        apply_setter(out, &integrity)
      }
      IntegrityAlgorithm::Sha256 => {
        let integrity = MessageIntegritySha256::short_term(local_pwd, crypto)?;
        apply_setter(out, &integrity)
      }
    }
  }

  /// The integrity attribute of a response to the request being answered, with the local
  /// password: MESSAGE-INTEGRITY-SHA256 when the request was authenticated by one, else
  /// MESSAGE-INTEGRITY (RFC 8489 Section 9.1.3: "A response to a request that contains
  /// a MESSAGE-INTEGRITY-SHA256 attribute MUST include the MESSAGE-INTEGRITY-SHA256
  /// attribute [...] only one of these attributes can appear in a response").
  fn answer_integrity_setter(&self) -> Result<Box<dyn Setter + '_>> {
    let local_pwd = self.ufrag_pwd.local_credentials.pwd.clone();
    let crypto = self.crypto_provider.crypto();
    Ok(match self.answer_integrity {
      IntegrityAlgorithm::Sha1 => {
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
          local_pwd, crypto,
        ))
      }
      IntegrityAlgorithm::Sha256 => {
        Box::new(MessageIntegritySha256::short_term(&local_pwd, crypto)?)
      }
    })
  }

  /// Sends a 487 (Role Conflict) error response.
  /// RFC 8445 Section 7.3.1.1
  pub(crate) fn send_role_conflict_error(
    &mut self,
    now: Instant,
    m: &Message,
    local_index: usize,
    remote_addr: SocketAddr,
  ) {
    use stun::error_code::*;

    let mut out = Message::new();
    let result = (|| -> Result<()> {
      out.reset();
      out.write_header();
      apply_setter(&mut out, &m.transaction_id)?;
      apply_setter(&mut out, &stun::message::BINDING_ERROR)?;
      apply_setter(&mut out, &CODE_ROLE_CONFLICT)?;
      self.add_answer_integrity(&mut out)?;
      apply_setter(&mut out, &FINGERPRINT)?;
      Ok(())
    })();

    if let Err(err) = result {
      warn!(
        "[{}]: Failed to send role conflict error from: {} to: {} error: {}",
        self.get_name(),
        self.local_candidates[local_index],
        remote_addr,
        err
      );
    } else {
      debug!(
        "[{}]: Sent 487 Role Conflict error from {} to {}",
        self.get_name(),
        self.local_candidates[local_index],
        remote_addr
      );
      self.send_stun_to(now, &out, local_index, remote_addr);
    }
  }

  /// Answers a request that carries unknown comprehension-required attributes with a 420
  /// (Unknown Attribute) error response listing them (RFC 8489 Section 6.3.1), signed like
  /// every response.
  fn send_unknown_attributes_error(
    &mut self,
    now: Instant,
    m: &Message,
    unknown: &[AttrType],
    local_index: usize,
    remote_addr: SocketAddr,
  ) {
    let response = self.answer_integrity_setter().and_then(|integrity| {
      stun::validated::unknown_attributes_response(
        m,
        unknown,
        &[integrity, Box::new(FINGERPRINT)],
      )
    });
    match response {
      Ok(out) => self.send_stun_to(now, &out, local_index, remote_addr),
      Err(err) => warn!(
        "[{}]: cannot build the 420 response for {}: {}",
        self.get_name(),
        remote_addr,
        err
      ),
    }
  }

  /// Switches the ICE agent role and recomputes all candidate pair priorities.
  /// RFC 8445 Section 7.3.1.1
  pub(crate) fn switch_role(&mut self, now: Instant) {
    self.is_controlling = !self.is_controlling;

    // Recompute priorities for all candidate pairs
    // The priority calculation depends on ice_role_controlling
    for pair in &mut self.candidate_pairs {
      pair.ice_role_controlling = self.is_controlling;
    }

    // Clear nominated pair when switching roles: only the controlling agent nominates.
    self.nominated_pair = None;
    if let Some(cold) = self.cold.as_deref_mut() {
      cold.nomination_proposal = None;
      cold.declined_nominations.clear();
    }
    for pair in &mut self.candidate_pairs {
      pair.nominate = false;
    }

    info!(
      "[{}]: Role switched, recomputed {} candidate pair priorities",
      self.get_name(),
      self.candidate_pairs.len()
    );

    self.event_outs.push_back(TaggedEvent {
      now,
      event: Event::RoleChange(self.is_controlling),
    });
  }

  /// RFC 8445 Section 7.3.1.1, Detecting and Repairing Role Conflicts, for an authenticated
  /// Binding request. Returns `true` when the request must be answered with a 487 (Role
  /// Conflict) error response and nothing else; otherwise the agent has kept or switched its
  /// role and the request is processed as usual.
  fn detect_role_conflict(
    &mut self,
    now: Instant,
    m: &Message,
  ) -> Result<bool> {
    if self.is_controlling {
      if m.contains(ATTR_ICE_CONTROLLING) {
        let mut remote = crate::attributes::control::AttrControlling::default();
        remote.get_from(m)?;
        debug!(
          "[{}]: Role conflict detected (both controlling), local tiebreaker: {}, remote tiebreaker: {}",
          self.get_name(),
          self.tie_breaker,
          remote.0
        );
        // "If the agent's tiebreaker value is larger than or equal to the contents of
        // the ICE-CONTROLLING attribute, the agent generates a Binding error response
        // and includes an ERROR-CODE attribute with a value of 487 (Role Conflict) but
        // retains its role."
        if self.tie_breaker >= remote.0 {
          return Ok(true);
        }
        // "If the agent's tiebreaker value is less than the contents of the
        // ICE-CONTROLLING attribute, the agent switches to the controlled role."
        self.switch_role(now);
      } else if m.contains(ATTR_USE_CANDIDATE) {
        // USE-CANDIDATE only has meaning on the controlled side (RFC 8445 7.3.1.5), and
        // role conflicts are decided by ICE-CONTROLLING/ICE-CONTROLLED alone. Like
        // libwebrtc, ignore it and answer the check.
        debug!(
          "[{}]: USE-CANDIDATE without ICE-CONTROLLING while controlling; ignoring USE-CANDIDATE and answering the check",
          self.get_name(),
        );
      }
    } else if m.contains(ATTR_ICE_CONTROLLED) {
      let mut remote = crate::attributes::control::AttrControlled::default();
      remote.get_from(m)?;
      debug!(
        "[{}]: Role conflict detected (both controlled), local tiebreaker: {}, remote tiebreaker: {}",
        self.get_name(),
        self.tie_breaker,
        remote.0
      );
      // "If the agent's tiebreaker value is larger than or equal to the contents of the
      // ICE-CONTROLLED attribute, the agent switches to the controlling role."
      if self.tie_breaker >= remote.0 {
        self.switch_role(now);
      } else {
        // "... less than ...: the agent generates a Binding error response and
        // includes an ERROR-CODE attribute with a value of 487 (Role Conflict) but
        // retains its role."
        return Ok(true);
      }
    }

    Ok(false)
  }

  pub(crate) fn handle_inbound(
    &mut self,
    now: Instant,
    m: &mut Message,
    local_index: usize,
    remote_addr: SocketAddr,
  ) -> Result<()> {
    if m.typ.method != METHOD_BINDING
      || !(m.typ.class == CLASS_SUCCESS_RESPONSE
        || m.typ.class == CLASS_ERROR_RESPONSE
        || m.typ.class == CLASS_REQUEST
        || m.typ.class == CLASS_INDICATION)
    {
      trace!(
        "[{}]: unhandled STUN from {} to {} class({}) method({})",
        self.get_name(),
        remote_addr,
        self.local_candidates[local_index],
        m.typ.class,
        m.typ.method
      );
      return Err(Error::ErrUnhandledStunpacket);
    }

    if m.typ.class == CLASS_REQUEST {
      return self.handle_inbound_request(now, m, local_index, remote_addr);
    }

    let Some(remote_credentials) = &self.ufrag_pwd.remote_credentials else {
      debug!(
        "[{}]: ufrag_pwd.remote_credentials.is_none",
        self.get_name(),
      );
      return Err(Error::ErrPasswordEmpty);
    };

    let remote_candidate_index = self.find_remote_candidate(remote_addr);
    // Whether a response answered a live transaction (see `handle_success_response`).
    let mut answered = false;
    if m.typ.class == CLASS_SUCCESS_RESPONSE
      || m.typ.class == CLASS_ERROR_RESPONSE
    {
      // A response: FINGERPRINT when present, MESSAGE-INTEGRITY with the peer's
      // password, no unknown comprehension-required attribute, or it is discarded (RFC
      // 8489 Sections 6.3.3 and 9.1.4). Only what the integrity covers is read.
      //
      // The agent's requests carry MESSAGE-INTEGRITY only, so a response is checked by
      // that attribute only (RFC 8489 Section 9.1.4: "the algorithm in the response has
      // to match; otherwise, the response MUST be discarded"), and so is every later
      // transaction with the peer (Section 9.1.5).
      let known = ice_known_attributes();
      match stun::validated::Validator::new()
        .known_attributes(&known)
        .authenticate_with(
          m,
          IntegrityAlgorithm::Sha1,
          remote_credentials.pwd.as_bytes(),
          self.crypto_provider.crypto(),
        ) {
        Ok(valid) => *m = valid.into_message(),
        Err(rejection) => {
          warn!(
            "[{}]: discard message from ({}), {}",
            self.get_name(),
            remote_addr,
            rejection
          );
          if !matches!(
            rejection,
            stun::validated::Rejection::UnknownAttributes(_)
          ) {
            self.note_unauthentic_response(m.transaction_id);
          }
          // RFC 8489 Section 6.3.4: an (authenticated) error response with unknown
          // comprehension-required attributes means the transaction failed. (A
          // success response with them is discarded, Section 6.3.3, and the
          // transaction goes on.)
          if m.typ.class == CLASS_ERROR_RESPONSE
            && matches!(
              rejection,
              stun::validated::Rejection::UnknownAttributes(_)
            )
          {
            self.handle_failed_transaction(now, m.transaction_id, remote_addr);
          }
          return Err(rejection_error(&rejection));
        }
      }

      // A response is matched to its request by transaction id (RFC 8445 Section
      // 7.2.5); where it came from is then checked against where the request went.
      answered = if m.typ.class == CLASS_SUCCESS_RESPONSE {
        self.handle_success_response(now, m, local_index, remote_addr)
      } else {
        self.handle_error_response(now, m, remote_addr)
      };

      if remote_candidate_index.is_none() {
        warn!(
          "[{}]: discard response from ({}), no such remote",
          self.get_name(),
          remote_addr
        );
        return Err(Error::ErrUnhandledStunpacket);
      }
    }

    // RFC 8489 Section 6.3.2: an indication (a lite peer's keepalive) with unknown
    // comprehension-required attributes, or a wrong FINGERPRINT, is discarded.
    if m.typ.class == CLASS_INDICATION
      && let Err(rejection) = stun::validated::Validator::new()
        .known_attributes(&ice_known_attributes())
        .unauthenticated(m)
    {
      debug!(
        "[{}]: discard indication from ({}), {}",
        self.get_name(),
        remote_addr,
        rejection
      );
      return Err(rejection_error(&rejection));
    }

    if let Some(remote) =
      remote_candidate_index.and_then(|i| self.remote_candidates.get_mut(i))
    {
      remote.seen(now, false);
      // Responses reaching here passed MESSAGE-INTEGRITY; indications did not and carry
      // none. A signed response is evidence of the peer only when it answered a live
      // transaction: one replayed after its transaction ended (a captured success
      // response sent again) passes MESSAGE-INTEGRITY all the same, and used to keep
      // `last_authenticated`, and with it a nomination and the consent check, alive.
      if answered {
        remote.last_authenticated = Some(now);
      }
    }

    Ok(())
  }

  /// A Binding request (RFC 8445 Section 7.3): authenticated with the short-term credential,
  /// then answered and processed, or, before the peer's credentials are known, answered and
  /// remembered.
  fn handle_inbound_request(
    &mut self,
    now: Instant,
    m: &mut Message,
    local_index: usize,
    remote_addr: SocketAddr,
  ) -> Result<()> {
    // RFC 8489 Sections 6.3 and 9.1.3, through `rtci-stun`'s validator: FINGERPRINT is
    // verified when present, MESSAGE-INTEGRITY with the local password, and from here on
    // only what the integrity covers is read: USERNAME, the role attributes, PRIORITY,
    // USE-CANDIDATE. An attribute appended after it does not exist for the agent.
    // The validator verifies MESSAGE-INTEGRITY-SHA256 when the request has it, and the
    // answers carry the attribute that was verified (Section 9.1.3).
    self.answer_integrity = if m.contains(ATTR_MESSAGE_INTEGRITY_SHA256) {
      IntegrityAlgorithm::Sha256
    } else {
      IntegrityAlgorithm::Sha1
    };
    let known = ice_known_attributes();
    let validated = stun::validated::Validator::new()
      .known_attributes(&known)
      .authenticate(
        m,
        self.ufrag_pwd.local_credentials.pwd.as_bytes(),
        self.crypto_provider.crypto(),
      );
    match validated {
      Ok(valid) => *m = valid.into_message(),
      Err(stun::validated::Rejection::UnknownAttributes(unknown)) => {
        // RFC 8489 Section 6.3.1: an authenticated request with a comprehension-
        // required attribute the agent does not know is answered 420 with the list.
        self.send_unknown_attributes_error(
          now,
          m,
          &unknown,
          local_index,
          remote_addr,
        );
        return Err(Error::ErrUnhandledStunpacket);
      }
      Err(rejection) => {
        warn!(
          "[{}]: discard message from ({}), {}",
          self.get_name(),
          remote_addr,
          rejection
        );
        // RFC 8489 Section 9.1.3, in its order: no MESSAGE-INTEGRITY or no USERNAME
        // is 400; a username that is not valid here is 401; a MESSAGE-INTEGRITY that
        // does not match is 401. (A FINGERPRINT that does not match is not answered:
        // the datagram is not STUN for this agent, Section 7.3.)
        use stun::error_code::CODE_BAD_REQUEST;
        use stun::error_code::CODE_UNAUTHENTICATED;
        use stun::validated::Rejection;
        let code = match rejection {
          Rejection::IntegrityMissing => Some(CODE_BAD_REQUEST),
          Rejection::IntegrityMismatch if !m.contains(ATTR_USERNAME) => {
            Some(CODE_BAD_REQUEST)
          }
          Rejection::IntegrityMismatch => Some(CODE_UNAUTHENTICATED),
          _ => None,
        };
        if let Some(code) = code {
          self.reject_unauthenticated_request(
            now,
            m,
            code,
            local_index,
            remote_addr,
          );
        }
        return Err(rejection_error(&rejection));
      }
    }
    if let Err(err) =
      assert_inbound_username(m, &self.ufrag_pwd.local_credentials.ufrag)
    {
      warn!(
        "[{}]: discard message from ({}), {}",
        self.get_name(),
        remote_addr,
        err
      );
      // The integrity matched, so the sender holds the password: the username is
      // absent (400) or not this agent's (401).
      let code = if m.contains(ATTR_USERNAME) {
        stun::error_code::CODE_UNAUTHENTICATED
      } else {
        stun::error_code::CODE_BAD_REQUEST
      };
      self.reject_unauthenticated_request(
        now,
        m,
        code,
        local_index,
        remote_addr,
      );
      return Err(err);
    }

    if self.ufrag_pwd.remote_credentials.is_none() {
      // RFC 8445 Section 7.3: "it is possible (and in fact very likely) that the
      // initiating agent will receive a Binding request prior to receiving the candidates
      // from its peer. If this happens, the agent MUST immediately generate a response
      // [...] Once the answer is received, it MUST proceed with the remaining steps."
      // A source the destination policy refuses is not answered, now or later. Nor is
      // one the embedder's address policy would refuse as a peer-reflexive candidate
      // (what the source of a request from no known candidate becomes, Section 7.3.1.3,
      // once the credentials are here): answered now, it would have its answer, and its
      // reflexive address in it, before the policy was ever asked about it.
      if !self.remote_policy.allows_candidate(remote_addr)
        || (self.find_remote_candidate(remote_addr).is_none()
          && !self
            .remote_policy
            .address
            .allows(remote_addr, AddressPurpose::PeerReflexiveSource))
      {
        return Err(Error::ErrUnhandledStunpacket);
      }
      self.send_binding_success(now, m, local_index, remote_addr);
      self.remember_early_request(m, local_index, remote_addr);
      return Ok(());
    }

    self.process_binding_request(now, m, local_index, remote_addr, true)
  }

  /// Answers a Binding request that failed the short-term credential check with `code` (400
  /// or 401, RFC 8489 Section 9.1.3), unless the agent is set to drop such requests.
  ///
  /// The source of such a request is unverified, so the answer must be of no use to someone
  /// who forged it: the response carries the error code and FINGERPRINT only (no reason
  /// phrase, and no MESSAGE-INTEGRITY: there is no key the two share), it is sent only when
  /// it is no longer than the request, and at most [`MAX_UNAUTHENTICATED_RESPONSE_BURST`]
  /// of them go out in a burst, one more per [`UNAUTHENTICATED_RESPONSE_INTERVAL`]. Past
  /// that the request is dropped.
  fn reject_unauthenticated_request(
    &mut self,
    now: Instant,
    m: &Message,
    code: stun::error_code::ErrorCode,
    local_index: usize,
    remote_addr: SocketAddr,
  ) {
    if self.unauthenticated_requests == UnauthenticatedRequests::Drop
      || !self.remote_policy.allows_candidate(remote_addr)
      || !self.remote_policy.allows_pair(
        self.local_candidates[local_index].base_addr(),
        remote_addr,
      )
    {
      return;
    }
    // The token bucket: one token per interval since the last refill, up to the burst.
    let elapsed =
      now.saturating_duration_since(self.unauthenticated_response_refill);
    let earned =
      elapsed.as_nanos() / UNAUTHENTICATED_RESPONSE_INTERVAL.as_nanos();
    if earned > 0 {
      let earned = u32::try_from(earned).unwrap_or(u32::MAX);
      self.unauthenticated_response_tokens = self
        .unauthenticated_response_tokens
        .saturating_add(earned)
        .min(MAX_UNAUTHENTICATED_RESPONSE_BURST);
      self.unauthenticated_response_refill = if self
        .unauthenticated_response_tokens
        == MAX_UNAUTHENTICATED_RESPONSE_BURST
      {
        now
      } else {
        self.unauthenticated_response_refill
          + UNAUTHENTICATED_RESPONSE_INTERVAL * earned
      };
    }
    if self.unauthenticated_response_tokens == 0 {
      return;
    }

    let mut out = Message::new();
    let built = (|| -> Result<()> {
      out.reset();
      out.write_header();
      apply_setter(
        &mut out,
        &MessageType::new(METHOD_BINDING, CLASS_ERROR_RESPONSE),
      )?;
      apply_setter(&mut out, &m.transaction_id)?;
      apply_setter(
        &mut out,
        &stun::error_code::ErrorCodeAttribute {
          code,
          reason: vec![],
        },
      )?;
      apply_setter(&mut out, &FINGERPRINT)?;
      Ok(())
    })();
    if let Err(err) = built {
      warn!(
        "[{}]: cannot build the {} response for {}: {}",
        self.get_name(),
        code.0,
        remote_addr,
        err
      );
      return;
    }
    if out.raw.len() > m.raw.len() {
      // Never more bytes out than came in.
      return;
    }
    self.unauthenticated_response_tokens -= 1;
    self.send_stun_to(now, &out, local_index, remote_addr);
  }

  fn remember_early_request(
    &mut self,
    m: &Message,
    local_index: usize,
    remote_addr: SocketAddr,
  ) {
    use crate::attributes::nomination::nomination_of;

    let local = &self.local_candidates[local_index];
    let request = EarlyRequest {
      message: m.clone(),
      // What the datagram arrived on is the candidate's base.
      local_addr: local.base_addr(),
      transport_protocol: local.network_type().to_protocol(),
      remote_addr,
    };
    let early_requests = &mut self.cold_mut().early_requests;
    if let Some(known) = early_requests.iter_mut().find(|r| {
      r.local_addr == request.local_addr
        && r.transport_protocol == request.transport_protocol
        && r.remote_addr == remote_addr
    }) {
      // One entry per path; a nomination is not forgotten for a later plain check.
      if nomination_of(&request.message) >= nomination_of(&known.message) {
        *known = request;
      }
    } else if early_requests.len() < MAX_EARLY_REQUESTS {
      early_requests.push(request);
    }
  }

  /// Runs RFC 8445 Sections 7.3.1.3 to 7.3.1.5 for the requests that were answered before the
  /// peer's credentials arrived.
  pub(crate) fn process_early_requests(&mut self, now: Instant) {
    if self.ufrag_pwd.remote_credentials.is_none() {
      return;
    }
    let Some(early_requests) = self
      .cold
      .as_deref_mut()
      .map(|c| std::mem::take(&mut c.early_requests))
    else {
      return;
    };
    for request in early_requests {
      let Some(local_index) = self
        .find_local_candidate(request.local_addr, request.transport_protocol)
      else {
        continue;
      };
      let _ = self.process_binding_request(
        now,
        &request.message,
        local_index,
        request.remote_addr,
        false,
      );
    }
  }

  /// Processes an authenticated Binding request: role conflict (Section 7.3.1.1), the
  /// response (7.3.1.2), a peer-reflexive remote candidate (7.3.1.3), the triggered check
  /// (7.3.1.4) and the nominated flag (7.3.1.5). `respond` is false for a request that was
  /// answered when it arrived, before the peer's credentials were known.
  fn process_binding_request(
    &mut self,
    now: Instant,
    m: &Message,
    local_index: usize,
    remote_addr: SocketAddr,
    respond: bool,
  ) -> Result<()> {
    // Role conflicts are acted on only for a request that passed the username and
    // MESSAGE-INTEGRITY checks: an unauthenticated datagram must not be able to flip our
    // ICE role, re-prioritise every pair and clear the nomination. A request that gets the
    // 487 gets nothing else: no success response, no candidate, no triggered check.
    if respond && self.detect_role_conflict(now, m)? {
      self.send_role_conflict_error(now, m, local_index, remote_addr);
      // A peer that claimed the controlling role holds no nomination of ours: it was
      // not the controlled agent. If this agent, which keeps the controlling role, has
      // concluded, its nomination is lost on the peer (a peer that lost its state
      // without an ICE restart), and nothing else would bring it back: the pair is
      // nominated again, the same one (RFC 8445 Section 8.1.1: "the agent MUST NOT
      // nominate another pair").
      if self.is_controlling {
        self.repeat_nomination();
      }
      return Ok(());
    }

    let mut remote_candidate_index = self.find_remote_candidate(remote_addr);
    if remote_candidate_index.is_none() {
      remote_candidate_index = self.add_peer_reflexive_remote_candidate(
        m,
        local_index,
        remote_addr,
      )?;
      if remote_candidate_index.is_some() {
        debug!(
          "[{}]: adding a new peer-reflexive candidate: {} ",
          self.get_name(),
          remote_addr
        );
      }
    }

    trace!(
      "[{}]: inbound STUN (Request) from {} to {}",
      self.get_name(),
      remote_addr,
      self.local_candidates[local_index]
    );

    let Some(remote_index) = remote_candidate_index else {
      return Ok(());
    };

    // RFC 8445 Section 7.3.1.4: the pair is (the local candidate the request arrived on,
    // its source); a pair that is not on the checklist is added to it.
    if self.find_pair(local_index, remote_index).is_none() {
      self.add_pair(local_index, remote_index);
    }
    if self.find_pair(local_index, remote_index).is_none() {
      // The checklist is full of better pairs, but this one the peer is checking: it
      // takes the place of the worst pair that has not been checked.
      self.add_triggered_pair(local_index, remote_index);
    }
    if let Some(pair_index) = self.find_pair(local_index, remote_index) {
      self.candidate_pairs[pair_index].on_request_received();
      // An authenticated request is answered whatever the pair's state (unless the
      // destination policy refused the pair, or consent was lost on it: RFC 7675
      // Section 5.1, the credentials are not used on that 5-tuple again).
      if respond && !self.candidate_pairs[pair_index].consent_lost {
        self.send_binding_success(now, m, local_index, remote_addr);
      }
      self.handle_binding_request(now, m, local_index, remote_index);
    }

    if let Some(remote) = self.remote_candidates.get_mut(remote_index) {
      remote.seen(now, false);
      remote.last_authenticated = Some(now);
    }

    Ok(())
  }

  /// RFC 8445 Section 7.3.1.3: the source of an authenticated request that is no known remote
  /// candidate becomes a peer-reflexive one. Its priority is the request's PRIORITY
  /// attribute, its component that of the local candidate the request arrived on, and it is
  /// paired with that local candidate only (the caller does that).
  fn add_peer_reflexive_remote_candidate(
    &mut self,
    m: &Message,
    local_index: usize,
    remote_addr: SocketAddr,
  ) -> Result<Option<usize>> {
    use crate::attributes::priority::PriorityAttr;

    if self.remote_candidates.len() >= MAX_REMOTE_CANDIDATES {
      warn!(
        "[{}]: ignoring peer-reflexive candidate {}: already holding {} (the cap)",
        self.get_name(),
        remote_addr,
        MAX_REMOTE_CANDIDATES
      );
      return Ok(None);
    }
    if !self
      .remote_policy
      .allows_remote(remote_addr, AddressPurpose::PeerReflexiveSource)
    {
      warn!(
        "[{}]: ignoring peer-reflexive candidate {}: not an allowed destination",
        self.get_name(),
        remote_addr
      );
      return Ok(None);
    }

    // Use the local candidate's network type for the peer-reflexive candidate
    let network_type = self.local_candidates[local_index].network_type();
    if !self.network_types.is_empty()
      && !self.network_types.contains(&network_type)
    {
      return Ok(None);
    }

    // A request without PRIORITY (or with one outside 1..2^31-1) is not refused: the
    // candidate then gets the priority this agent would compute for it.
    let mut priority = PriorityAttr::default();
    let priority = match priority.get_from(m) {
      Ok(()) if (1..=MAX_CANDIDATE_PRIORITY).contains(&priority.0) => {
        priority.0
      }
      _ => 0,
    };

    let prflx_candidate_config = CandidatePeerReflexiveConfig {
      base_config: CandidateConfig {
        network: network_type.to_string(),
        address: remote_addr.ip().to_string(),
        port: remote_addr.port(),
        component: self.local_candidates[local_index].component(),
        priority,
        ..CandidateConfig::default()
      },
      rel_addr: "".to_owned(),
      rel_port: 0,
    };

    let mut prflx_candidate =
      match prflx_candidate_config.new_candidate_peer_reflexive() {
        Ok(c) => c,
        Err(err) => {
          error!(
            "[{}]: Failed to create new remote prflx candidate ({})",
            self.get_name(),
            err
          );
          return Err(err);
        }
      };
    // RFC 6544 §7: a peer-reflexive candidate learned over TCP takes the TCP type that
    // pairs with the local candidate the check arrived on (a check on our passive
    // candidate comes from an active one), or it could never form a pair and the
    // controlling agent would never nominate the connection.
    prflx_candidate.tcp_type =
      self.local_candidates[local_index].tcp_type().complement();

    self.remote_candidates.push(prflx_candidate);
    self.bump_selected_pair_version();
    Ok(Some(self.remote_candidates.len() - 1))
  }

  // Processes non STUN traffic from a remote candidate, and returns true if it is an actual
  // remote candidate.
  pub(crate) fn validate_non_stun_traffic(
    &mut self,
    now: Instant,
    remote_addr: SocketAddr,
  ) -> bool {
    self
      .find_remote_candidate(remote_addr)
      .is_some_and(|remote_index| {
        self.remote_candidates[remote_index].seen(now, false);
        true
      })
  }

  pub(crate) fn send_stun(
    &mut self,
    now: Instant,
    msg: &Message,
    local_index: usize,
    remote_index: usize,
  ) {
    let peer_addr = self.remote_candidates[remote_index].addr();
    self.send_stun_to(now, msg, local_index, peer_addr);
  }

  /// Queues `msg` from the local candidate's base to `peer_addr`.
  pub(crate) fn send_stun_to(
    &mut self,
    now: Instant,
    msg: &Message,
    local_index: usize,
    peer_addr: SocketAddr,
  ) {
    self.send_raw_stun(
      now,
      BytesMut::from(&msg.raw[..]),
      local_index,
      peer_addr,
    );
  }

  /// Queues an encoded STUN message from the local candidate's base to `peer_addr`.
  pub(crate) fn send_raw_stun(
    &mut self,
    now: Instant,
    message: BytesMut,
    local_index: usize,
    peer_addr: SocketAddr,
  ) {
    // RFC 8445 §6.1.2: checks for a (server/peer-)reflexive candidate must
    // be sent from its base, the bound local socket the candidate was
    // derived from; the mapped address is not a local socket.
    let local_addr = self.local_candidates[local_index].base_addr();
    let transport_protocol =
      if self.local_candidates[local_index].network_type().is_tcp() {
        TransportProtocol::TCP
      } else {
        TransportProtocol::UDP
      };
    // RFC 8489 Section 6.1: "the STUN usage MUST follow the MTU constraint" outside MTU
    // probing. Nothing over UDP leaves larger than the path MTU allows.
    if transport_protocol == TransportProtocol::UDP
      && message.len() > self.max_udp_stun_size(peer_addr)
    {
      warn!(
        "[{}]: not sending a STUN message of {} bytes to {}: larger than the path MTU allows",
        self.get_name(),
        message.len(),
        peer_addr
      );
      return;
    }

    self.write_outs.push_back(TaggedBytesMut {
      now,
      transport: TransportContext {
        local_addr,
        peer_addr,
        ecn: None,
        transport_protocol,
      },
      message,
    });

    self.local_candidates[local_index].seen(now, true);
  }

  /// The largest STUN message sent over UDP to `peer`: the path MTU
  /// ([`AgentConfig::path_mtu`]), else the RFC 8489 Section 6.1 assumption (576 bytes for
  /// IPv4, 1280 for IPv6), less the IP and UDP headers.
  pub(crate) fn max_udp_stun_size(&self, peer: SocketAddr) -> usize {
    let (assumed, overhead) = if peer.is_ipv4() {
      (576, 20 + 8)
    } else {
      (1280, 40 + 8)
    };
    self.path_mtu.unwrap_or(assumed).saturating_sub(overhead)
  }

  fn handle_inbound_candidate_msg(
    &mut self,
    local_index: usize,
    msg: TaggedBytesMut,
  ) -> Result<()> {
    if is_stun_message(&msg.message) {
      let mut m = Message {
        raw: msg.message.to_vec(),
        ..Message::default()
      };

      if let Err(err) = m.decode() {
        warn!(
          "[{}]: Failed to handle decode ICE from {} to {}: {}",
          self.get_name(),
          msg.transport.local_addr,
          msg.transport.peer_addr,
          err
        );
        Err(err)
      } else {
        self.handle_inbound(
          msg.now,
          &mut m,
          local_index,
          msg.transport.peer_addr,
        )
      }
    } else {
      if !self.validate_non_stun_traffic(msg.now, msg.transport.peer_addr) {
        warn!(
          "[{}]: Discarded message, not a valid remote candidate from {}",
          self.get_name(),
          msg.transport.peer_addr,
        );
      } else {
        warn!(
          "[{}]: non-STUN traffic message from a valid remote candidate from {}",
          self.get_name(),
          msg.transport.peer_addr
        );
      }
      Err(Error::ErrNonStunmessage)
    }
  }

  pub(crate) fn get_name(&self) -> &str {
    if self.is_controlling {
      "controlling"
    } else {
      "controlled"
    }
  }

  pub(crate) fn get_selected_pair(&self) -> Option<usize> {
    self.selected_pair
  }

  pub(crate) fn get_best_available_pair(&self) -> Option<usize> {
    let mut best_pair_index: Option<usize> = None;

    for (index, p) in self.candidate_pairs.iter().enumerate() {
      if p.state == CandidatePairState::Failed {
        continue;
      }

      if let Some(pair_index) = &mut best_pair_index {
        let b = &self.candidate_pairs[*pair_index];
        if b.priority() < p.priority() {
          *pair_index = index;
        }
      } else {
        best_pair_index = Some(index);
      }
    }

    best_pair_index
  }

  /// The valid pair the controlling agent nominates (RFC 8445 Section 8.1.1: "the
  /// controlling agent picks a valid pair"): the best valid pair with no evidence that its
  /// consent is lost (`consent_lost_evidence`: left for its silence, or a consent request on
  /// it unanswered for `disconnected_timeout` or until its consent expired), while there is
  /// one; the best valid pair otherwise. A pair whose consent merely aged, no request having
  /// been sent on it (data before the nomination off), keeps its rank. A pair found silent
  /// would likely leave its nomination unanswered, the next valid pair being tried only when
  /// it fails; libwebrtc likewise
  /// nominates its selected connection, which is writable whenever another is
  /// (`BasicIceController::CompareConnectionStates` ranks writability above priority).
  pub(crate) fn best_pair_to_nominate(&self, now: Instant) -> Option<usize> {
    self
      .best_valid_pair_where(|index| !self.consent_lost_evidence(index, now))
      .or_else(|| self.get_best_valid_candidate_pair())
  }

  /// The pair's 5-tuple has shown that its consent is lost, as of `now`: it was left for its
  /// silence before the selection (`left_silent`), or a consent request on it has gone
  /// unanswered for `disconnected_timeout`, or until its consent expired. Consent that merely
  /// aged because no request was sent on the pair is no such evidence: RFC 7675 Section 5.1
  /// measures the expiry from responses to the requests an agent sends, and a pair nobody
  /// checked has not been found silent.
  fn consent_lost_evidence(&self, index: usize, now: Instant) -> bool {
    if self.left_silent(index) {
      return true;
    }
    let unanswered_since = (0..self.candidate_pairs.len())
      .filter(|&other| self.same_five_tuple(index, other))
      .filter_map(|other| self.candidate_pairs[other].consent_unanswered_since)
      .min();
    unanswered_since.is_some_and(|since| {
      (self.disconnected_timeout != ZERO_DURATION
        && now.saturating_duration_since(since) >= self.disconnected_timeout)
        || !self.consent_alive(index, now)
    })
  }

  pub(crate) fn get_best_valid_candidate_pair(&self) -> Option<usize> {
    self.best_valid_pair_where(|_| true)
  }

  /// The valid pair of highest priority (the first of equal priorities) that `keep` keeps.
  fn best_valid_pair_where(
    &self,
    keep: impl Fn(usize) -> bool,
  ) -> Option<usize> {
    let mut best_pair_index: Option<usize> = None;

    for (index, p) in self.candidate_pairs.iter().enumerate() {
      if p.state != CandidatePairState::Succeeded || !p.valid || !keep(index) {
        continue;
      }

      if let Some(pair_index) = &mut best_pair_index {
        let b = &self.candidate_pairs[*pair_index];
        if b.priority() < p.priority() {
          *pair_index = index;
        }
      } else {
        best_pair_index = Some(index);
      }
    }

    best_pair_index
  }
}

/// The precedence of RFC 6724 Section 2.1's default policy table for `ip` (an IPv4 address
/// as its IPv4-mapped form, `::ffff:0:0/96`).
pub(crate) fn rfc6724_precedence(ip: IpAddr) -> u8 {
  let v6 = match ip {
    IpAddr::V4(_) => return 35,
    IpAddr::V6(v6) => v6,
  };
  if let Some(v4) = v6.to_ipv4_mapped() {
    return rfc6724_precedence(IpAddr::V4(v4));
  }
  let s = v6.segments();
  if v6.is_loopback() {
    50
  } else if s[0] == 0x2002 {
    30
  } else if s[0] == 0x2001 && s[1] == 0 {
    5
  } else if s[0] & 0xfe00 == 0xfc00 {
    3
  } else if s[..6] == [0; 6] || s[0] & 0xffc0 == 0xfec0 || s[0] == 0x3ffe {
    1
  } else {
    40
  }
}

/// Applies a STUN [`Setter`] directly onto `msg` without heap-allocating `Box<dyn Setter>`,
/// enforcing RFC 8489 §5's 16-bit attribute length limit identically to [`Message::build`].
#[inline]
pub(crate) fn apply_setter<S: Setter>(
  msg: &mut Message,
  setter: &S,
) -> Result<()> {
  setter.add_to(msg)?;
  if msg.length > u32::from(u16::MAX) {
    return Err(Error::ErrPacketTooBig);
  }
  Ok(())
}

/// Encodes `USERNAME = "<remote_ufrag>:<local_ufrag>"` onto `msg` using a stack buffer,
/// matching [`stun::textattrs::Username::add_to`]'s RFC 8489 §14.3 length check with zero
/// heap allocation.
#[inline]
pub(crate) fn add_username_parts(
  msg: &mut Message,
  remote_ufrag: &str,
  local_ufrag: &str,
) -> Result<()> {
  let total_len = remote_ufrag.len() + 1 + local_ufrag.len();
  if total_len > stun::textattrs::MAX_USERNAME_B {
    return Err(Error::ErrAttributeSizeOverflow);
  }
  let mut buf = [0u8; stun::textattrs::MAX_USERNAME_B];
  buf[..remote_ufrag.len()].copy_from_slice(remote_ufrag.as_bytes());
  buf[remote_ufrag.len()] = b':';
  buf[remote_ufrag.len() + 1..total_len]
    .copy_from_slice(local_ufrag.as_bytes());
  msg.add(stun::attributes::ATTR_USERNAME, &buf[..total_len]);
  if msg.length > u32::from(u16::MAX) {
    return Err(Error::ErrPacketTooBig);
  }
  Ok(())
}

/// Encodes a `SOFTWARE` text attribute onto `msg` directly from `&str`, matching
/// [`stun::textattrs::Software::add_to`]'s RFC 8489 §14.14 byte and character limits with
/// zero `String` allocation.
#[inline]
pub(crate) fn add_software(msg: &mut Message, software: &str) -> Result<()> {
  let bytes = software.as_bytes();
  if bytes.len() > stun::textattrs::MAX_TEXT_B
    || software.chars().count() >= stun::textattrs::MAX_TEXT_CHARS
  {
    return Err(Error::ErrAttributeSizeOverflow);
  }
  msg.add(stun::attributes::ATTR_SOFTWARE, bytes);
  if msg.length > u32::from(u16::MAX) {
    return Err(Error::ErrPacketTooBig);
  }
  Ok(())
}
