//! A sans-I/O STUN Binding server (RFC 8489 section 6.3, the server side of RFC 5389).
//!
//! [`BindingServer`] answers Binding requests with the address they came from, which is what a
//! client behind a NAT needs to learn its server-reflexive address (the `stun:` entry of an
//! `iceServers` list). It opens no socket and reads no clock: the caller hands it a datagram
//! (or one message read off a TCP stream, see [`stream_message_len`]) and the address it came
//! from, and sends back whatever it returns.
//!
//! ```
//! use std::net::SocketAddr;
//! use rtci_stun::message::{BINDING_REQUEST, BINDING_SUCCESS, Message, TransactionId};
//! use rtci_stun::server::BindingServer;
//! use rtci_stun::xoraddr::XorMappedAddress;
//! use rtci_stun::message::Getter;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let server = BindingServer::new();
//!
//! let mut request = Message::new();
//! request.build(&[Box::new(BINDING_REQUEST), Box::new(TransactionId::new())])?;
//!
//! let source: SocketAddr = "198.51.100.7:40000".parse()?;
//! let response = server.handle(&request.raw, source).expect("a Binding request is answered");
//!
//! let mut answer = Message::new();
//! answer.unmarshal_binary(&response)?;
//! assert_eq!(answer.typ, BINDING_SUCCESS);
//! let mut mapped = XorMappedAddress::default();
//! mapped.get_from(&answer)?;
//! assert_eq!(mapped.to_string(), "198.51.100.7:40000");
//! # Ok(())
//! # }
//! # example().unwrap();
//! ```
//!
//! # What it answers
//!
//! * A Binding request: a Binding success response with XOR-MAPPED-ADDRESS (IPv4 or IPv6, the
//!   request's source), SOFTWARE unless turned off ([`BindingServer::with_software`]) and
//!   FINGERPRINT (sections 6.3.1.1 and 7).
//! * A Binding request with a comprehension-required attribute the server does not know: 420
//!   (Unknown Attribute) with UNKNOWN-ATTRIBUTES (section 6.3.1). By default the server knows
//!   STUN's own attributes ([`STUN_ATTRIBUTES`]); RFC 5780's CHANGE-REQUEST is not among them,
//!   so a NAT behaviour discovery client learns that this server does not support it, as RFC
//!   5780 section 7.2 has it.
//! * With short-term credentials configured
//!   ([`BindingServer::with_short_term_credentials`]): a request without USERNAME or an
//!   integrity attribute is answered 400 (Bad Request), one with another user name or a wrong
//!   integrity 401 (Unauthenticated), neither carrying integrity; a success response, and a 420
//!   to an authenticated request, carry the request's integrity attribute (section 9.1.3).
//!   The long-term mechanism (REALM, NONCE) is not supported: it is TURN's.
//!
//! Everything else is dropped without an answer: input that is not a STUN message (first two
//! bits, magic cookie, length; RFC 3489's cookie-less messages too), a wrong FINGERPRINT, an
//! indication, a response, a request for any other method (section 6.3).
//!
//! # Reflection and amplification
//!
//! A STUN server answers a source address it cannot verify, so a spoofed request turns it
//! into a reflector. This one never answers anything but a well-formed request, never copies
//! the request's attributes into its answer (only their types, in a 420), and keeps its
//! success response to header + SOFTWARE + XOR-MAPPED-ADDRESS + FINGERPRINT (at most 60
//! bytes with the default SOFTWARE, for a request of at least 20). What it can add is a limit
//! on how often one source is answered: [`BindingServer::handle_limited`] consults a
//! [`RateLimiter`] (such as [`PerSourceRateLimiter`], a token bucket per source) before it
//! builds an answer, with the time passed in.

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use crypto::RTCCryptoProvider;
use crypto::SecretVec;
use shared::error::Result;

use crate::attributes::*;
use crate::error_code::CODE_BAD_REQUEST;
use crate::error_code::CODE_UNAUTHORIZED;
use crate::error_code::ErrorCode;
use crate::fingerprint::FINGERPRINT;
use crate::integrity::IntegrityAlgorithm;
use crate::integrity::MessageIntegrity;
use crate::integrity::MessageIntegritySha256;
use crate::message::*;
use crate::opaque::opaque_string;
use crate::textattrs::TextAttribute;
use crate::validated::Rejection;
use crate::validated::Validator;
use crate::validated::unknown_attributes_response;
use crate::xoraddr::XorMappedAddress;

/// The SOFTWARE value a [`BindingServer`] sends unless told otherwise.
pub const DEFAULT_SOFTWARE: &str = "rtci";

/// The largest STUN message [`stream_message_len`] accepts by default: a Binding request has
/// no reason to be larger, and a stream reader that buffers whole messages is bounded by it.
pub const DEFAULT_MAX_STREAM_MESSAGE: usize = 2048;

/// The shared secret of the short-term credential mechanism (RFC 8489 section 9.1).
///
/// The key (the OpaqueString-processed password) is erased when this is dropped.
struct ShortTermCredentials {
  username: String,
  key: SecretVec,
  provider: Arc<dyn RTCCryptoProvider>,
}

/// A sans-I/O STUN Binding server: a datagram and its source in, the answer (if any) out.
///
/// See the [module documentation](self) for what it answers and what it drops.
pub struct BindingServer {
  software: Option<String>,
  known: Vec<AttrType>,
  credentials: Option<ShortTermCredentials>,
}

impl Default for BindingServer {
  fn default() -> Self {
    Self::new()
  }
}

impl std::fmt::Debug for BindingServer {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("BindingServer")
      .field("software", &self.software)
      .field("known", &self.known)
      .field(
        "credentials",
        &self.credentials.as_ref().map(|c| c.username.as_str()),
      )
      .finish()
  }
}

impl BindingServer {
  /// A server without credentials that knows STUN's own attributes and sends SOFTWARE
  /// [`DEFAULT_SOFTWARE`].
  #[must_use]
  pub fn new() -> Self {
    Self {
      software: Some(DEFAULT_SOFTWARE.to_owned()),
      known: STUN_ATTRIBUTES.to_vec(),
      credentials: None,
    }
  }

  /// The SOFTWARE value of the success responses, or `None` to send none (RFC 8489 section
  /// 16.1.2: a version string tells an attacker what to look for).
  ///
  /// # Errors
  ///
  /// Fails when the text is longer than SOFTWARE may be (fewer than 128 characters, 763
  /// bytes; RFC 8489 section 14.14).
  pub fn with_software(mut self, software: Option<String>) -> Result<Self> {
    if let Some(text) = &software {
      let mut probe = Message::new();
      probe.write_header();
      TextAttribute::new(ATTR_SOFTWARE, text.clone()).add_to(&mut probe)?;
    }
    self.software = software;
    Ok(self)
  }

  /// Adds comprehension-required attribute types the server accepts in a request beside
  /// STUN's own (it reads none of them; it only stops answering 420 for them).
  #[must_use]
  pub fn with_known_attributes(mut self, extra: &[AttrType]) -> Self {
    for t in extra {
      if !self.known.contains(t) {
        self.known.push(*t);
      }
    }
    self
  }

  /// Requires every Binding request to be authenticated with the short-term credential
  /// mechanism (RFC 8489 section 9.1): USERNAME `username` and a MESSAGE-INTEGRITY or
  /// MESSAGE-INTEGRITY-SHA256 keyed with `OpaqueString(password)`.
  ///
  /// # Errors
  ///
  /// Fails for a user name or password OpaqueString does not allow (RFC 8265 section 4.2).
  pub fn with_short_term_credentials(
    mut self,
    username: &str,
    password: &str,
    provider: Arc<dyn RTCCryptoProvider>,
  ) -> Result<Self> {
    let username = opaque_string(username)?.into_owned();
    let key =
      SecretVec::new(opaque_string(password)?.into_owned().into_bytes());
    self.credentials = Some(ShortTermCredentials {
      username,
      key,
      provider,
    });
    Ok(self)
  }

  /// Answers one datagram from `source`: the encoded response to send back to `source`
  /// from the address it arrived on, or `None` when it gets no answer.
  #[must_use]
  pub fn handle(&self, datagram: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
    let request = parse_binding_request(datagram)?;
    self.answer(&request, source)
  }

  /// As [`handle`](Self::handle), but a datagram that would be answered is first offered to
  /// `limiter`, and gets no answer when the limiter refuses it. Input that gets no answer
  /// anyway does not reach the limiter, so it uses no allowance and no limiter state.
  #[must_use]
  pub fn handle_limited<L: RateLimiter + ?Sized>(
    &self,
    datagram: &[u8],
    source: SocketAddr,
    now: Instant,
    limiter: &mut L,
  ) -> Option<Vec<u8>> {
    let request = parse_binding_request(datagram)?;
    if !limiter.allow(source, now) {
      return None;
    }
    self.answer(&request, source)
  }

  fn answer(&self, request: &Message, source: SocketAddr) -> Option<Vec<u8>> {
    // FINGERPRINT first: a message with a wrong one is not STUN (sections 6.3 and 7).
    let covered = Validator::new().unauthenticated(request).ok()?;
    let known = Validator::new().known_attributes(&self.known);
    let Some(credentials) = &self.credentials else {
      return match known.unauthenticated(request) {
        Ok(_) => self.success(request, source, None),
        Err(Rejection::UnknownAttributes(unknown)) => {
          let then: [Box<dyn Setter>; 1] = [Box::new(FINGERPRINT)];
          encode(unknown_attributes_response(request, &unknown, &then))
        }
        Err(_) => None,
      };
    };

    // Section 9.1.3: USERNAME and an integrity attribute, or 400; the right user name and
    // integrity, or 401. Neither error carries integrity.
    let has_integrity = request.contains(ATTR_MESSAGE_INTEGRITY)
      || request.contains(ATTR_MESSAGE_INTEGRITY_SHA256);
    let Ok(username) = TextAttribute::get_from_as(&covered, ATTR_USERNAME)
    else {
      return self.error(request, CODE_BAD_REQUEST);
    };
    if !has_integrity {
      return self.error(request, CODE_BAD_REQUEST);
    }
    if username.text != credentials.username {
      return self.error(request, CODE_UNAUTHORIZED);
    }
    let crypto = credentials.provider.crypto();
    match known.authenticate(request, credentials.key.as_ref(), crypto) {
      Ok(valid) => self.success(request, source, valid.integrity()),
      Err(Rejection::IntegrityMismatch | Rejection::IntegrityMissing) => {
        self.error(request, CODE_UNAUTHORIZED)
      }
      Err(Rejection::UnknownAttributes(unknown)) => {
        // Section 6.3.1.1: the 420 to an authenticated request is authenticated too.
        let algorithm = if request.contains(ATTR_MESSAGE_INTEGRITY_SHA256) {
          IntegrityAlgorithm::Sha256
        } else {
          IntegrityAlgorithm::Sha1
        };
        let then = [integrity(algorithm, credentials), Box::new(FINGERPRINT)];
        encode(unknown_attributes_response(request, &unknown, &then))
      }
      Err(_) => None,
    }
  }

  fn success(
    &self,
    request: &Message,
    source: SocketAddr,
    algorithm: Option<IntegrityAlgorithm>,
  ) -> Option<Vec<u8>> {
    // SOFTWARE before XOR-MAPPED-ADDRESS, the order of RFC 5769's sample responses (any order
    // is valid; only MESSAGE-INTEGRITY and FINGERPRINT must come last).
    let mut setters: Vec<Box<dyn Setter + '_>> =
      vec![Box::new(BINDING_SUCCESS), Box::new(request.transaction_id)];
    if let Some(software) = &self.software {
      setters.push(Box::new(TextAttribute::new(
        ATTR_SOFTWARE,
        software.clone(),
      )));
    }
    setters.push(Box::new(XorMappedAddress {
      ip: canonical_ip(source.ip()),
      port: source.port(),
    }));
    if let (Some(algorithm), Some(credentials)) = (algorithm, &self.credentials)
    {
      setters.push(integrity(algorithm, credentials));
    }
    setters.push(Box::new(FINGERPRINT));
    let mut response = Message::new();
    encode(response.build(&setters).map(|()| response))
  }

  fn error(&self, request: &Message, code: ErrorCode) -> Option<Vec<u8>> {
    let mut response = Message::new();
    let built = response.build(&[
      Box::new(BINDING_ERROR),
      Box::new(request.transaction_id),
      Box::new(code),
      Box::new(FINGERPRINT),
    ]);
    encode(built.map(|()| response))
  }
}

fn integrity<'a>(
  algorithm: IntegrityAlgorithm,
  credentials: &'a ShortTermCredentials,
) -> Box<dyn Setter + 'a> {
  let crypto = credentials.provider.crypto();
  let key = credentials.key.as_ref().to_vec();
  match algorithm {
    IntegrityAlgorithm::Sha1 => Box::new(
      MessageIntegrity::new_raw_integrity_with_provider(key, crypto),
    ),
    IntegrityAlgorithm::Sha256 => {
      Box::new(MessageIntegritySha256::new_raw(key, crypto))
    }
  }
}

fn encode(built: Result<Message>) -> Option<Vec<u8>> {
  built.ok().map(|m| m.raw)
}

/// An IPv4 peer seen through an IPv4-mapped IPv6 address (a dual-stack socket) is reported as
/// IPv4, which is the address its NAT gave it.
fn canonical_ip(ip: IpAddr) -> IpAddr {
  match ip {
    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    v4 => v4,
  }
}

/// The datagram as a Binding request, or `None`: the header is looked at before anything is
/// decoded, so most of what is not a Binding request costs no allocation.
fn parse_binding_request(datagram: &[u8]) -> Option<Message> {
  if datagram.len() < MESSAGE_HEADER_SIZE
    || u16::from_be_bytes([datagram[0], datagram[1]]) != BINDING_REQUEST.value()
  {
    return None;
  }
  let mut request = Message::new();
  request.unmarshal_binary(datagram).ok()?;
  (request.typ == BINDING_REQUEST).then_some(request)
}

/// Why a stream of STUN messages cannot be read on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
  /// The next bytes are not a STUN header (first two bits, magic cookie, or a length that is
  /// not a multiple of four). STUN over TCP has no resynchronisation: close the connection.
  NotStun,
  /// The message is longer than the reader accepts.
  TooLong,
}

impl std::fmt::Display for StreamError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::NotStun => write!(f, "the stream does not carry STUN messages"),
      Self::TooLong => write!(f, "the STUN message is longer than accepted"),
    }
  }
}

impl std::error::Error for StreamError {}

/// The length of the STUN message at the start of `buffer`, for STUN over TCP or TLS on a
/// STUN-only port, where messages follow each other with no other framing (RFC 8489 section
/// 6.2.2): `Ok(None)` while fewer than 20 bytes have arrived, `Ok(Some(n))` once the header is
/// there (the message is `buffer[..n]` when `buffer.len() >= n`).
///
/// # Errors
///
/// [`StreamError::NotStun`] when the header is not a STUN header, [`StreamError::TooLong`]
/// when the message is longer than `max_len` (such as [`DEFAULT_MAX_STREAM_MESSAGE`]). Either
/// way the stream cannot be read on.
pub fn stream_message_len(
  buffer: &[u8],
  max_len: usize,
) -> std::result::Result<Option<usize>, StreamError> {
  if buffer.len() < MESSAGE_HEADER_SIZE {
    return Ok(None);
  }
  let length = usize::from(u16::from_be_bytes([buffer[2], buffer[3]]));
  if buffer[0] & 0xc0 != 0
    || u32::from_be_bytes([buffer[4], buffer[5], buffer[6], buffer[7]])
      != MAGIC_COOKIE
    || length % 4 != 0
  {
    return Err(StreamError::NotStun);
  }
  let total = MESSAGE_HEADER_SIZE + length;
  if total > max_len {
    return Err(StreamError::TooLong);
  }
  Ok(Some(total))
}

/// Decides whether a request from `source` is answered, with the time passed in.
///
/// [`BindingServer::handle_limited`] asks it once per request it would answer.
pub trait RateLimiter {
  /// Whether to answer a request from `source` at `now`.
  fn allow(&mut self, source: SocketAddr, now: Instant) -> bool;
}

/// A token bucket: up to `burst` requests at once, refilled at `per_second` a second.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
  burst: f64,
  per_second: f64,
  tokens: f64,
  last: Instant,
}

impl TokenBucket {
  /// A full bucket of `burst` tokens at `now`, refilling at `per_second` tokens a second.
  #[must_use]
  pub fn new(burst: u32, per_second: u32, now: Instant) -> Self {
    Self {
      burst: f64::from(burst),
      per_second: f64::from(per_second),
      tokens: f64::from(burst),
      last: now,
    }
  }

  fn refill(&mut self, now: Instant) {
    let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
    self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
    if now > self.last {
      self.last = now;
    }
  }

  /// Takes one token at `now` if there is one.
  pub fn try_take(&mut self, now: Instant) -> bool {
    self.refill(now);
    if self.tokens >= 1.0 {
      self.tokens -= 1.0;
      true
    } else {
      false
    }
  }

  /// Whether the bucket has refilled to `burst` by `now`: its source has been quiet long
  /// enough that forgetting it changes nothing.
  #[must_use]
  pub fn is_full(&self, now: Instant) -> bool {
    let mut probe = *self;
    probe.refill(now);
    probe.tokens >= probe.burst
  }
}

/// A [`TokenBucket`] per source, with a bound on how many sources it tracks.
///
/// Sources are told apart by IP address (any port), IPv6 ones by their /64 prefix, the
/// smallest block one host is usually given. When `max_sources` are tracked the sources whose
/// buckets have refilled are forgotten, at most once a second; a new source that still finds
/// no room is refused until then, so a flood of spoofed sources costs bounded memory and
/// bounded work, and only new sources wait.
#[derive(Debug)]
pub struct PerSourceRateLimiter {
  buckets: HashMap<IpAddr, TokenBucket>,
  burst: u32,
  per_second: u32,
  max_sources: usize,
  next_sweep: Option<Instant>,
}

impl PerSourceRateLimiter {
  /// The default `burst` (requests a source may send at once).
  pub const DEFAULT_BURST: u32 = 20;
  /// The default refill rate (requests a second, per source).
  pub const DEFAULT_PER_SECOND: u32 = 10;
  /// The default number of sources tracked.
  pub const DEFAULT_MAX_SOURCES: usize = 65_536;

  /// A limiter allowing each source `burst` requests at once and `per_second` a second
  /// after that, tracking at most `max_sources` sources.
  #[must_use]
  pub fn new(burst: u32, per_second: u32, max_sources: usize) -> Self {
    Self {
      buckets: HashMap::new(),
      burst,
      per_second,
      max_sources,
      next_sweep: None,
    }
  }

  /// How many sources are tracked.
  #[must_use]
  pub fn tracked(&self) -> usize {
    self.buckets.len()
  }

  fn key(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
      IpAddr::V6(v6) => {
        let mut octets = v6.octets();
        octets[8..].fill(0);
        IpAddr::V6(Ipv6Addr::from(octets))
      }
      v4 => v4,
    }
  }

  fn sweep(&mut self, now: Instant) {
    if self.next_sweep.is_some_and(|at| now < at) {
      return;
    }
    self.buckets.retain(|_, bucket| !bucket.is_full(now));
    self.next_sweep = Some(now + Duration::from_secs(1));
  }
}

impl Default for PerSourceRateLimiter {
  fn default() -> Self {
    Self::new(
      Self::DEFAULT_BURST,
      Self::DEFAULT_PER_SECOND,
      Self::DEFAULT_MAX_SOURCES,
    )
  }
}

impl RateLimiter for PerSourceRateLimiter {
  fn allow(&mut self, source: SocketAddr, now: Instant) -> bool {
    let key = Self::key(source.ip());
    if let Some(bucket) = self.buckets.get_mut(&key) {
      return bucket.try_take(now);
    }
    if self.buckets.len() >= self.max_sources {
      self.sweep(now);
      if self.buckets.len() >= self.max_sources {
        return false;
      }
    }
    let mut bucket = TokenBucket::new(self.burst, self.per_second, now);
    let allowed = bucket.try_take(now);
    self.buckets.insert(key, bucket);
    allowed
  }
}
