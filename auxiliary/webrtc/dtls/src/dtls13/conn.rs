//! A DTLS 1.3 association (RFC 9147): the record layer with its epochs, the reliability of
//! the handshake (flights, retransmission, ACKs: sections 5.7, 5.8 and 7), key updates
//! (section 8), connection id updates (section 9) and alerts. The handshake messages
//! themselves are in [`handshake`](super::handshake).

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Buf;
use bytes::BytesMut;
use crypto::RTCCryptoProvider;
use crypto::SecretVec;
use log::debug;
use log::warn;
use shared::error::Error;
use shared::error::Result;
use shared::replay_detector::ReplayDetector;
use shared::replay_detector::SlidingWindowDetector;

use super::hello::ClientOffer;
use super::hello::RetryCookie;
use super::hello::RetryKeys;
use super::key_schedule::KeySchedule;
use super::key_schedule::Transcript;
use super::messages::*;
use super::record::*;
use super::suite::Suite13;
use crate::config::HandshakeConfig;
use crate::conn::FALLBACK_HANDSHAKE_MTU;
use crate::conn::MAX_PRE_HANDSHAKE_APPLICATION_DATA_BYTES;
use crate::conn::MAX_PRE_HANDSHAKE_APPLICATION_DATA_PACKETS;
use crate::conn::RETRANSMITS_BEFORE_MTU_BACKOFF;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::signature_hash_algorithm::SignatureHashAlgorithm;

/// The epoch of 0-RTT data (RFC 9147 section 6.1).
pub(crate) const EPOCH_EARLY: u64 = 1;
/// The epoch of the handshake traffic keys (RFC 9147 section 6.1).
pub(crate) const EPOCH_HANDSHAKE: u64 = 2;
/// The epoch of the first application traffic keys.
pub(crate) const EPOCH_APPLICATION: u64 = 3;
/// The highest epoch a sender moves to (RFC 9147 section 8).
pub(crate) const MAX_SEND_EPOCH: u64 = (1 << 48) - 1;
/// The most records one transmission of a flight holds (RFC 9147 section 5.8.3).
pub(crate) const MAX_RECORDS_PER_TRANSMISSION: usize = 10;
/// How long the keys of the handshake epoch are kept after the handshake, so that a
/// retransmission of the peer's last flight can be read and answered: twice the maximum
/// segment lifetime of RFC 793 (RFC 9147 section 5.8.1).
pub(crate) const HANDSHAKE_KEYS_LINGER: Duration = Duration::from_secs(240);
/// The least the retransmission timer is set to from a measured round trip (RFC 9147 section
/// 5.8.2 sets none; a handshake over loopback would otherwise retransmit at once).
pub(crate) const MINIMUM_MEASURED_RETRANSMIT_INTERVAL: Duration =
  Duration::from_millis(100);
/// The longest handshake message taken from plaintext records: the hellos.
pub(crate) const MAX_PLAINTEXT_MESSAGE: usize = 16 * 1024;
/// The longest handshake message taken at all (a certificate chain).
pub(crate) const MAX_MESSAGE: usize = 256 * 1024;
/// How far ahead of the next expected message_seq a message is buffered.
pub(crate) const MESSAGE_SEQ_WINDOW: u16 = 8;
/// The most bytes one association holds for handshake messages under reassembly, ranges of
/// what has arrived included: the DTLS 1.2 bound
/// ([`MAX_BUFFERED_BYTES`](crate::fragment_buffer::MAX_BUFFERED_BYTES), BoringSSL's
/// `SSL_MAX_HANDSHAKE_FLIGHT` messages of the longest length), which holds a whole flight with
/// the longest certificate chain taken ([`MAX_MESSAGE`]) several times over. Past it the
/// messages furthest ahead go first, as in DTLS 1.2 (see `Conn13::keep_reassembly_within_bound`),
/// and what every association of an endpoint holds, of either version, is bounded together
/// (`endpoint::MAX_ENDPOINT_REASSEMBLY_BYTES`).
pub(crate) const MAX_REASSEMBLY_BYTES: usize =
  crate::fragment_buffer::MAX_BUFFERED_BYTES;
/// The most records an outgoing flight remembers having been sent in, for matching ACKs.
const MAX_SENT_RECORDS: usize = 512;
/// The most record numbers kept to acknowledge.
const MAX_ACK_RECORDS: usize = 64;
/// The most protected records held because their keys are not there yet.
const MAX_EARLY_RECORDS: usize = 16;
/// The most RequestConnectionId messages an association answers (RFC 9147 section 9): one
/// more is an excessive number, and ends it with too_many_cids_requested.
pub(crate) const MAX_CONNECTION_ID_REQUESTS: u32 = 32;
/// How many times the current timer value a quiet period lasts before the retransmission
/// timer goes back to its initial value (RFC 9147 section 5.8.2: no less than 10).
const IDLE_TIMER_RESET_FACTOR: u32 = 10;
/// The most spare connection ids kept from the peer's NewConnectionId messages.
const MAX_SPARE_CONNECTION_IDS: usize = 8;

/// Where the handshake stands: what this side waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandshakeState {
  ClientWaitServerHello,
  ClientWaitEncryptedExtensions,
  ClientWaitCertificateOrRequest,
  ClientWaitCertificate,
  ClientWaitCertificateVerify,
  ClientWaitFinished,
  /// The client has sent its certificate and Finished and waits to learn that the server
  /// took them: the ACK of that flight, or anything under the server's application keys.
  ClientWaitConfirmation,
  ServerWaitClientHello,
  ServerWaitCertificate,
  ServerWaitCertificateVerify,
  ServerWaitFinished,
  Established,
}

#[cfg(test)]
thread_local! {
    /// Ranges looked at by [`Ranges::add`] and [`Ranges::overlapping`] on this thread; see
    /// [`range_steps`].
    static RANGE_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts one range looked at while adding a range or finding the ranges a fragment overlaps.
/// The cost test bounds it by the fragments read, not by the ranges held times them.
fn range_step() {
  #[cfg(test)]
  RANGE_STEPS.with(|steps| steps.set(steps.get() + 1));
}

/// Ranges looked at so far on this thread ([`range_step`]).
#[cfg(test)]
pub(crate) fn range_steps() -> usize {
  RANGE_STEPS.with(|steps| steps.get())
}

/// A set of byte ranges, kept merged: no two of them overlap or touch. Adding a range costs
/// a lookup in the ordered map and one step per range it merges with (each of which then goes),
/// so fragments that leave gaps between them cost work in proportion to their number, not to
/// its square (the set used to be re-sorted and rebuilt on every fragment).
#[derive(Clone, Debug, Default)]
pub(crate) struct Ranges {
  /// Each range's start to its end.
  map: BTreeMap<usize, usize>,
  /// The bytes the ranges cover.
  covered: usize,
}

impl Ranges {
  pub(crate) fn add(&mut self, mut start: usize, mut end: usize) {
    if start >= end {
      return;
    }
    range_step();
    // The range that starts at or before `start`, if it reaches it.
    if let Some((&have_start, &have_end)) = self.map.range(..=start).next_back()
      && have_end >= start
    {
      if have_end >= end {
        return;
      }
      self.map.remove(&have_start);
      self.covered -= have_end - have_start;
      start = have_start;
    }
    // The ranges that start inside the new one, or where it ends.
    while let Some((&have_start, &have_end)) =
      self.map.range(start..=end).next()
    {
      range_step();
      self.map.remove(&have_start);
      self.covered -= have_end - have_start;
      end = end.max(have_end);
    }
    self.map.insert(start, end);
    self.covered += end - start;
  }

  pub(crate) fn covers(&self, length: usize) -> bool {
    length == 0
      || (self.map.len() == 1
        && self.map.first_key_value() == Some((&0, &length)))
  }

  /// The parts of `0..length` not in the set.
  pub(crate) fn gaps(&self, length: usize) -> Vec<(usize, usize)> {
    let mut gaps = vec![];
    let mut at = 0;
    for (start, end) in &self.map {
      if *start > at {
        gaps.push((at, (*start).min(length)));
      }
      at = at.max(*end);
    }
    if at < length {
      gaps.push((at, length));
    }
    gaps
  }

  pub(crate) fn contains(&self, start: usize, end: usize) -> bool {
    self
      .map
      .range(..=start)
      .next_back()
      .is_some_and(|(_, have_end)| end <= *have_end)
  }

  /// The ranges that share a byte with `start..end`, in order.
  pub(crate) fn overlapping(
    &self,
    start: usize,
    end: usize,
  ) -> impl Iterator<Item = (usize, usize)> + '_ {
    use std::ops::Bound::Excluded;
    let some = start < end;
    let before = self
      .map
      .range(..=start)
      .next_back()
      .filter(move |(_, have_end)| some && **have_end > start);
    let inside = some
      .then(|| self.map.range((Excluded(start), Excluded(end))))
      .into_iter()
      .flatten();
    before
      .into_iter()
      .chain(inside)
      .map(|(have_start, have_end)| {
        range_step();
        (*have_start, *have_end)
      })
  }

  /// How many ranges there are.
  pub(crate) fn len(&self) -> usize {
    self.map.len()
  }

  /// The bytes the ranges cover.
  pub(crate) fn covered(&self) -> usize {
    self.covered
  }
}

/// A handshake message being put together from its fragments (RFC 9147 section 5.5).
/// What a CertificateRequest of the handshake asked for: its signature schemes, its
/// oid_filters and its certificate_authorities.
pub(crate) type CertificateRequested = (
  Vec<u16>,
  Vec<super::certificate_checks::OidFilter>,
  Vec<Vec<u8>>,
);

struct Reassembly {
  handshake_type: u8,
  /// The epoch of the records its fragments came in: one message is in one epoch.
  epoch: u64,
  data: Vec<u8>,
  received: Ranges,
  /// The records its fragments came in, the latest [`MAX_ACK_RECORDS`] of them: they are
  /// acknowledged once the message has been processed, not while it is buffered, since a
  /// buffered message can still go (see [`Conn13::acknowledge_processed`]).
  records: Vec<RecordNumber>,
}

impl Reassembly {
  /// A message `fragment` starts, in records of `epoch`.
  fn new(fragment: &HandshakeFragment<'_>, epoch: u64) -> Self {
    Reassembly {
      handshake_type: fragment.handshake_type,
      epoch,
      data: vec![0; fragment.length],
      received: Ranges::default(),
      records: vec![],
    }
  }

  /// Whether `fragment` is a fragment of this message as far as it goes: the same type and
  /// length, and the same bytes wherever it overlaps what has arrived.
  fn agrees(&self, fragment: &HandshakeFragment<'_>) -> bool {
    let start = fragment.fragment_offset;
    let end = start + fragment.fragment.len();
    self.handshake_type == fragment.handshake_type
      && self.data.len() == fragment.length
      && self
        .received
        .overlapping(start, end)
        .all(|(have_start, have_end)| {
          let from = start.max(have_start);
          let to = end.min(have_end);
          self.data[from..to] == fragment.fragment[from - start..to - start]
        })
  }

  /// Takes `fragment`, which [`Self::agrees`], from record `number`.
  fn take(&mut self, number: RecordNumber, fragment: &HandshakeFragment<'_>) {
    let start = fragment.fragment_offset;
    let end = start + fragment.fragment.len();
    self.data[start..end].copy_from_slice(fragment.fragment);
    self.received.add(start, end);
    if self.records.last() != Some(&number) {
      self.records.push(number);
      if self.records.len() > MAX_ACK_RECORDS {
        self.records.remove(0);
      }
    }
  }

  fn is_complete(&self) -> bool {
    self.received.covers(self.data.len())
  }
}

/// The most readings of one unprotected message (its type and length, and its bytes where
/// fragments overlap) held at once, as in DTLS 1.2 (`fragment_buffer`'s
/// `MAX_ASSEMBLY_CANDIDATES`): anyone can send an unprotected fragment that disagrees with the
/// genuine ones, and it must not keep them out.
const MAX_UNPROTECTED_READINGS: usize = 8;

/// The bytes the readings of a message under reassembly hold: each its whole length, taken
/// when its first fragment arrives, the ranges of what has arrived (one per gap a sender leaves
/// between fragments) and the records it came in.
fn reassembly_cost(readings: &[Reassembly]) -> usize {
  readings
    .iter()
    .map(|message| {
      message.data.len()
        + message.received.len() * std::mem::size_of::<(usize, usize)>()
        + message.records.len() * std::mem::size_of::<RecordNumber>()
    })
    .sum()
}

/// One message of an outgoing flight.
pub(crate) struct OutMessage {
  pub(crate) message_seq: u16,
  /// The epoch it is sent in, and sent again in (RFC 9147 section 4.2.1).
  pub(crate) epoch: u64,
  pub(crate) handshake_type: u8,
  pub(crate) body: Vec<u8>,
  /// The bytes of the body the peer has acknowledged.
  acknowledged: Ranges,
}

/// What an outgoing flight is, which decides what ends its retransmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlightKind {
  /// A flight of the handshake that the peer's next flight answers.
  Handshake,
  /// The client's last flight, which only an ACK answers (RFC 9147 section 7.1).
  ClientFinal,
  KeyUpdate,
  NewConnectionId,
  RequestConnectionId,
  NewSessionTicket,
  /// A server's post-handshake CertificateRequest.
  CertificateRequest,
  /// A client's answer to one: Certificate, CertificateVerify, Finished.
  Authentication,
  /// A server's HelloRetryRequest. It has no timer (the client's ClientHello is what is
  /// retransmitted, RFC 9147 section 5.8.1) and nothing acknowledges it; it is sent again
  /// each time the ClientHello it answered is repeated, as often as it is (section 5.1: a
  /// ClientHello without a valid cookie is answered with a HelloRetryRequest every time),
  /// until the second ClientHello answers it.
  HelloRetryRequest,
}

/// Messages sent together and retransmitted until acknowledged (RFC 9147 section 5.7).
pub(crate) struct Flight {
  pub(crate) kind: FlightKind,
  pub(crate) messages: Vec<OutMessage>,
  /// Which bytes of which message went out in which record, newest last.
  sent: VecDeque<(RecordNumber, usize, usize, usize)>,
  /// Where the next transmission starts when one transmission cannot hold the flight.
  cursor: usize,
  timer: Option<Instant>,
  /// A transmission was made and the timer is to be set from the next `now`.
  arm: bool,
  /// When the flight first went out, if it has not been sent again since.
  first_sent: Option<Instant>,
  retransmissions: usize,
}

impl Flight {
  pub(crate) fn new(kind: FlightKind) -> Self {
    Self {
      kind,
      messages: vec![],
      sent: VecDeque::new(),
      cursor: 0,
      timer: None,
      arm: false,
      first_sent: None,
      retransmissions: 0,
    }
  }

  pub(crate) fn push(
    &mut self,
    message_seq: u16,
    epoch: u64,
    handshake_type: u8,
    body: Vec<u8>,
  ) {
    self.messages.push(OutMessage {
      message_seq,
      epoch,
      handshake_type,
      body,
      acknowledged: Ranges::default(),
    });
  }

  fn acknowledged(&self) -> bool {
    self
      .messages
      .iter()
      .all(|message| message.acknowledged.covers(message.body.len()))
  }
}

/// The keys this side protects records of one epoch with.
struct WriteEpoch {
  epoch: u64,
  keys: RecordKeys,
  next_sequence: u64,
}

/// The keys this side reads records of one epoch with.
struct ReadEpoch {
  epoch: u64,
  keys: RecordKeys,
  replay: SlidingWindowDetector,
  /// One more than the highest sequence number deprotected (RFC 9147 section 4.2.2).
  next_expected: u64,
  /// How many records failed authentication under these keys (section 4.5.3).
  failures: u64,
  /// The traffic secret the keys were made from: the base key of the Finished of a
  /// post-handshake authentication that arrives in this epoch (RFC 8446 section 4.4).
  secret: SecretVec,
}

/// What became of a record handed to the handshake layer.
#[derive(Default)]
struct RecordOutcome {
  /// A fragment of it was processed or buffered.
  kept: bool,
  /// A message was processed: the record delivered something.
  processed: bool,
  /// The records, this one or earlier ones, whose fragments are all in messages now
  /// processed: those may be acknowledged (RFC 9147 section 7).
  acknowledge: Vec<RecordNumber>,
  /// It repeated a message already processed: the peer is retransmitting.
  repeated: bool,
  /// It held something other than the next expected piece.
  out_of_order: bool,
}

/// Handshake-only state of [`Conn13`], dropped in [`Conn13::shrink_idle`] once established
/// (when post-handshake authentication, ticket issuance and session storage are inactive) and
/// lazily re-allocated if a post-handshake handshake record arrives later.
pub(crate) struct Conn13Handshake {
  pub(crate) transcript: Transcript,
  plaintext_replay: SlidingWindowDetector,
  /// The messages under reassembly, each as one or more readings: a protected message has
  /// one, the peer's; an unprotected one may have several (anyone's, see
  /// [`MAX_UNPROTECTED_READINGS`]), of which the first to complete and hold up is taken.
  reassembly: BTreeMap<u16, Vec<Reassembly>>,
  /// What `reassembly` holds (see [`reassembly_cost`]), counted with what the endpoint's
  /// other associations hold.
  reassembly_count: crate::fragment_buffer::ReassemblyCount,
  /// The records of the peer's current flight that were processed or buffered.
  received_records: Vec<RecordNumber>,
  early_records: VecDeque<Vec<u8>>,
  held_application_data: VecDeque<BytesMut>,
  queued_writes: VecDeque<Vec<u8>>,
  pub(crate) client_random: Vec<u8>,
  /// Server: the PSK key exchange modes the client offered; tickets are sent only to a
  /// client that offered one this server accepts (RFC 8446 section 4.2.9).
  pub(crate) client_psk_modes: Vec<u8>,
  pub(crate) client_hello: Vec<u8>,
  pub(crate) offered_extensions: Vec<u16>,
  pub(crate) peer_certificates: Vec<Vec<u8>>,
  // The client's hello, until the server has answered it.
  pub(crate) offer: Option<Box<ClientOffer>>,
  pub(crate) certificate_requested: Option<Box<CertificateRequested>>,
  /// Server: the endpoint's cookie secrets and the client's address, when the endpoint
  /// left the cookie exchange to this association (see [`RetryKeys`]).
  pub(crate) retry_keys: Option<Box<RetryKeys>>,
  pub(crate) verified_retry: Option<Box<(Vec<u8>, RetryCookie)>>,
}

impl Conn13Handshake {
  fn new(replay_protection_window: usize) -> Self {
    Self {
      transcript: Transcript::default(),
      plaintext_replay: SlidingWindowDetector::new(
        replay_protection_window,
        MAX_SEQUENCE_NUMBER,
      ),
      reassembly: BTreeMap::new(),
      reassembly_count: crate::fragment_buffer::ReassemblyCount::default(),
      received_records: vec![],
      early_records: VecDeque::new(),
      held_application_data: VecDeque::new(),
      queued_writes: VecDeque::new(),
      client_random: vec![],
      client_psk_modes: vec![],
      client_hello: vec![],
      offered_extensions: vec![],
      peer_certificates: vec![],
      offer: None,
      certificate_requested: None,
      retry_keys: None,
      verified_retry: None,
    }
  }

  fn can_drop(&self) -> bool {
    self.reassembly.is_empty()
      && self.received_records.is_empty()
      && self.early_records.is_empty()
      && self.held_application_data.is_empty()
      && self.queued_writes.is_empty()
  }
}

/// Cold CID, 0-RTT, SNI and post-handshake state of [`Conn13`], lazily allocated only
/// when one of these features is used.
#[derive(Default)]
pub(crate) struct Conn13Cold {
  pub(crate) server_name: String,
  /// The connection id the peer puts in records to this side (empty: none).
  pub(crate) local_connection_id: Vec<u8>,
  /// The connection id this side puts in records to the peer (empty: none).
  pub(crate) remote_connection_id: Vec<u8>,
  /// Every connection id this side has handed out and still takes records under: the one
  /// of the handshake and those of its NewConnectionId messages.
  accepted_connection_ids: VecDeque<Vec<u8>>,
  spare_connection_ids: VecDeque<Vec<u8>>,
  /// Server: the 0-RTT data received, until the endpoint takes it.
  pub(crate) early_data: VecDeque<BytesMut>,
  /// Server: how much 0-RTT data it takes, and has taken.
  pub(crate) early_data_limit: usize,
  early_data_received: usize,
  /// Server: the post-handshake CertificateRequests not yet answered, by context, each with
  /// the transcript its answer continues (RFC 8446 section 4.6.2).
  pub(crate) pending_certificate_requests: Vec<(Vec<u8>, Transcript)>,
  /// Server: the answer to one of them, while it comes in.
  pub(crate) client_authentication:
    Option<Box<super::handshake::ClientAuthentication>>,
  /// Server: the client's certificates from its latest post-handshake answer, until the
  /// association's state has taken them.
  pub(crate) post_handshake_peer_certificates: Option<Vec<Vec<u8>>>,
  pub(crate) post_handshake: Vec<Flight>,
}

impl Conn13Cold {
  fn is_empty(&self) -> bool {
    self.server_name.is_empty()
      && self.local_connection_id.is_empty()
      && self.remote_connection_id.is_empty()
      && self.accepted_connection_ids.is_empty()
      && self.spare_connection_ids.is_empty()
      && self.early_data.is_empty()
      && self.early_data_limit == 0
      && self.early_data_received == 0
      && self.pending_certificate_requests.is_empty()
      && self.client_authentication.is_none()
      && self.post_handshake_peer_certificates.is_none()
      && self.post_handshake.is_empty()
  }
}

/// A DTLS 1.3 association.
pub(crate) struct Conn13 {
  pub(crate) cfg: Option<Arc<HandshakeConfig>>,
  pub(crate) provider: Arc<dyn RTCCryptoProvider>,
  pub(crate) is_client: bool,
  // Scalar copies of post-handshake config values so `cfg` (~1.2 KiB) can be dropped once
  // established on idle WebRTC associations.
  pub(crate) replay_protection_window: usize,
  pub(crate) maximum_retransmit_number: usize,
  pub(crate) cfg_retransmit_interval: Duration,
  pub(crate) maximum_retransmit_interval: Duration,
  pub(crate) handshake_timeout: Option<Duration>,
  pub(crate) invalid_record_limit: Option<u64>,
  pub(crate) post_handshake_auth: bool,
  pub(crate) peer_offered_post_handshake_auth: bool,
  pub(crate) has_ticket_issuer: bool,
  pub(crate) has_session_store: bool,

  // Boxed handshake-only and cold feature state.
  pub(crate) hs: Option<Box<Conn13Handshake>>,
  pub(crate) cold: Option<Box<Conn13Cold>>,

  // What was negotiated.
  /// The application protocol ALPN selected (RFC 7301), stored inline for `"webrtc"` / `"c-webrtc"`
  /// so negotiating ALPN never allocates [`Conn13Cold`].
  pub(crate) application_protocol: crate::state::Alpn,
  pub(crate) suite: Option<Suite13>,
  pub(crate) schedule: Option<Box<KeySchedule>>,
  pub(crate) srtp_profile: SrtpProtectionProfile,
  pub(crate) exporter_secret: Option<SecretVec>,
  /// The PSK the key schedule starts from, when the handshake uses one (RFC 8446 section
  /// 2.2), and whether it came without an (EC)DHE exchange (psk_ke).
  pub(crate) psk: Option<SecretVec>,
  pub(crate) psk_without_key_exchange: bool,
  /// The group of the handshake's (EC)DHE exchange (the ServerHello's key_share), once
  /// computed; `None` with psk_ke.
  pub(crate) key_exchange_group: Option<crate::curve::named_curve::NamedCurve>,
  /// The handshake was made with a PSK, so neither side sent a certificate.
  pub(crate) resumed: bool,
  /// That PSK is an external one (RFC 8446 section 2.2), not a ticket of an earlier
  /// handshake: it never carries certificates, and authenticates by itself.
  pub(crate) external_psk: bool,
  /// `resumption_master_secret`, kept while tickets are to be made or taken from it.
  pub(crate) resumption_secret: Option<SecretVec>,
  /// How many tickets this association has issued: their nonces.
  pub(crate) tickets_issued: u8,
  /// The latest `now` this association was given (it reads no clock).
  pub(crate) clock: Option<Instant>,
  /// Server: how many post-handshake answers have been verified.
  pub(crate) post_handshake_authentications: u64,
  /// Whether 0-RTT data was accepted (RFC 8446 section 4.2.10); `None` when none was
  /// offered.
  pub(crate) early_data_accepted: Option<bool>,
  /// The PSK the server selected, by its index in the client's list.
  pub(crate) psk_index: Option<u16>,

  // The record layer.
  plaintext_send_sequence: u64,
  write: Vec<WriteEpoch>,
  read: Vec<ReadEpoch>,
  /// The application traffic secrets the current keys of each direction came from, from
  /// which a KeyUpdate derives the next.
  local_traffic_secret: Option<SecretVec>,
  remote_traffic_secret: Option<SecretVec>,
  /// Both sides sent the connection_id extension.
  pub(crate) connection_ids_negotiated: bool,
  /// The last datagram read held a record that authenticated and was newer than any
  /// before it: what RFC 9146 section 6 asks before a peer's address is updated.
  pub(crate) newest_record_read: bool,
  pub(crate) authenticated_records: u64,
  /// The peer has shown it holds the handshake keys, so nothing unprotected is its word
  /// any more.
  peer_uses_keys: bool,

  // Receiving the handshake.
  pub(crate) state: HandshakeState,
  next_receive_seq: u16,

  // Sending the handshake.
  pub(crate) next_send_seq: u16,
  pub(crate) flight: Option<Box<Flight>>,
  retransmit_interval: Duration,
  handshake_mtu: usize,
  /// The largest datagram sent: the configured MTU, or less when the transport reported
  /// the path to carry less (RFC 9147 section 4.4; see `DTLSConn::datagram_too_big`).
  datagram_limit: usize,
  /// The flight has been sent again, at once, for such a report: not again before its
  /// timer fires or a new flight replaces it.
  resent_for_too_big: bool,
  /// The flight has been sent again for an unauthenticated request: a plaintext ACK, or a
  /// repeat of a hello in the clear after the hellos, either of which anyone who can put
  /// the peer's address on a datagram can send. Not again before the timer fires or a new
  /// flight replaces it, and never out of the flight's budget of retransmissions (F-3).
  resent_for_unauthenticated: bool,
  handshake_started: Option<Instant>,
  /// The peer repeated a flight this side has answered: the answer is sent again.
  peer_retransmitted: bool,
  /// An unauthenticated record (a plaintext ACK, a repeated hello in the clear after the
  /// hellos) asked for the flight again: answered at the next `drive`, once per timer
  /// interval ([`Self::resend_flight_unauthenticated`]), unless the peer's own repeat
  /// (`peer_retransmitted`) draws the flight in that same `drive`.
  flight_asked_unauthenticated: bool,
  /// Application data has arrived ahead of the peer's Finished, and the flight has been
  /// sent again for it.
  early_data_seen: bool,
  /// A flight was answered or acknowledged: (when it first went out, if never again).
  answered: Option<Option<Instant>>,

  // Acknowledging.
  ack_now: bool,
  ack_delayed: bool,
  ack_timer: Option<Instant>,

  // Application data and the association's end.
  incoming: VecDeque<BytesMut>,
  pending_datagram: BytesMut,
  /// Reusable outbound record slab carved via `split()` for steady-state application data
  /// records (grows geometrically from 1 KiB to 64 KiB on active bursts; freed on idle).
  send_slab: BytesMut,
  send_slab_target: usize,
  datagrams: VecDeque<BytesMut>,
  pub(crate) established: bool,
  established_at: Option<Instant>,
  handshake_keys_deadline: Option<Instant>,
  pub(crate) failed: bool,
  pub(crate) closed: bool,
  pub(crate) closed_by_peer: bool,
  fatal_alert_sent: Option<(u8, usize)>,
  /// The error alert the peer ended the association with, if it did.
  fatal_alert_received: Option<u8>,
  /// Every alert read, as (level, description): for the tests of what the peer sent.
  #[cfg(test)]
  pub(crate) alerts_read: Vec<(u8, u8)>,
  /// A KeyUpdate of this side is waiting for its ACK, and whether another was asked for
  /// meanwhile.
  key_update_requested_by_peer: bool,
  /// This side sent a KeyUpdate with update_requested and has had no KeyUpdate from the
  /// peer since: RFC 9846 section 4.7.3, "Until receiving a subsequent KeyUpdate from the
  /// peer, the sender MUST NOT send another KeyUpdate with request_update set to
  /// "update_requested"".
  awaiting_peer_key_update: bool,
  connection_id_request_outstanding: bool,
  connection_id_requests_received: u32,
  /// When a flight was last sent, answered or acknowledged.
  last_flight_activity: Option<Instant>,
  flight_activity: bool,
  /// How many records were discarded as invalid: malformed, or failing authentication.
  pub(crate) invalid_records: u64,

  pub(crate) hello_retry_seen: bool,
  pub(crate) peer_signature_scheme: Option<SignatureHashAlgorithm>,
  /// The server's: the secret of the cookies of a cookie exchange it runs itself.
  pub(crate) cookie_secret: Option<SecretVec>,
  pub(crate) address_verified: bool,
  pub(crate) client_certificate_expected: bool,
  /// Limits of the AEAD, which a test lowers to reach them.
  pub(crate) confidentiality_limit: Option<u64>,
  pub(crate) integrity_limit: Option<u64>,
  /// The epoch of the record that completed the handshake message being processed.
  pub(crate) message_epoch: u64,
}

impl Drop for Conn13 {
  fn drop(&mut self) {
    self.forget_secrets();
  }
}

/// How many bytes a protected DTLS 1.3 record, as this stack writes it (the full unified
/// header of RFC 9147 section 4 with a 16-bit sequence number and the length, and
/// `connection_id_len` bytes of the peer's connection id), adds to its content under `suite`:
/// the header, the inner content type and the tag.
pub(crate) fn protected_record_overhead(
  suite: Suite13,
  connection_id_len: usize,
) -> usize {
  HeaderForm::FULL.header_len(connection_id_len) + 1 + suite.tag_len()
}

impl Conn13 {
  pub(crate) fn new(
    cfg: Arc<HandshakeConfig>,
    is_client: bool,
    state: HandshakeState,
  ) -> Self {
    let provider = cfg.provider().clone();
    let replay_protection_window = cfg.replay_protection_window;
    let maximum_retransmit_number = cfg.maximum_retransmit_number;
    let cfg_retransmit_interval = cfg.retransmit_interval;
    let maximum_retransmit_interval = cfg.maximum_retransmit_interval;
    let handshake_timeout = cfg.handshake_timeout;
    let invalid_record_limit = cfg.invalid_record_limit;
    let post_handshake_auth = cfg.post_handshake_auth;
    let has_ticket_issuer = cfg.ticket_issuer.is_some();
    let has_session_store = cfg.session_store.is_some();
    let maximum_transmission_unit = cfg.maximum_transmission_unit;
    Self {
      provider,
      is_client,
      replay_protection_window,
      maximum_retransmit_number,
      cfg_retransmit_interval,
      maximum_retransmit_interval,
      handshake_timeout,
      invalid_record_limit,
      post_handshake_auth,
      peer_offered_post_handshake_auth: false,
      has_ticket_issuer,
      has_session_store,
      hs: Some(Box::new(Conn13Handshake::new(replay_protection_window))),
      cold: None,
      application_protocol: crate::state::Alpn::None,
      suite: None,
      schedule: None,
      srtp_profile: SrtpProtectionProfile::Unsupported,
      exporter_secret: None,
      psk: None,
      psk_without_key_exchange: false,
      resumed: false,
      external_psk: false,
      resumption_secret: None,
      tickets_issued: 0,
      clock: None,
      post_handshake_authentications: 0,
      early_data_accepted: None,
      psk_index: None,
      plaintext_send_sequence: 0,
      write: vec![],
      read: vec![],
      local_traffic_secret: None,
      remote_traffic_secret: None,
      connection_ids_negotiated: false,
      key_exchange_group: None,
      newest_record_read: false,
      authenticated_records: 0,
      peer_uses_keys: false,
      state,
      next_receive_seq: 0,
      next_send_seq: 0,
      flight: None,
      retransmit_interval: cfg_retransmit_interval,
      handshake_mtu: maximum_transmission_unit,
      datagram_limit: maximum_transmission_unit,
      resent_for_too_big: false,
      resent_for_unauthenticated: false,
      handshake_started: None,
      peer_retransmitted: false,
      flight_asked_unauthenticated: false,
      early_data_seen: false,
      answered: None,
      ack_now: false,
      ack_delayed: false,
      ack_timer: None,
      incoming: VecDeque::new(),
      pending_datagram: BytesMut::new(),
      send_slab: BytesMut::new(),
      send_slab_target: 0,
      datagrams: VecDeque::new(),
      established: false,
      established_at: None,
      handshake_keys_deadline: None,
      failed: false,
      closed: false,
      closed_by_peer: false,
      fatal_alert_sent: None,
      fatal_alert_received: None,
      #[cfg(test)]
      alerts_read: Vec::new(),
      key_update_requested_by_peer: false,
      awaiting_peer_key_update: false,
      connection_id_request_outstanding: false,
      connection_id_requests_received: 0,
      last_flight_activity: None,
      flight_activity: false,
      invalid_records: 0,
      hello_retry_seen: false,
      peer_signature_scheme: None,
      cookie_secret: None,
      address_verified: false,
      client_certificate_expected: false,
      confidentiality_limit: None,
      integrity_limit: None,
      message_epoch: 0,
      cfg: Some(cfg),
    }
  }

  #[inline]
  pub(crate) fn hs(&self) -> Option<&Conn13Handshake> {
    self.hs.as_deref()
  }

  #[inline]
  pub(crate) fn hs_mut(&mut self) -> &mut Conn13Handshake {
    let window = self.replay_protection_window;
    self
      .hs
      .get_or_insert_with(|| Box::new(Conn13Handshake::new(window)))
  }

  #[inline]
  pub(crate) fn cold(&self) -> Option<&Conn13Cold> {
    self.cold.as_deref()
  }

  #[inline]
  pub(crate) fn cold_mut(&mut self) -> &mut Conn13Cold {
    self
      .cold
      .get_or_insert_with(|| Box::new(Conn13Cold::default()))
  }

  #[inline]
  pub(crate) fn application_protocol(&self) -> Option<&str> {
    self.application_protocol.as_str()
  }

  #[inline]
  pub(crate) fn server_name(&self) -> &str {
    self.cold.as_deref().map_or("", |c| c.server_name.as_str())
  }

  #[inline]
  pub(crate) fn local_connection_id(&self) -> &[u8] {
    self
      .cold
      .as_deref()
      .map_or(&[], |c| c.local_connection_id.as_slice())
  }

  #[inline]
  pub(crate) fn remote_connection_id(&self) -> &[u8] {
    self
      .cold
      .as_deref()
      .map_or(&[], |c| c.remote_connection_id.as_slice())
  }

  #[inline]
  pub(crate) fn peer_certificates(&self) -> &[Vec<u8>] {
    self
      .hs
      .as_deref()
      .map_or(&[], |hs| hs.peer_certificates.as_slice())
  }

  #[inline]
  pub(crate) fn post_handshake_flights(&self) -> &[Flight] {
    self
      .cold
      .as_deref()
      .map_or(&[], |c| c.post_handshake.as_slice())
  }

  #[inline]
  pub(crate) fn pending_certificate_requests_is_empty(&self) -> bool {
    self
      .cold
      .as_deref()
      .is_none_or(|c| c.pending_certificate_requests.is_empty())
  }

  #[inline]
  pub(crate) fn pop_early_data(&mut self) -> Option<BytesMut> {
    self.cold.as_deref_mut()?.early_data.pop_front()
  }

  #[inline]
  pub(crate) fn take_post_handshake_peer_certificates(
    &mut self,
  ) -> Option<Vec<Vec<u8>>> {
    self
      .cold
      .as_deref_mut()?
      .post_handshake_peer_certificates
      .take()
  }

  #[inline]
  pub(crate) fn cfg(&self) -> &Arc<HandshakeConfig> {
    self.cfg
            .as_ref()
            .expect("HandshakeConfig present while handshake or post-handshake features active")
  }

  pub(crate) fn set_next_receive_seq(&mut self, message_seq: u16) {
    self.next_receive_seq = message_seq;
  }

  pub(crate) fn set_plaintext_send_sequence(&mut self, sequence: u64) {
    self.plaintext_send_sequence = sequence;
  }

  /// The sequence number of the next plaintext (epoch 0) record this side sends.
  pub(crate) fn plaintext_send_sequence(&self) -> u64 {
    self.plaintext_send_sequence
  }

  pub(crate) fn suite(&self) -> Result<Suite13> {
    self.suite.ok_or(Error::ErrCipherSuiteUnset)
  }

  // ------------------------------------------------------------------------------------
  // Keys and epochs.
  // ------------------------------------------------------------------------------------

  fn record_keys(&self, secret: &[u8]) -> Result<RecordKeys> {
    let suite = self.suite()?;
    let keys = KeySchedule::traffic_keys_for(
      suite,
      super::key_schedule::DTLS13_LABEL_PREFIX,
      self.provider.crypto(),
      secret,
    )?;
    RecordKeys::new(self.provider.crypto(), suite, &keys)
  }

  /// Starts protecting records of `epoch` with the keys of `secret`.
  pub(crate) fn install_write_epoch(
    &mut self,
    epoch: u64,
    secret: &[u8],
  ) -> Result<()> {
    let keys = self.record_keys(secret)?;
    self.write.push(WriteEpoch {
      epoch,
      keys,
      next_sequence: 0,
    });
    Ok(())
  }

  /// Starts reading records of `epoch` with the keys of `secret`.
  pub(crate) fn install_read_epoch(
    &mut self,
    epoch: u64,
    secret: &[u8],
  ) -> Result<()> {
    let keys = self.record_keys(secret)?;
    self.read.push(ReadEpoch {
      epoch,
      keys,
      replay: SlidingWindowDetector::new(
        self.replay_protection_window,
        MAX_SEQUENCE_NUMBER,
      ),
      next_expected: 0,
      failures: 0,
      secret: SecretVec::new(secret.to_vec()),
    });
    Ok(())
  }

  /// The peer's traffic secret of read epoch `epoch`, while this side still reads it.
  pub(crate) fn read_epoch_secret(&self, epoch: u64) -> Option<&SecretVec> {
    self
      .read
      .iter()
      .find(|read| read.epoch == epoch)
      .map(|read| &read.secret)
  }

  /// This side's current application traffic secret (`..._application_traffic_secret_N`).
  pub(crate) fn local_application_secret(&self) -> Option<&SecretVec> {
    self.local_traffic_secret.as_ref()
  }

  /// The peer's current application traffic secret.
  pub(crate) fn remote_application_secret(&self) -> Option<&SecretVec> {
    self.remote_traffic_secret.as_ref()
  }

  pub(crate) fn set_application_secrets(
    &mut self,
    local: SecretVec,
    remote: SecretVec,
  ) {
    self.local_traffic_secret = Some(local);
    self.remote_traffic_secret = Some(remote);
  }

  /// The highest epoch this side can send in: what ACKs, alerts, application data and
  /// post-handshake messages go out in (RFC 9147 section 7).
  fn send_epoch(&self) -> u64 {
    self
      .write
      .iter()
      .map(|write| write.epoch)
      .max()
      .unwrap_or(0)
  }

  fn drop_write_epoch(&mut self, epoch: u64) {
    self.write.retain(|write| write.epoch != epoch);
  }

  /// Whether this side holds keys to read records of `epoch`.
  #[cfg(test)]
  pub(crate) fn has_read_epoch(&self, epoch: u64) -> bool {
    self.read.iter().any(|read| read.epoch == epoch)
  }

  fn drop_read_epoch(&mut self, epoch: u64) {
    self.read.retain(|read| read.epoch != epoch);
  }

  /// Drops the write keys of application epochs older than the current one that no
  /// unacknowledged message still has to be sent again in.
  fn prune_write_epochs(&mut self) {
    let current = self.send_epoch();
    let in_use: Vec<u64> = self
      .post_handshake_flights()
      .iter()
      .chain(self.flight.as_deref())
      .flat_map(|flight| flight.messages.iter().map(|message| message.epoch))
      .collect();
    self.write.retain(|write| {
      write.epoch == current
        || write.epoch < EPOCH_APPLICATION
        || in_use.contains(&write.epoch)
    });
  }

  pub(crate) fn forget_secrets(&mut self) {
    if let Some(schedule) = &mut self.schedule {
      schedule.forget();
    }
    self.exporter_secret = None;
    self.psk = None;
    self.resumption_secret = None;
    self.local_traffic_secret = None;
    self.remote_traffic_secret = None;
    self.cookie_secret = None;
    if let Some(hs) = &mut self.hs {
      hs.retry_keys = None;
      hs.offer = None;
    }
  }

  // ------------------------------------------------------------------------------------
  // Writing records.
  // ------------------------------------------------------------------------------------

  /// How many bytes a protected record adds to its content, once the suite is known.
  pub(crate) fn protected_record_overhead(&self) -> Option<usize> {
    self.suite?;
    Some(self.record_overhead(1))
  }

  /// How many bytes a record of `epoch` adds to its content.
  fn record_overhead(&self, epoch: u64) -> usize {
    if epoch == 0 {
      PLAINTEXT_HEADER_LEN
    } else {
      let cid_len = self.remote_connection_id().len();
      match self.suite {
        Some(suite) => protected_record_overhead(suite, cid_len),
        None => HeaderForm::FULL.header_len(cid_len) + 1 + 16,
      }
    }
  }

  /// Writes one record of `epoch` and packs it into `pending_datagram` (flushing to
  /// `datagrams` first when adding it would exceed the datagram MTU). Returns its record number.
  fn write_record(
    &mut self,
    epoch: u64,
    content_type: u8,
    content: &[u8],
  ) -> Result<RecordNumber> {
    if epoch == 0 {
      let sequence = self.plaintext_send_sequence;
      // RFC 9147 section 4: a plaintext record's sequence number stays within 48 bits.
      if sequence > MAX_SEQUENCE_NUMBER {
        return Err(Error::ErrSequenceNumberOverflow);
      }
      self.plaintext_send_sequence += 1;
      let wire_len = PLAINTEXT_HEADER_LEN + content.len();
      if !self.pending_datagram.is_empty()
        && self.pending_datagram.len() + wire_len > self.datagram_limit
      {
        self
          .datagrams
          .push_back(std::mem::take(&mut self.pending_datagram));
      }
      write_plaintext_record(
        content_type,
        sequence,
        content,
        &mut self.pending_datagram,
      );
      return Ok(RecordNumber { epoch, sequence });
    }
    let limit = self
      .confidentiality_limit
      .or(self.suite.map(|suite| suite.confidentiality_limit()))
      .unwrap_or(u64::MAX)
      .min(MAX_SEQUENCE_NUMBER);
    let connection_id: &[u8] = self
      .cold
      .as_deref()
      .map_or(&[], |c| c.remote_connection_id.as_slice());
    let write = self
      .write
      .iter_mut()
      .find(|write| write.epoch == epoch)
      .ok_or(Error::ErrCipherSuiteUnset)?;
    // RFC 9147 sections 4.2.1 and 4.5.3: no more records under one key than its AEAD
    // allows, and never a sequence number that wraps.
    if write.next_sequence >= limit {
      return Err(Error::ErrSequenceNumberOverflow);
    }
    let number = RecordNumber {
      epoch,
      sequence: write.next_sequence,
    };
    let wire_len = write.keys.wire_len(
      connection_id.len(),
      HeaderForm::FULL,
      content.len(),
      0,
    );
    if self.established
      && content_type == CONTENT_TYPE_APPLICATION_DATA
      && self.pending_datagram.is_empty()
    {
      const SEND_SLAB_MIN: usize = 1024;
      const SEND_SLAB_MAX: usize = 64 * 1024;
      if self.send_slab.capacity() < wire_len
        && !self.send_slab.try_reclaim(wire_len)
      {
        let target = if self.send_slab_target == 0 {
          self.send_slab_target = SEND_SLAB_MIN * 2;
          SEND_SLAB_MIN
        } else {
          let cur = self.send_slab_target;
          self.send_slab_target = (cur * 2).min(SEND_SLAB_MAX);
          cur
        };
        self.send_slab = BytesMut::with_capacity(wire_len.max(target));
      }
      write.keys.seal_into(
        number,
        connection_id,
        HeaderForm::FULL,
        content_type,
        content,
        0,
        &mut self.send_slab,
      )?;
      let record = self.send_slab.split();
      self.datagrams.push_back(record);
      write.next_sequence += 1;
      return Ok(number);
    }
    if !self.pending_datagram.is_empty()
      && self.pending_datagram.len() + wire_len > self.datagram_limit
    {
      self
        .datagrams
        .push_back(std::mem::take(&mut self.pending_datagram));
    }
    write.keys.seal_into(
      number,
      connection_id,
      HeaderForm::FULL,
      content_type,
      content,
      0,
      &mut self.pending_datagram,
    )?;
    write.next_sequence += 1;
    Ok(number)
  }

  /// One record of `content_type` holding `content`, protected under this side's current
  /// keys and not queued: for a fuzz harness to hand to the peer.
  #[cfg(any(fuzzing, test))]
  pub(crate) fn seal_for_fuzzing(
    &mut self,
    content_type: u8,
    content: &[u8],
  ) -> Option<Vec<u8>> {
    let epoch = self.send_epoch();
    if epoch == 0 {
      return None;
    }
    let limit = self
      .confidentiality_limit
      .or(self.suite.map(|suite| suite.confidentiality_limit()))
      .unwrap_or(u64::MAX)
      .min(MAX_SEQUENCE_NUMBER);
    let connection_id: &[u8] = self
      .cold
      .as_deref()
      .map_or(&[], |c| c.remote_connection_id.as_slice());
    let write = self.write.iter_mut().find(|write| write.epoch == epoch)?;
    if write.next_sequence >= limit {
      return None;
    }
    let number = RecordNumber {
      epoch,
      sequence: write.next_sequence,
    };
    let mut out = BytesMut::new();
    write
      .keys
      .seal_into(
        number,
        connection_id,
        HeaderForm::FULL,
        content_type,
        content,
        0,
        &mut out,
      )
      .ok()?;
    write.next_sequence += 1;
    Some(out.to_vec())
  }

  /// A protected record whose content is longer than RFC 8446 section 5.1 allows, under
  /// this side's current keys and not queued.
  #[cfg(test)]
  pub(crate) fn seal_oversized_for_test(
    &mut self,
    content_type: u8,
    content: &[u8],
  ) -> Vec<u8> {
    let epoch = self.send_epoch();
    let connection_id_len = self.remote_connection_id().len();
    assert_eq!(
      connection_id_len, 0,
      "written for associations without connection ids"
    );
    let write = self
      .write
      .iter_mut()
      .find(|write| write.epoch == epoch)
      .expect("keys to write with");
    let number = RecordNumber {
      epoch,
      sequence: write.next_sequence,
    };
    write.next_sequence += 1;
    write
      .keys
      .seal_oversized(number, content_type, content)
      .expect("the record is sealed")
  }

  /// The message_seq of the next handshake message this side expects.
  #[cfg(test)]
  pub(crate) fn next_receive_seq_for_test(&self) -> u16 {
    self.next_receive_seq
  }

  /// Whether the hellos are over for this side ([`Self::past_hellos`]): the fuzz oracle
  /// "a plaintext record never fails an association past its hellos" (F-1, F-3, F-4).
  #[cfg(any(fuzzing, test))]
  pub(crate) fn past_hellos_for_fuzzing(&self) -> bool {
    self.past_hellos()
  }

  /// Reads the handshake fragments `content` as from a record numbered `number` that
  /// deprotected (`authenticated`) or arrived in the clear, past the record layer: for the
  /// tests of what reassembly holds. Whether a fragment of it was kept, or the alert it
  /// drew.
  #[cfg(test)]
  pub(crate) fn read_handshake_record_for_test(
    &mut self,
    number: RecordNumber,
    content: &[u8],
    authenticated: bool,
  ) -> std::result::Result<bool, u8> {
    self
      .read_handshake_record(number, content, authenticated)
      .map(|outcome| outcome.kept)
      .map_err(|refusal| refusal.alert)
  }

  /// The message_seq of every message under reassembly, in order.
  #[cfg(test)]
  pub(crate) fn reassembly_seqs_for_test(&self) -> Vec<u16> {
    self
      .hs
      .as_deref()
      .map_or_else(Vec::new, |hs| hs.reassembly.keys().copied().collect())
  }

  /// The connection ids this side takes records under, in the order they were handed out:
  /// the handshake's first, then those of its NewConnectionId messages (empty until the
  /// first NewConnectionId).
  #[cfg(test)]
  pub(crate) fn accepted_connection_ids_for_test(&self) -> Vec<Vec<u8>> {
    self.cold.as_deref().map_or_else(Vec::new, |c| {
      c.accepted_connection_ids.iter().cloned().collect()
    })
  }

  /// The records an ACK of this side's would list now (RFC 9147 section 7).
  #[cfg(test)]
  pub(crate) fn acknowledgeable_records(&self) -> &[RecordNumber] {
    self
      .hs
      .as_deref()
      .map_or(&[], |hs| hs.received_records.as_slice())
  }

  /// Moves this side's current sending epoch to `epoch` (same keys): for the tests of
  /// what happens at the last epoch, 2^48-1, which no test can reach by key updates.
  #[cfg(test)]
  pub(crate) fn set_send_epoch_for_test(&mut self, epoch: u64) {
    let current = self.send_epoch();
    if let Some(write) =
      self.write.iter_mut().find(|write| write.epoch == current)
    {
      write.epoch = epoch;
    }
  }

  /// Renumbers this side's newest reading epoch to `epoch` (same keys): with
  /// [`Self::set_send_epoch_for_test`] on the peer, for the tests of what a receiver does
  /// at the last epoch (RFC 9147 section 8).
  #[cfg(test)]
  pub(crate) fn set_read_epoch_for_test(&mut self, epoch: u64) {
    let newest = self.read.iter().map(|read| read.epoch).max();
    if let Some(read) =
      self.read.iter_mut().find(|read| Some(read.epoch) == newest)
    {
      read.epoch = epoch;
    }
  }

  /// Moves the in-progress datagram into the outbound queue.
  fn flush(&mut self) {
    if !self.pending_datagram.is_empty() {
      self
        .datagrams
        .push_back(std::mem::take(&mut self.pending_datagram));
    }
  }

  pub(crate) fn poll_datagram(&mut self) -> Option<BytesMut> {
    self.flush();
    self.datagrams.pop_front()
  }

  pub(crate) fn poll_application_data(&mut self) -> Option<BytesMut> {
    if self.established {
      self.incoming.pop_front()
    } else {
      None
    }
  }

  /// Queues application data: one record, in the current epoch, once the handshake is
  /// complete.
  pub(crate) fn write(&mut self, data: &[u8]) -> Result<()> {
    if self.closed || self.failed {
      return Err(Error::ErrConnClosed);
    }
    if data.len() > MAX_PLAINTEXT {
      return Err(Error::ErrRecordOverflow);
    }
    if !self.established {
      self.hs_mut().queued_writes.push_back(data.to_vec());
      return Ok(());
    }
    self.write_application_data(data)
  }

  fn write_application_data(&mut self, data: &[u8]) -> Result<()> {
    let epoch = self.send_epoch();
    self.write_record(epoch, CONTENT_TYPE_APPLICATION_DATA, data)?;
    self.rekey_before_the_limit();
    Ok(())
  }

  /// RFC 9147 section 4.5.3: a key update is started before the keys reach the number of
  /// records their AEAD allows.
  fn rekey_before_the_limit(&mut self) {
    let Some(suite) = self.suite else { return };
    let limit = self
      .confidentiality_limit
      .unwrap_or(suite.confidentiality_limit());
    let epoch = self.send_epoch();
    let used = self
      .write
      .iter()
      .find(|write| write.epoch == epoch)
      .map_or(0, |write| write.next_sequence);
    if used >= limit - limit / 8 && !self.key_update_outstanding() {
      if epoch >= MAX_SEND_EPOCH {
        // RFC 9147 sections 4.2.1 and 6.1: the epoch would have to wrap. The
        // association ends; a new one is the way on.
        warn!("dtls 1.3: the last epoch is used up; closing the association");
        self.close();
        return;
      }
      let _ = self.send_key_update(false);
    }
  }

  // ------------------------------------------------------------------------------------
  // Flights: sending, retransmitting, acknowledging (RFC 9147 sections 5.8 and 7).
  // ------------------------------------------------------------------------------------

  /// The pieces of `flight` still to be acknowledged, each small enough for one record of
  /// a datagram of the handshake MTU: (message, offset, length).
  fn unacknowledged_pieces(
    &self,
    flight: &Flight,
  ) -> Vec<(usize, usize, usize)> {
    let mut pieces = vec![];
    for (index, message) in flight.messages.iter().enumerate() {
      let room = self
        .handshake_mtu
        .saturating_sub(
          self.record_overhead(message.epoch) + HANDSHAKE_HEADER_LEN,
        )
        .max(1);
      if message.body.is_empty() && !message.acknowledged.covers(1) {
        pieces.push((index, 0, 0));
      }
      for (mut start, end) in message.acknowledged.gaps(message.body.len()) {
        while start < end {
          let length = room.min(end - start);
          pieces.push((index, start, length));
          start += length;
        }
      }
    }
    pieces
  }

  /// Sends what `flight` still has unacknowledged, at most ten records of it (RFC 9147
  /// section 5.8.3): a later transmission goes on where this one stopped.
  fn transmit(&mut self, flight: &mut Flight) -> Result<()> {
    let pieces = self.unacknowledged_pieces(flight);
    if pieces.is_empty() {
      return Ok(());
    }
    let start = if pieces.len() > MAX_RECORDS_PER_TRANSMISSION {
      flight.cursor % pieces.len()
    } else {
      0
    };
    let count = pieces.len().min(MAX_RECORDS_PER_TRANSMISSION);
    for step in 0..count {
      let (index, offset, length) = pieces[(start + step) % pieces.len()];
      let message = &flight.messages[index];
      let fragment = handshake_fragment(
        message.handshake_type,
        message.body.len(),
        message.message_seq,
        offset,
        &message.body[offset..offset + length],
      );
      let number =
        self.write_record(message.epoch, CONTENT_TYPE_HANDSHAKE, &fragment)?;
      flight.sent.push_back((number, index, offset, length));
      if flight.sent.len() > MAX_SENT_RECORDS {
        flight.sent.pop_front();
      }
    }
    flight.cursor = if pieces.len() > MAX_RECORDS_PER_TRANSMISSION {
      (start + count) % pieces.len()
    } else {
      0
    };
    flight.arm = true;
    Ok(())
  }

  /// Sends a new flight of the handshake, which replaces the one before it.
  pub(crate) fn send_flight(&mut self, mut flight: Flight) -> Result<()> {
    self.resent_for_too_big = false;
    self.resent_for_unauthenticated = false;
    self.transmit(&mut flight)?;
    self.flight = Some(Box::new(flight));
    // RFC 9147 section 7: what was received of the peer's flight is answered by this
    // one, and the list of records to acknowledge starts again.
    if let Some(hs) = &mut self.hs {
      hs.received_records.clear();
    }
    self.ack_now = false;
    self.ack_delayed = false;
    self.ack_timer = None;
    Ok(())
  }

  /// The flight the peer was waiting on has been answered by its next one, which
  /// acknowledges all of it (RFC 9147 section 7.2).
  pub(crate) fn flight_answered(&mut self) {
    if let Some(flight) = &self.flight
      && matches!(
        flight.kind,
        FlightKind::Handshake | FlightKind::HelloRetryRequest
      )
    {
      self.answered = Some(flight.first_sent);
      self.flight = None;
    }
  }

  /// Datagrams of at most `limit` bytes from now on, and handshake records cut for them
  /// (never larger than before). See `DTLSConn::datagram_too_big`.
  pub(crate) fn limit_datagrams(&mut self, limit: usize) {
    self.datagram_limit = self.datagram_limit.min(limit);
    self.handshake_mtu = self.handshake_mtu.min(limit);
  }

  /// RFC 9147 section 4.4: the handshake layer, told that a message is too big, "SHOULD
  /// immediately attempt to fragment the message": what the flight waiting for its answer
  /// still has unacknowledged is sent again, cut for the size now in use, once until its
  /// timer fires or a new flight replaces it. The retransmission count is left as it is;
  /// the timer starts again, as after any transmission. A HelloRetryRequest, which is not
  /// retransmitted (RFC 9147 section 5.1), is not sent again either.
  pub(crate) fn resend_flight_for_too_big(&mut self) -> Result<()> {
    if self.resent_for_too_big || self.failed || self.closed {
      return Ok(());
    }
    let Some(mut flight) = self
      .flight
      .take_if(|flight| flight.kind != FlightKind::HelloRetryRequest)
    else {
      return Ok(());
    };
    self.resent_for_too_big = true;
    let result = self.transmit(&mut flight);
    self.flight = Some(flight);
    result
  }

  fn retransmit_handshake_flight(&mut self) -> Result<()> {
    let Some(mut flight) = self.flight.take() else {
      return Ok(());
    };
    flight.retransmissions += 1;
    flight.first_sent = None;
    // A transmission of the flight: an unauthenticated request may draw it once more
    // before the next (as after the timer).
    self.resent_for_unauthenticated = false;
    let result = self.transmit(&mut flight);
    self.flight = Some(flight);
    result
  }

  /// Sends the flight again for a request nobody has authenticated: a plaintext ACK (RFC
  /// 9147 section 7.1: a client that has the ServerHello and can read nothing else of the
  /// flight sends an empty one, in epoch 0 when it has no keys), or a repeat of a hello in
  /// the clear once the hellos are over (section 5.8.1: a repeated flight says the answer to
  /// it was lost). Anyone who can put the peer's address on a datagram can send either, so
  /// the request is treated as the retransmission timer firing early: at most once until the
  /// timer fires or a new flight goes out, out of the timer's budget rather than the flight's
  /// (`maximum_retransmit_number`), which a flood of forgeries used to spend (F-3). A
  /// HelloRetryRequest is not sent again this way (it is answered to a repeated ClientHello
  /// in the hello state itself, section 5.1). Called from [`Self::drive`], after a repeat the
  /// peer authenticated has had its say: the plaintext ServerHello of a server's repeated
  /// flight arrives with the flight's protected records, and the one retransmission those
  /// draw (`peer_retransmitted`) is the answer to both.
  fn resend_flight_unauthenticated(&mut self) -> Result<()> {
    if self.resent_for_unauthenticated || self.failed || self.closed {
      return Ok(());
    }
    let Some(mut flight) = self
      .flight
      .take_if(|flight| flight.kind != FlightKind::HelloRetryRequest)
    else {
      return Ok(());
    };
    self.resent_for_unauthenticated = true;
    flight.first_sent = None;
    let result = self.transmit(&mut flight);
    self.flight = Some(flight);
    result
  }

  /// Takes an ACK that arrived in the clear (epoch 0). It is nobody's word: it acknowledges
  /// nothing (an acknowledgement cannot be taken back, section 7.2, so a forged one would
  /// keep the records it names from ever being sent again), and it asks for the flight once
  /// (see [`Self::resend_flight_unauthenticated`]) when it is the empty ACK of section 7.1
  /// or names a plaintext record of the flight (the ServerHello the client has while the
  /// rest did not arrive). Anything else in it is ignored, a malformed one with it.
  fn handle_unauthenticated_ack(&mut self, content: &[u8]) {
    let numbers = match decode_ack(content) {
      Ok(numbers) => numbers,
      Err(err) => {
        debug!("discarded malformed plaintext ACK: {err}");
        return;
      }
    };
    let names_flight = self.flight.as_ref().is_some_and(|flight| {
      flight
        .sent
        .iter()
        .any(|(number, ..)| number.epoch == 0 && numbers.contains(number))
    });
    if numbers.is_empty() || names_flight {
      debug!("<- plaintext ACK: the flight again, once");
      self.flight_asked_unauthenticated = true;
    }
  }

  /// Whether `content`, the handshake fragments of a plaintext record read after the
  /// hellos, repeats the peer's hello (the message type the peer's role sends in the clear,
  /// with a message_seq already taken): RFC 9147 section 5.8.1, the peer sent its flight
  /// again, so the answer may have been lost. Nothing else in the record is looked at: no
  /// fragment of it is buffered or dispatched.
  fn repeats_a_hello(&self, content: &[u8]) -> bool {
    let hello = if self.is_client {
      SERVER_HELLO
    } else {
      CLIENT_HELLO
    };
    HandshakeFragment::parse_all(content).is_ok_and(|fragments| {
      fragments.iter().any(|fragment| {
        fragment.handshake_type == hello
          && fragment.message_seq < self.next_receive_seq
      })
    })
  }

  /// Takes an ACK: the bytes that went out in the records it names are acknowledged and
  /// are not sent again (RFC 9147 section 7.2). `ack_epoch` is the epoch of the record
  /// that carried it, which bounds what it can acknowledge (section 7).
  fn handle_ack(
    &mut self,
    ack_epoch: u64,
    content: &[u8],
  ) -> std::result::Result<(), Refusal> {
    // A plaintext ACK is anyone's: [`Self::handle_unauthenticated_ack`].
    debug_assert!(ack_epoch > 0, "an epoch-0 ACK is never the peer's word");
    let numbers = decode_ack(content).map_err(decode_error)?;
    // RFC 9147 section 7: during the handshake an ACK travels in an epoch no lower than
    // the records it names. After it the epochs of the two directions move apart, and
    // there is no such order.
    let numbers: Vec<RecordNumber> = numbers
      .into_iter()
      .filter(|number| {
        number.epoch <= ack_epoch || ack_epoch >= EPOCH_APPLICATION
      })
      .collect();

    if let Some(mut flight) = self
      .flight
      .take_if(|flight| flight.kind != FlightKind::HelloRetryRequest)
    {
      let progressed = Self::acknowledge(&mut flight, &numbers);
      if flight.acknowledged() {
        self.answered = Some(flight.first_sent);
        self.on_flight_acknowledged(flight.kind);
      } else {
        // A partial ACK, or an empty one (the peer could read nothing of what
        // arrived): what is still missing goes out again at once (section 5.8.1),
        // out of the flight's budget of retransmissions.
        let asks = progressed || numbers.is_empty();
        if asks && flight.retransmissions < self.maximum_retransmit_number {
          flight.retransmissions += 1;
          flight.first_sent = None;
          let _ = self.transmit(&mut flight);
        }
        self.flight = Some(flight);
      }
    }

    let mut finished = vec![];
    let mut flights = self
      .cold
      .as_deref_mut()
      .map_or_else(Vec::new, |c| std::mem::take(&mut c.post_handshake));
    for flight in &mut flights {
      let progressed = Self::acknowledge(flight, &numbers);
      if flight.acknowledged() {
        finished.push(flight.kind);
      } else if progressed
        && flight.retransmissions < self.maximum_retransmit_number
      {
        flight.retransmissions += 1;
        let _ = self.transmit(flight);
      }
    }
    flights.retain(|flight| !flight.acknowledged());
    if !flights.is_empty() {
      self.cold_mut().post_handshake = flights;
    }
    for kind in finished {
      self.on_flight_acknowledged(kind);
    }
    Ok(())
  }

  /// Marks what `numbers` acknowledge in `flight`. Whether anything new was.
  fn acknowledge(flight: &mut Flight, numbers: &[RecordNumber]) -> bool {
    let mut progressed = false;
    for (number, index, offset, length) in &flight.sent {
      if !numbers.contains(number) {
        continue;
      }
      let message = &mut flight.messages[*index];
      let end = if message.body.is_empty() {
        1
      } else {
        offset + length
      };
      if !message.acknowledged.contains(*offset, end) {
        message.acknowledged.add(*offset, end);
        progressed = true;
      }
    }
    progressed
  }

  fn on_flight_acknowledged(&mut self, kind: FlightKind) {
    self.flight_activity = true;
    match kind {
      FlightKind::Handshake => {}
      FlightKind::ClientFinal => {
        debug!("client: final flight acknowledged");
        self.confirm();
        // Nothing of the handshake epoch is sent or expected any more.
        self.drop_write_epoch(EPOCH_HANDSHAKE);
        self.drop_read_epoch(EPOCH_HANDSHAKE);
      }
      FlightKind::KeyUpdate => {
        // RFC 9147 section 8: the new keys are used once the KeyUpdate is
        // acknowledged, and not before.
        if let Err(err) = self.advance_write_keys() {
          warn!("key update failed: {err}");
        }
        if std::mem::take(&mut self.key_update_requested_by_peer) {
          let _ = self.send_key_update(false);
        }
      }
      FlightKind::NewConnectionId
      | FlightKind::RequestConnectionId
      | FlightKind::NewSessionTicket
      | FlightKind::CertificateRequest
      | FlightKind::Authentication
      | FlightKind::HelloRetryRequest => {}
    }
    self.prune_write_epochs();
  }

  /// Queues an ACK of the records in `received_records` (RFC 9147 section 7), in the
  /// highest epoch this side can send in.
  fn send_ack(&mut self) {
    self.ack_now = false;
    self.ack_delayed = false;
    self.ack_timer = None;
    let epoch = self.send_epoch();
    let room = self
      .datagram_limit
      .saturating_sub(self.record_overhead(epoch) + 2)
      / 16;
    let mut numbers: Vec<RecordNumber> = if let Some(hs) = &mut self.hs {
      hs.received_records.sort_unstable();
      hs.received_records.dedup();
      // RFC 9147 section 7: an ACK travels in an epoch no lower than the records it names.
      hs.received_records
        .iter()
        .filter(|number| number.epoch <= epoch || epoch >= EPOCH_APPLICATION)
        .copied()
        .collect()
    } else {
      vec![]
    };
    // The most recent ones, if they do not all fit.
    let most = room.clamp(1, MAX_ACK_RECORD_NUMBERS);
    if numbers.len() > most {
      numbers.drain(..numbers.len() - most);
    }
    if let Err(err) =
      self.write_record(epoch, CONTENT_TYPE_ACK, &encode_ack(&numbers))
    {
      debug!("could not send an ACK: {err}");
    }
    if self.established
      && let Some(hs) = &mut self.hs
    {
      // After the handshake each record is acknowledged once (section 7). A server
      // keeps the records of the client's last flight, to acknowledge them again
      // when the client repeats it (section 5.8.1).
      let keep_handshake = !self.is_client;
      hs.received_records
        .retain(|number| keep_handshake && number.epoch == EPOCH_HANDSHAKE);
    }
  }

  /// An ACK goes out with the next `drive`.
  pub(crate) fn acknowledge_now(&mut self) {
    self.ack_now = true;
  }

  fn note_received_record(&mut self, number: RecordNumber) {
    let hs = self.hs_mut();
    if !hs.received_records.contains(&number) {
      hs.received_records.push(number);
      if hs.received_records.len() > MAX_ACK_RECORDS {
        hs.received_records.remove(0);
      }
    }
  }

  // ------------------------------------------------------------------------------------
  // Timers. The association reads no clock: `drive` is given the time after anything
  // that may have armed a timer, and `handle_timeout` when one is due.
  // ------------------------------------------------------------------------------------

  /// Takes over the retransmission timer of the handshake so far (a client's ClientHello is
  /// sent by the version-neutral path until the ServerHello says DTLS 1.3): a value backed
  /// off by its retransmissions is kept until a flight gets through the first time (RFC
  /// 9147 section 5.8.2).
  pub(crate) fn continue_retransmit_interval(&mut self, interval: Duration) {
    self.retransmit_interval = interval
      .max(self.cfg_retransmit_interval)
      .min(self.maximum_retransmit_interval);
  }

  /// Whether [`Self::drive`] has any state transition, timer or ACK work to do.
  ///
  /// On the established steady-state application-data path with no active flight, ACK or
  /// backed-off retransmit timer, `drive` is a no-op and callers may skip it.
  pub(crate) fn needs_drive(&self) -> bool {
    self.failed
      || !self.established
      || self.established_at.is_none()
      || self.answered.is_some()
      || self.peer_retransmitted
      || self.flight_asked_unauthenticated
      || self.flight_activity
      || self.flight.is_some()
      || !self.post_handshake_flights().is_empty()
      || self.ack_now
      || self.ack_delayed
      || (self.retransmit_interval != self.cfg_retransmit_interval
        && self.last_flight_activity.is_some())
  }

  /// Sets the timers that what happened since the last call armed, and sends what is due
  /// at once.
  pub(crate) fn drive(&mut self, now: Instant) -> Result<()> {
    if self.failed {
      return Err(Error::ErrConnClosed);
    }
    self.clock = Some(now);
    self.handshake_started.get_or_insert(now);

    // RFC 9147 section 5.8.2: when a flight got through without being sent again, the
    // timer becomes one and a half times the round trip measured for it; otherwise it
    // keeps its backed-off value.
    if let Some(Some(first_sent)) = self.answered.take() {
      let measured = now.saturating_duration_since(first_sent);
      self.retransmit_interval = (measured + measured / 2)
        .max(MINIMUM_MEASURED_RETRANSMIT_INTERVAL)
        .min(self.maximum_retransmit_interval);
    }

    let asked_unauthenticated =
      std::mem::take(&mut self.flight_asked_unauthenticated);
    if std::mem::take(&mut self.peer_retransmitted)
      && self.flight.as_ref().is_some_and(|flight| {
        flight.kind == FlightKind::HelloRetryRequest
          || flight.retransmissions < self.maximum_retransmit_number
      })
    {
      // RFC 9147 section 5.8.1: the peer sent its flight again, so ours was lost. This
      // one transmission also answers an unauthenticated request read with it (the
      // plaintext ServerHello that heads a server's repeated flight).
      self.retransmit_handshake_flight()?;
    } else if asked_unauthenticated {
      // A plaintext ACK or a repeated hello in the clear, nobody's word: the flight once
      // per timer interval, out of no budget (F-3).
      self.resend_flight_unauthenticated()?;
    }

    if self.established && self.established_at.is_none() {
      self.established_at = Some(now);
      // A server keeps the handshake keys to read, and acknowledge again, a client's
      // last flight that is sent again (RFC 9147 section 5.8.1). A client keeps them
      // while its own last flight is unacknowledged.
      if !self.is_client {
        self.handshake_keys_deadline = Some(now + HANDSHAKE_KEYS_LINGER);
      }
    }

    // RFC 9147 section 5.8.2: after a quiet period of ten times the timer's value, the
    // backed-off timer goes back to where it starts.
    let idle = self
      .flight
      .as_deref()
      .into_iter()
      .chain(self.post_handshake_flights().iter())
      .all(|flight| flight.timer.is_none() && flight.retransmissions == 0);
    if idle
      && !self.flight_activity
      && self.last_flight_activity.is_some_and(|last| {
        now.saturating_duration_since(last)
          >= self.retransmit_interval * IDLE_TIMER_RESET_FACTOR
      })
    {
      self.retransmit_interval = self.cfg_retransmit_interval;
    }
    if std::mem::take(&mut self.flight_activity)
      || self.flight.is_some()
      || !self.post_handshake_flights().is_empty()
    {
      self.last_flight_activity = Some(now);
    }

    let interval = self.retransmit_interval;
    let post_handshake_mut = self
      .cold
      .as_deref_mut()
      .map_or(&mut [][..], |c| c.post_handshake.as_mut_slice());
    for flight in self
      .flight
      .as_deref_mut()
      .into_iter()
      .chain(post_handshake_mut.iter_mut())
    {
      if std::mem::take(&mut flight.arm)
        && flight.kind != FlightKind::HelloRetryRequest
      {
        flight.timer = Some(now + interval);
        if flight.retransmissions == 0 && flight.first_sent.is_none() {
          flight.first_sent = Some(now);
        }
      }
    }

    if self.ack_now {
      self.send_ack();
    } else if self.ack_delayed && self.ack_timer.is_none() {
      // RFC 9147 section 7.1: part of a flight arrived; if the rest does not follow,
      // say so after a quarter of the retransmission timer.
      self.ack_timer = Some(now + interval / 4);
    }
    Ok(())
  }

  fn handshake_deadline(&self) -> Option<Instant> {
    if self.established || self.failed {
      return None;
    }
    Some(self.handshake_started? + self.handshake_timeout?)
  }

  /// How often the handshake flight under way has been sent again (by its timer or for a
  /// repeat of the peer's flight).
  pub(crate) fn handshake_retransmissions(&self) -> usize {
    self
      .flight
      .as_ref()
      .map_or(0, |flight| flight.retransmissions)
  }

  #[inline]
  pub(crate) fn next_timeout(&self) -> Option<Instant> {
    if self.failed {
      return None;
    }
    // Steady-state fast path: after handshake completion with no active flight, post-handshake
    // message, or pending ACK timer, only the server's handshake-keys grace deadline can exist.
    if self.established
      && !self.closed
      && self.flight.is_none()
      && self.ack_timer.is_none()
      && self
        .cold
        .as_deref()
        .is_none_or(|c| c.post_handshake.is_empty())
    {
      return self.handshake_keys_deadline;
    }
    self.next_timeout_slow()
  }

  #[cold]
  fn next_timeout_slow(&self) -> Option<Instant> {
    self
      .flight
      .as_deref()
      .into_iter()
      .chain(self.post_handshake_flights().iter())
      .filter_map(|flight| flight.timer)
      .chain(self.ack_timer)
      .chain(self.handshake_deadline())
      .chain(self.handshake_keys_deadline)
      .min()
  }

  /// Advances the association to `now`: gives a handshake up at its deadline, sends again
  /// what has waited a whole timer for its answer (RFC 9147 section 5.8.1), sends a
  /// delayed ACK, and lets go of the handshake keys.
  pub(crate) fn handle_timeout(&mut self, now: Instant) -> Result<()> {
    if self.failed {
      return Err(Error::ErrConnClosed);
    }
    if self
      .handshake_deadline()
      .is_some_and(|deadline| now >= deadline)
    {
      warn!("dtls 1.3 handshake did not complete in time");
      self.fail();
      return Err(Error::ErrHandshakeTimeout);
    }
    let mut handshake_keys_expired = false;
    if self.handshake_keys_deadline.is_some_and(|at| now >= at) {
      self.handshake_keys_deadline = None;
      self.drop_read_epoch(EPOCH_HANDSHAKE);
      if !self.is_client
        && let Some(hs) = &mut self.hs
      {
        hs.received_records.clear();
      }
      handshake_keys_expired = true;
    }
    if self.ack_timer.is_some_and(|at| now >= at) {
      self.send_ack();
    }

    let maximum = self.maximum_retransmit_interval;
    let floor = self.cfg_retransmit_interval;
    let mut expired = false;
    if let Some(mut flight) = self.flight.take() {
      if flight.timer.is_some_and(|at| now >= at) {
        expired = true;
        self.resent_for_too_big = false;
        self.resent_for_unauthenticated = false;
        flight.timer = None;
        flight.retransmissions += 1;
        flight.first_sent = None;
        // RFC 9147 section 4.4: unanswered retransmissions may mean the records are
        // too large for the path, so they are cut smaller.
        if flight.retransmissions > RETRANSMITS_BEFORE_MTU_BACKOFF {
          self.handshake_mtu = (self.handshake_mtu / 2)
            .max(FALLBACK_HANDSHAKE_MTU)
            .min(self.handshake_mtu);
        }
        self.transmit(&mut flight)?;
      }
      if flight.kind == FlightKind::ClientFinal
        && self.state == HandshakeState::Established
        && flight.retransmissions > self.maximum_retransmit_number
      {
        // The handshake is complete for this client and nothing has acknowledged
        // its last flight: it is not sent for ever. The server either has it or
        // will fail its own handshake.
        self.on_flight_acknowledged(FlightKind::ClientFinal);
      } else {
        self.flight = Some(flight);
      }
    }
    let mut flights = self
      .cold
      .as_deref_mut()
      .map_or_else(Vec::new, |c| std::mem::take(&mut c.post_handshake));
    for flight in &mut flights {
      if flight.timer.is_some_and(|at| now >= at) {
        flight.timer = None;
        // A post-handshake message is sent again as often as a flight would be and
        // then left: the association goes on without what it asked for.
        if flight.retransmissions < self.maximum_retransmit_number {
          expired = true;
          flight.retransmissions += 1;
          self.transmit(flight)?;
        }
      }
    }
    if !flights.is_empty() {
      self.cold_mut().post_handshake = flights;
    }
    if expired {
      // RFC 9147 section 5.8.2: the timer doubles at each retransmission.
      self.retransmit_interval =
        (self.retransmit_interval * 2).min(maximum).max(floor);
    }
    self.drive(now)?;
    if handshake_keys_expired {
      self.shrink_idle();
    }
    Ok(())
  }

  // ------------------------------------------------------------------------------------
  // Reading records.
  // ------------------------------------------------------------------------------------

  /// Processes one datagram by slice (copies into a `BytesMut` for in-place decryption).
  ///
  /// # Errors
  ///
  /// `ErrAlertFatalOrClose` when the datagram ended the association (a fatal alert, sent
  /// or received, or the peer's close_notify), `ErrConnClosed` when it was over already.
  pub(crate) fn read(&mut self, datagram: &[u8]) -> Result<()> {
    self.read_owned(BytesMut::from(datagram))
  }

  /// Processes one owned datagram, decrypting ciphertext records in place and delivering
  /// application data as a zero-copy slice of the datagram buffer.
  ///
  /// # Errors
  ///
  /// Same as [`Self::read`].
  pub(crate) fn read_owned(&mut self, mut datagram: BytesMut) -> Result<()> {
    if self.failed {
      self.repeat_fatal_alert(&datagram);
      return Err(Error::ErrConnClosed);
    }
    if self.closed_by_peer {
      // RFC 9147 section 5.10: nothing after the peer's closure alert counts.
      return Err(Error::ErrConnClosed);
    }
    self.newest_record_read = false;
    while !datagram.is_empty() {
      let (kind, taken) =
        match next_record(&datagram, self.local_connection_id().len()) {
          Ok((
            DatagramRecord::Plaintext {
              content_type,
              sequence,
              ..
            },
            taken,
          )) => (Ok((content_type, sequence)), taken),
          Ok((DatagramRecord::Ciphertext { header, .. }, taken)) => {
            (Err(header), taken)
          }
          Err(err) => {
            // RFC 9147 sections 4.1 and 4.5.2: an invalid record is discarded, and
            // with it what follows, which cannot be delimited.
            debug!("discarded {} bytes of a datagram: {err}", datagram.len());
            self.note_invalid_record();
            break;
          }
        };
      let rec = datagram.split_to(taken);
      let outcome = match kind {
        Ok((content_type, sequence)) => self.read_plaintext(
          content_type,
          sequence,
          &rec[PLAINTEXT_HEADER_LEN..],
        ),
        Err(header) => {
          // RFC 9147 section 4: a record for another connection id ends the
          // datagram.
          let connection_id = &rec[header.connection_id.clone()];
          // 0-RTT records come before the client knows this side's connection id.
          let early = header.epoch_bits == 1
            && connection_id.is_empty()
            && !self.established;
          if !early
            && connection_id != self.local_connection_id()
            && !self.cold.as_deref().is_some_and(|c| {
              c.accepted_connection_ids
                .iter()
                .any(|accepted| accepted == connection_id)
            })
          {
            debug!("discarded a record with another connection id");
            break;
          }
          self.read_ciphertext_owned(&header, rec)
        }
      };
      if let Err(refusal) = outcome {
        return Err(self.refuse(refusal));
      }
      if self.failed || self.closed_by_peer {
        return Err(Error::ErrAlertFatalOrClose);
      }
    }
    Ok(())
  }

  fn read_plaintext(
    &mut self,
    content_type: u8,
    sequence: u64,
    fragment: &[u8],
  ) -> std::result::Result<(), Refusal> {
    // Anti-replay for the unprotected epoch: the window moves only for a record that
    // delivered a message, since anyone can send one (RFC 9147 section 4.5.1).
    if let Some(hs) = &mut self.hs
      && !hs.plaintext_replay.check(sequence)
    {
      return Ok(());
    }
    let number = RecordNumber { epoch: 0, sequence };
    match content_type {
      CONTENT_TYPE_HANDSHAKE => {
        // Unprotected handshake messages are the hellos, and they come first. After
        // them nothing of the peer's handshake travels in the clear (RFC 9147 section
        // 5.1), so a plaintext handshake record is not the peer's: it is dropped
        // without reaching the handshake, as DTLS 1.2 drops an out-of-place epoch-0
        // message (`expects_handshake_type`; RFC 6347 section 4.1.2.7). One complete
        // forged message at the expected message_seq used to be dispatched, and ended
        // the handshake with unexpected_message (F-1). A repeat of the peer's hello
        // still says the peer may not have this side's answer (section 5.8.1): the
        // flight goes out again, once per timer interval, as for a plaintext ACK.
        if self.past_hellos() {
          if self.repeats_a_hello(fragment) {
            debug!(
              "<- a repeated hello in the clear after the hellos: the flight again"
            );
            self.flight_asked_unauthenticated = true;
          } else {
            debug!(
              "discarded an unprotected handshake record after the hellos"
            );
          }
          return Ok(());
        }
        match self.read_handshake_record(number, fragment, false) {
          Ok(outcome) => {
            // Only for a record that delivered a message. Not for a fragment only
            // buffered, nor for one that repeats a message already taken: anyone
            // can send either (a repeat needs only an old message_seq), and one far
            // ahead would move the window past the genuine records, such as the
            // second ClientHello after a HelloRetryRequest (S14). RFC 9147 section
            // 4.5.1: the window "MUST NOT be updated due to a received record until
            // that record has been deprotected successfully"; an unprotected record
            // proves nothing until it delivers what was expected, and message_seq
            // already tells a repeat apart (section 5.2).
            if outcome.processed
              && let Some(hs) = &mut self.hs
            {
              hs.plaintext_replay.accept();
            }
            for record in &outcome.acknowledge {
              self.note_received_record(*record);
            }
            if outcome.repeated {
              // The peer sent its hello again: our answer was lost.
              self.peer_retransmitted = true;
            }
            Ok(())
          }
          Err(refusal) => Err(refusal),
        }
      }
      CONTENT_TYPE_ALERT => {
        // An unprotected alert is the peer's word in the hello states only (a server
        // with no suite in common answers a ClientHello with a plaintext
        // handshake_failure; a client answers a HelloRetryRequest it cannot take).
        // After the hellos the peer has the handshake keys and sends its alerts under
        // them (RFC 8446 section 6, RFC 9147 section 4), so a plaintext one is anyone
        // else's: ignored, where it used to fail the association (F-4). OpenSSL and
        // BoringSSL honour it; nothing requires that, and RFC 6347 section 4.1.2.7
        // lets an invalid unprotected record go.
        if self.past_hellos() {
          debug!("discarded an unprotected alert after the hellos");
          return Ok(());
        }
        if let [_level, description] = fragment
          && *description != alert::CLOSE_NOTIFY
          && *description != alert::USER_CANCELED
        {
          if let Some(hs) = &mut self.hs {
            hs.plaintext_replay.accept();
          }
          debug!("<- plaintext alert {description}");
          self.fatal_alert_received = Some(*description);
          self.fail();
        }
        Ok(())
      }
      CONTENT_TYPE_ACK => {
        // A plaintext ACK has two legitimate senders: a server acknowledging fragments
        // of a ClientHello before its ServerHello (RFC 9147 section 7, to a client
        // still waiting for the ServerHello), and a client that has the ServerHello
        // but no keys yet for the rest of the flight (section 7.1: the empty ACK, to a
        // server waiting for the client's flight). Once the peer has shown it holds
        // keys, or the client has the ServerHello, nothing of the peer's is in epoch
        // 0. Either way it is nobody's word: `handle_unauthenticated_ack` acknowledges
        // nothing and asks for the flight once per timer interval (F-3).
        if self.peer_uses_keys
          || self.established
          || (self.is_client
            && self.state != HandshakeState::ClientWaitServerHello)
        {
          return Ok(());
        }
        self.handle_unauthenticated_ack(fragment);
        Ok(())
      }
      _ => Ok(()),
    }
  }

  /// Whether the hellos are over for this side: the client has taken the ServerHello (not
  /// a HelloRetryRequest, which the second ClientHello and the ServerHello still answer in
  /// the clear), the server has sent its first flight after the ClientHello, or the peer has
  /// shown that it holds keys. From then on "all remaining handshake messages" are protected
  /// (RFC 9147 section 5.1), and so are the peer's alerts and ACKs: an unprotected record is
  /// not the peer's.
  fn past_hellos(&self) -> bool {
    self.peer_uses_keys
      || self.established
      || !matches!(
        self.state,
        HandshakeState::ClientWaitServerHello
          | HandshakeState::ServerWaitClientHello
      )
  }

  fn read_ciphertext_owned(
    &mut self,
    header: &UnifiedHeader,
    mut record: BytesMut,
  ) -> std::result::Result<(), Refusal> {
    // RFC 9147 section 4.2.2: the keys are those of the most recent epoch whose low
    // bits are the record's.
    let Some(index) = self
      .read
      .iter()
      .enumerate()
      .filter(|(_, read)| (read.epoch & 3) as u8 == header.epoch_bits)
      .max_by_key(|(_, read)| read.epoch)
      .map(|(index, _)| index)
    else {
      // No keys for it (yet): a record that arrived ahead of the message that makes
      // them is held, a few of them, and tried again.
      if !self.established {
        let hs = self.hs_mut();
        if hs.early_records.len() < MAX_EARLY_RECORDS {
          hs.early_records.push_back(record.to_vec());
          // RFC 9147 section 7.1: say that nothing of it could be read.
          if self.is_client
            && self.state == HandshakeState::ClientWaitServerHello
          {
            self.ack_delayed = true;
          }
        }
      }
      return Ok(());
    };
    let integrity_limit = self
      .integrity_limit
      .or(self.suite.map(|suite| suite.integrity_limit()))
      .unwrap_or(u64::MAX);
    let read = &mut self.read[index];
    let epoch = read.epoch;
    let (sequence, content_type, range) =
      match read
        .keys
        .open_in_place(header, &mut record[..], read.next_expected)
      {
        Ok(opened) => opened,
        Err(Error::ErrInvalidMac) => {
          // RFC 9147 section 4.5.3: failures are counted per key, and at the
          // AEAD's limit the association is closed.
          read.failures += 1;
          let failures = read.failures;
          self.note_invalid_record();
          if self.failed {
            return Ok(());
          }
          if failures >= integrity_limit {
            warn!("too many records failed authentication in epoch {epoch}");
            self.fail();
          } else if failures == integrity_limit / 2
            && self.established
            && !self.key_update_outstanding()
          {
            let _ = self.send_key_update(true);
          }
          return Ok(());
        }
        // Authenticated, and malformed inside (RFC 8446 section 5.4).
        Err(Error::ErrRecordOverflow) => {
          return Err(refuse(alert::RECORD_OVERFLOW, Error::ErrRecordOverflow));
        }
        Err(Error::ErrInvalidContentType) => {
          return Err(refuse(
            alert::UNEXPECTED_MESSAGE,
            Error::ErrInvalidContentType,
          ));
        }
        Err(_) => return Ok(()),
      };
    // RFC 9147 section 4.5.1: the window is consulted, and moved, only for a record
    // that has been deprotected.
    if !read.replay.check(sequence) {
      return Ok(());
    }
    read.replay.accept();
    let newest_epoch =
      self.read.iter().map(|read| read.epoch).max() == Some(epoch);
    let read = &mut self.read[index];
    if sequence >= read.next_expected && newest_epoch {
      self.newest_record_read = true;
    }
    read.next_expected = read.next_expected.max(sequence + 1);
    self.authenticated_records += 1;
    self.peer_uses_keys = true;
    if epoch >= EPOCH_APPLICATION {
      // A server protects nothing under its application keys before it has taken the
      // client's Finished.
      self.confirm();
      // RFC 9147 section 5.6: no 0-RTT records once the peer's application data
      // arrives.
      self.drop_read_epoch(EPOCH_EARLY);
    }
    if epoch > EPOCH_APPLICATION {
      // RFC 9147 section 8: the keys before an update "MUST" be kept until a record
      // under the new ones has been read, and records of an older epoch, late through
      // loss or reordering, "SHOULD" be processed with it. The epoch before this one
      // stays readable until a record of the next arrives; anything older goes (the
      // peer cannot send in two epochs past it before an update is acknowledged, so
      // the epoch bits of section 4.2.2 still tell them apart).
      self.read.retain(|read| {
        read.epoch < EPOCH_APPLICATION || read.epoch.saturating_add(1) >= epoch
      });
    }

    let number = RecordNumber { epoch, sequence };
    // RFC 8446 section 5.4: "Implementations MUST NOT send Handshake and Alert records
    // that have a zero-length TLSInnerPlaintext.content; if such a message is received,
    // the receiving implementation MUST terminate the connection with an
    // "unexpected_message" alert."
    if range.is_empty()
      && (content_type == CONTENT_TYPE_HANDSHAKE
        || content_type == CONTENT_TYPE_ALERT)
    {
      return Err(refuse(
        alert::UNEXPECTED_MESSAGE,
        Error::Other("an empty Handshake or Alert record".to_owned()),
      ));
    }
    match content_type {
      CONTENT_TYPE_HANDSHAKE => {
        let outcome =
          self.read_handshake_record(number, &record[range], true)?;
        // What has been processed may be acknowledged; a repeat of a message processed
        // long since is acknowledged after the handshake (section 7).
        for record in &outcome.acknowledge {
          self.note_received_record(*record);
        }
        if outcome.repeated && self.established {
          self.note_received_record(number);
        }
        if self.failed {
          return Ok(());
        }
        if outcome.repeated {
          if self.established && !self.is_client && epoch == EPOCH_HANDSHAKE {
            // RFC 9147 section 5.8.1: the client sent its last flight again; it
            // has not seen the ACK.
            self.ack_now = true;
          } else if self.established && epoch >= EPOCH_APPLICATION {
            // Section 7: a post-handshake message is acknowledged each time.
            self.ack_now = true;
          } else {
            self.peer_retransmitted = true;
          }
        }
        if outcome.out_of_order
          && self
            .hs
            .as_deref()
            .is_some_and(|hs| !hs.received_records.is_empty())
        {
          // Section 7.1: a sign of disruption in the peer's flight.
          self.ack_now = true;
        }
        Ok(())
      }
      CONTENT_TYPE_ALERT => self.read_alert(&record[range]),
      CONTENT_TYPE_ACK => self.handle_ack(epoch, &record[range]),
      CONTENT_TYPE_APPLICATION_DATA => {
        record.truncate(range.end);
        record.advance(range.start);
        // 0-RTT data (RFC 8446 section 4.2.10), where the server accepted it: given
        // to the application at once, up to the size the ticket allows (section
        // 4.6.1: more is an unexpected_message).
        if epoch == EPOCH_EARLY
          && !self.is_client
          && self.early_data_accepted == Some(true)
        {
          let cold = self.cold_mut();
          cold.early_data_received += record.len();
          if cold.early_data_received > cold.early_data_limit {
            return Err(refuse(
              alert::UNEXPECTED_MESSAGE,
              Error::Other(
                "more 0-RTT data than max_early_data_size".to_owned(),
              ),
            ));
          }
          cold.early_data.push_back(BytesMut::from(&record[..]));
          return Ok(());
        }
        // RFC 8446 section 5: application data is never protected under the
        // handshake keys.
        if epoch < EPOCH_APPLICATION {
          return Err(refuse(
            alert::UNEXPECTED_MESSAGE,
            Error::ErrApplicationDataEpochZero,
          ));
        }
        if self.established {
          self.incoming.push_back(record);
        } else {
          // RFC 9147 section 5.8.1: held until the peer's Finished has arrived.
          // The peer is past its Finished, so that was lost or is late: our
          // flight goes out again at once, which draws it again.
          if !std::mem::replace(&mut self.early_data_seen, true) {
            self.peer_retransmitted = true;
          }
          let hs = self.hs_mut();
          let held: usize =
            hs.held_application_data.iter().map(BytesMut::len).sum();
          if hs.held_application_data.len()
            < MAX_PRE_HANDSHAKE_APPLICATION_DATA_PACKETS
            && held + record.len() <= MAX_PRE_HANDSHAKE_APPLICATION_DATA_BYTES
          {
            hs.held_application_data
              .push_back(BytesMut::from(&record[..]));
          }
        }
        Ok(())
      }
      _ => Err(refuse(
        alert::UNEXPECTED_MESSAGE,
        Error::ErrInvalidContentType,
      )),
    }
  }

  /// RFC 9147 section 5.10: a peer that keeps sending records that are not valid is
  /// given up on, where the configuration sets a limit
  /// ([`ConfigBuilder::with_invalid_record_limit`](crate::config::ConfigBuilder::with_invalid_record_limit)).
  /// The local state goes without an alert: whoever sends such records is not known to be
  /// the peer.
  fn note_invalid_record(&mut self) {
    self.invalid_records += 1;
    if self
      .invalid_record_limit
      .is_some_and(|limit| self.invalid_records > limit)
    {
      warn!(
        "dtls 1.3: {} invalid records, over the configured limit",
        self.invalid_records
      );
      self.fail();
    }
  }

  /// Tries the records that arrived before their keys again.
  pub(crate) fn replay_early_records(
    &mut self,
  ) -> std::result::Result<(), Refusal> {
    let records: Vec<Vec<u8>> = self
      .hs
      .as_deref_mut()
      .map_or_else(Vec::new, |hs| hs.early_records.drain(..).collect());
    let cid_len = self.local_connection_id().len();
    for record in records {
      if self.failed {
        break;
      }
      if let Ok(header) = UnifiedHeader::parse(&record, cid_len) {
        let rec = BytesMut::from(&record[..header.record_len]);
        self.read_ciphertext_owned(&header, rec)?;
      }
    }
    Ok(())
  }

  fn read_alert(&mut self, content: &[u8]) -> std::result::Result<(), Refusal> {
    let [_level, description] = content else {
      return Err(decode_error(Error::ErrBufferTooSmall));
    };
    debug!("<- alert {description}");
    #[cfg(test)]
    self.alerts_read.push((*_level, *description));
    match *description {
      // RFC 9846 section 6.1 (which obsoletes RFC 8446): after a close_notify "Any data
      // received ... MUST be ignored" (RFC 9147 section 5.10); the answer is this
      // side's own close_notify.
      alert::CLOSE_NOTIFY => {
        self.closed_by_peer = true;
        self.closed = true;
        self.send_alert(alert::CLOSE_NOTIFY);
        Ok(())
      }
      // RFC 9846 section 6.1: a user_canceled "MUST be followed by a "close_notify"",
      // and "Receiving implementations SHOULD continue to read data from the peer until
      // a "close_notify" is received". It is noted, and the reading goes on.
      alert::USER_CANCELED => {
        debug!(
          "dtls 1.3: the peer sent user_canceled; reading until its close_notify"
        );
        Ok(())
      }
      // Section 6.2: every other alert is an error alert, whatever its level says.
      _ => {
        self.fatal_alert_received = Some(*description);
        self.fail();
        Ok(())
      }
    }
  }

  // ------------------------------------------------------------------------------------
  // Handshake messages: fragments, order, reassembly (RFC 9147 sections 5.2 and 5.5).
  // ------------------------------------------------------------------------------------

  fn read_handshake_record(
    &mut self,
    number: RecordNumber,
    content: &[u8],
    authenticated: bool,
  ) -> std::result::Result<RecordOutcome, Refusal> {
    let result = self.read_handshake_fragments(number, content, authenticated);
    self.count_reassembly();
    result
  }

  /// The bytes held for reassembly are counted afresh: a handful of messages
  /// ([`MESSAGE_SEQ_WINDOW`]) at most.
  fn count_reassembly(&mut self) {
    if let Some(hs) = &mut self.hs {
      let held = hs
        .reassembly
        .values()
        .map(|readings| reassembly_cost(readings))
        .sum();
      hs.reassembly_count.set(held);
    }
  }

  /// How little message `message_seq` is wanted: 0 for the next expected one, then by how far
  /// ahead it is. Older messages are not held (RFC 9147 section 5.2 discards them).
  fn reassembly_rank(&self, message_seq: u16) -> u16 {
    message_seq.wrapping_sub(self.next_receive_seq)
  }

  /// The message under reassembly that is least wanted (see [`Self::reassembly_rank`]).
  fn least_wanted_reassembly(&self) -> Option<u16> {
    self
      .hs
      .as_deref()?
      .reassembly
      .keys()
      .copied()
      .max_by_key(|seq| self.reassembly_rank(*seq))
  }

  /// Keeps what is held for reassembly within [`MAX_REASSEMBLY_BYTES`] after a fragment of
  /// `message_seq` came in, as DTLS 1.2 does (`FragmentBuffer::keep_within_bound`): the
  /// messages least wanted go whole, furthest ahead first, and when `message_seq` is itself
  /// the least wanted it goes, so what came in last is what is refused (a message is held as
  /// one buffer of its length, so the fragment cannot be taken out alone). `false` when
  /// `message_seq` went.
  fn keep_reassembly_within_bound(&mut self, message_seq: u16) -> bool {
    self.count_reassembly();
    while self
      .hs
      .as_deref()
      .is_some_and(|hs| hs.reassembly_count.held() > MAX_REASSEMBLY_BYTES)
    {
      let Some(victim) = self.least_wanted_reassembly() else {
        break;
      };
      if let Some(hs) = &mut self.hs {
        hs.reassembly.remove(&victim);
      }
      self.count_reassembly();
      if victim == message_seq {
        return false;
      }
    }
    true
  }

  /// Counts what is held for reassembly in `total` from now on, with what the endpoint's
  /// other associations hold.
  pub(crate) fn share_reassembly_total(
    &mut self,
    total: std::sync::Arc<std::sync::atomic::AtomicUsize>,
  ) {
    self.hs_mut().reassembly_count.share(total);
  }

  /// The bytes held for reassembly (see [`reassembly_cost`]).
  pub(crate) fn reassembly_bytes(&self) -> usize {
    self
      .hs
      .as_deref()
      .map_or(0, |hs| hs.reassembly_count.held())
  }

  /// Drops the message under reassembly that is least wanted, and returns the bytes that
  /// freed (0 when nothing is held): what an endpoint over its overall bound takes from the
  /// association holding the most. Messages that hold nothing (of length 0) go on the way,
  /// so that they cannot stop the endpoint from taking bytes.
  pub(crate) fn shed_least_wanted_reassembly(&mut self) -> usize {
    let before = self.reassembly_bytes();
    while let Some(victim) = self.least_wanted_reassembly() {
      if let Some(hs) = &mut self.hs {
        hs.reassembly.remove(&victim);
      }
      self.count_reassembly();
      if self.reassembly_bytes() < before {
        break;
      }
    }
    before - self.reassembly_bytes()
  }

  /// The handshake fragments of one record, put in their messages, and the messages that are
  /// complete and next in order processed.
  fn read_handshake_fragments(
    &mut self,
    number: RecordNumber,
    content: &[u8],
    authenticated: bool,
  ) -> std::result::Result<RecordOutcome, Refusal> {
    let mut outcome = RecordOutcome::default();
    let fragments = match HandshakeFragment::parse_all(content) {
      Ok(fragments) => fragments,
      Err(err) if authenticated => return Err(decode_error(err)),
      Err(_) => return Ok(outcome),
    };
    for fragment in fragments {
      let limit = if authenticated {
        MAX_MESSAGE
      } else {
        MAX_PLAINTEXT_MESSAGE
      };
      if fragment.length > limit {
        if authenticated {
          return Err(decode_error(Error::ErrLengthMismatch));
        }
        continue;
      }
      // The only handshake messages that travel in the clear are the hellos (RFC 9147
      // section 5.1). A fragment of any other type in an unprotected record is nobody's:
      // it is not held (a reading of it would take a place among the bounded readings
      // of the message), not counted as a repeat, and not dispatched (F-1).
      if !authenticated
        && !matches!(fragment.handshake_type, CLIENT_HELLO | SERVER_HELLO)
      {
        continue;
      }
      // RFC 9147 section 5.2: an older message is discarded, a later one queued.
      if fragment.message_seq < self.next_receive_seq {
        outcome.repeated = true;
        continue;
      }
      if fragment.message_seq - self.next_receive_seq > MESSAGE_SEQ_WINDOW {
        continue;
      }
      if fragment.message_seq != self.next_receive_seq {
        outcome.out_of_order = true;
      }
      let taken = {
        let hs = self.hs_mut();
        let readings = hs.reassembly.entry(fragment.message_seq).or_default();
        let taken = if authenticated {
          Self::take_protected(readings, number, &fragment)?
        } else {
          Self::take_unprotected(readings, number, &fragment)
        };
        if readings.is_empty() {
          hs.reassembly.remove(&fragment.message_seq);
        }
        taken
      };
      let Some(in_order) = taken else {
        continue;
      };
      if !in_order {
        outcome.out_of_order = true;
      }
      if !self.keep_reassembly_within_bound(fragment.message_seq) {
        continue;
      }
      outcome.kept = true;
      let epoch = number.epoch;

      // Process every message that is now complete and next in order.
      loop {
        let next_seq = self.next_receive_seq;
        let Some(message) = self.hs.as_deref_mut().and_then(|hs| {
          let readings = hs.reassembly.get_mut(&next_seq)?;
          let index = readings.iter().position(Reassembly::is_complete)?;
          Some(readings.remove(index))
        }) else {
          break;
        };
        let message_seq = next_seq;
        self.next_receive_seq = self.next_receive_seq.wrapping_add(1);
        debug!(
          "<- handshake type {} (seq {message_seq}, epoch {epoch})",
          message.handshake_type
        );
        match self.on_handshake_message(
          message.handshake_type,
          &message.data,
          epoch,
        ) {
          Ok(()) => {
            // Its other readings, if any, were not the peer's.
            if let Some(hs) = &mut self.hs {
              hs.reassembly.remove(&message_seq);
            }
            outcome.kept = true;
            outcome.processed = true;
            self.acknowledge_processed(&message.records, &mut outcome);
          }
          // An unprotected message that does not hold up is anyone's: it is
          // dropped and its place kept for the genuine one, unless this side has
          // nothing to go back to. Another reading of it, complete as well, may be
          // the genuine one.
          Err(refusal)
            if !authenticated && self.forgives_plaintext(&refusal) =>
          {
            debug!(
              "discarded an unprotected handshake message: {}",
              refusal.error
            );
            self.next_receive_seq = message_seq;
            outcome.kept = false;
            let another = self
              .hs
              .as_deref()
              .and_then(|hs| hs.reassembly.get(&message_seq))
              .is_some_and(|readings| {
                readings.iter().any(Reassembly::is_complete)
              });
            if !another {
              if let Some(hs) = &mut self.hs
                && hs
                  .reassembly
                  .get(&message_seq)
                  .is_some_and(|readings| readings.is_empty())
              {
                hs.reassembly.remove(&message_seq);
              }
              return Ok(outcome);
            }
          }
          Err(refusal) => return Err(refusal),
        }
        if self.failed {
          return Ok(outcome);
        }
      }
      if self
        .hs
        .as_deref()
        .is_some_and(|hs| !hs.reassembly.is_empty())
        && self.state != HandshakeState::Established
      {
        // Part of a flight is here and the rest is not (section 7.1).
        self.ack_delayed = true;
      }
    }
    Ok(outcome)
  }

  /// Takes a fragment from a record that deprotected: only the peer could send it, so its
  /// message has one reading, and a fragment that disagrees with it is an illegal_parameter
  /// (RFC 9147 section 5.5: "SHOULD abort the handshake with an "illegal_parameter" alert if
  /// the value of a byte changes"; BoringSSL's `dtls1_get_incoming_message` does the same
  /// for another type or length). Unprotected readings give way to it. Whether it continued
  /// what had arrived from offset 0 (`Some(false)`: it came out of order), or `None` when it
  /// was not taken.
  fn take_protected(
    readings: &mut Vec<Reassembly>,
    number: RecordNumber,
    fragment: &HandshakeFragment<'_>,
  ) -> std::result::Result<Option<bool>, Refusal> {
    // RFC 8446 section 5.1: "Handshake messages MUST NOT span key changes.
    // Implementations MUST verify that all messages immediately preceding a key change
    // align with a record boundary; if not, then they MUST terminate the connection
    // with an "unexpected_message" alert." In DTLS a message's fragments carry its
    // sequence number and offset (RFC 9147 section 5.5), so the check is that they
    // all came in one epoch. An unprotected fragment proves nothing: one of epoch 0
    // never joins a protected message, and gives way to a protected one.
    if let Some(first) = readings.first()
      && first.epoch != number.epoch
    {
      if first.epoch != 0 {
        return Err(refuse(
          alert::UNEXPECTED_MESSAGE,
          Error::Other("a handshake message spans a key change".to_owned()),
        ));
      }
      readings.clear();
    }
    if readings.is_empty() {
      readings.push(Reassembly::new(fragment, number.epoch));
    }
    let message = &mut readings[0];
    // RFC 9147 section 5.5: overlapping fragments are taken, and a byte that changes
    // between two of them is an illegal_parameter; so is another type or length (not a
    // fragment of the message the others are of).
    if !message.agrees(fragment) {
      return Err(refuse(alert::ILLEGAL_PARAMETER, Error::ErrLengthMismatch));
    }
    let start = fragment.fragment_offset;
    let in_order = start == 0 || message.received.contains(0, start);
    message.take(number, fragment);
    Ok(Some(in_order))
  }

  /// Takes a fragment from an unprotected record: anyone's. It goes into every reading of its
  /// message it agrees with (type, length, and bytes where they overlap), or else starts a
  /// reading of its own, so that a forged fragment, before or after the genuine ones, never
  /// keeps them out: the first reading to complete and hold up is the message (S3 did the
  /// same for DTLS 1.2, `fragment_buffer::assemble_message`). Past
  /// [`MAX_UNPROTECTED_READINGS`] the reading with the fewest bytes, the furthest from
  /// complete, goes. Nothing unprotected joins a protected message. As
  /// [`Self::take_protected`].
  fn take_unprotected(
    readings: &mut Vec<Reassembly>,
    number: RecordNumber,
    fragment: &HandshakeFragment<'_>,
  ) -> Option<bool> {
    if readings
      .first()
      .is_some_and(|first| first.epoch != number.epoch)
    {
      return None;
    }
    let start = fragment.fragment_offset;
    let mut in_order = None;
    for message in readings.iter_mut() {
      if message.agrees(fragment) {
        let continues = start == 0 || message.received.contains(0, start);
        in_order = Some(in_order.unwrap_or(false) || continues);
        message.take(number, fragment);
      }
    }
    if in_order.is_some() {
      return in_order;
    }
    let mut message = Reassembly::new(fragment, number.epoch);
    message.take(number, fragment);
    readings.push(message);
    if readings.len() > MAX_UNPROTECTED_READINGS {
      let newest = readings.len() - 1;
      if let Some(fewest) = readings[..newest]
        .iter()
        .enumerate()
        .min_by_key(|(_, message)| message.received.covered())
        .map(|(index, _)| index)
      {
        readings.remove(fewest);
      }
    }
    Some(start == 0)
  }

  /// The records of a message just processed that may now be acknowledged: those no message
  /// still under reassembly holds a fragment of. RFC 9147 section 7: an implementation "MUST
  /// NOT acknowledge records containing handshake messages or fragments which have not been
  /// processed or buffered. Otherwise, deadlock can ensue", and section 7.2: a record "MUST" be
  /// treated as acknowledged "if it appears in any ACK", so an acknowledgement cannot be taken
  /// back. A buffered message here can still go (the bounds, per association and per
  /// endpoint, shed messages, and a reading of an unprotected message can give way to
  /// another), and the peer never sends again what was acknowledged, so a record is
  /// acknowledged only once everything in it has been processed. BoringSSL acknowledges on
  /// buffering (`dtls1_process_handshake_fragments`), but never drops a buffered message.
  fn acknowledge_processed(
    &self,
    records: &[RecordNumber],
    outcome: &mut RecordOutcome,
  ) {
    for record in records {
      let still_held = self.hs.as_deref().is_some_and(|hs| {
        hs.reassembly
          .values()
          .flatten()
          .any(|message| message.records.contains(record))
      });
      if !still_held && !outcome.acknowledge.contains(record) {
        outcome.acknowledge.push(*record);
      }
    }
  }

  /// Whether a refusal of an unprotected message is better not acted on: a message that
  /// does not parse, or a hello the state does not expect (a ClientHello at a client, a
  /// ServerHello at a server), can be a forgery, and answering it with a fatal alert would
  /// let anyone end the handshake (F-1). A message that parses and is refused for what it
  /// says is answered, and so is a second HelloRetryRequest: RFC 8446 section 4.1.4 says
  /// the client "MUST abort the handshake with an "unexpected_message" alert", and it is
  /// told apart from an out-of-place hello by its error.
  fn forgives_plaintext(&self, refusal: &Refusal) -> bool {
    match refusal.alert {
      alert::DECODE_ERROR => true,
      alert::UNEXPECTED_MESSAGE => {
        matches!(refusal.error, Error::ErrUnhandledContextType)
      }
      _ => false,
    }
  }

  // ------------------------------------------------------------------------------------
  // Alerts and the end of the association.
  // ------------------------------------------------------------------------------------

  fn send_alert(&mut self, description: u8) {
    // RFC 8446 section 6: close_notify and user_canceled are warnings, the rest fatal.
    let level = if description == alert::CLOSE_NOTIFY
      || description == alert::USER_CANCELED
    {
      1
    } else {
      2
    };
    let epoch = self.send_epoch();
    if let Err(err) =
      self.write_record(epoch, CONTENT_TYPE_ALERT, &[level, description])
    {
      debug!("could not send alert {description}: {err}");
    }
  }

  /// Ends the association over `refusal`: the alert goes out and the error comes back.
  pub(crate) fn refuse(&mut self, refusal: Refusal) -> Error {
    warn!(
      "dtls 1.3 {}: alert {} ({})",
      if self.is_client { "client" } else { "server" },
      refusal.alert,
      refusal.error
    );
    self.send_alert(refusal.alert);
    self.fatal_alert_sent =
      Some((refusal.alert, self.maximum_retransmit_number));
    self.fail();
    refusal.error
  }

  /// The association is over: nothing more is read, written or retransmitted, and its
  /// secrets are forgotten (RFC 8446 section 6.2).
  /// The fatal (error) alerts that ended the association: (sent, received).
  pub(crate) fn fatal_alerts(&self) -> (Option<u8>, Option<u8>) {
    (
      self.fatal_alert_sent.map(|(description, _)| description),
      self.fatal_alert_received,
    )
  }

  pub(crate) fn fail(&mut self) {
    self.failed = true;
    self.closed = true;
    self.flight = None;
    if let Some(cold) = &mut self.cold {
      cold.post_handshake.clear();
    }
    self.ack_timer = None;
    self.handshake_keys_deadline = None;
    self.forget_secrets();
  }

  /// RFC 9147 section 5.10: an alert is not retransmitted, but the offending record
  /// arriving again (the peer has not seen the alert) draws a new one, a bounded number
  /// of times.
  fn repeat_fatal_alert(&mut self, datagram: &[u8]) {
    let Some((description, remaining)) = self.fatal_alert_sent else {
      return;
    };
    let carries_handshake = datagram.first() == Some(&CONTENT_TYPE_HANDSHAKE)
      || datagram
        .first()
        .is_some_and(|first| is_unified_header(*first));
    if remaining == 0 || !carries_handshake {
      return;
    }
    self.fatal_alert_sent = Some((description, remaining - 1));
    self.send_alert(description);
  }

  /// Begins an orderly shutdown: a close_notify.
  pub(crate) fn close(&mut self) {
    if !self.closed {
      self.closed = true;
      self.send_alert(alert::CLOSE_NOTIFY);
    }
  }

  /// A client that authenticated itself learns that the server accepted it: only now is
  /// its handshake complete. Until the server has verified the client's certificate it
  /// can still refuse it, and a client that reported completion at its own Finished would
  /// report a connection the server never had.
  fn confirm(&mut self) {
    if self.state == HandshakeState::ClientWaitConfirmation
      && let Err(err) = self.establish()
    {
      warn!("dtls 1.3 client: {err}");
    }
  }

  /// The handshake is complete: what was held is released.
  pub(crate) fn establish(&mut self) -> Result<()> {
    self.established = true;
    self.state = HandshakeState::Established;
    if !self.is_client {
      // Once the server is established, all further records (including ACKs of
      // retransmitted client Finished flights per RFC 9147 §7) are sent under
      // application keys; the server never writes in EPOCH_HANDSHAKE again.
      self.drop_write_epoch(EPOCH_HANDSHAKE);
    }
    let keep_transcript = (self.is_client && self.post_handshake_auth)
      || (!self.is_client && self.post_handshake_auth_offered());
    let queued = if let Some(hs) = &mut self.hs {
      if !keep_transcript {
        hs.transcript.release();
      }
      hs.early_records = VecDeque::new();
      hs.client_hello = Vec::new();
      if hs.reassembly.is_empty() {
        hs.reassembly = BTreeMap::new();
      }
      hs.offer = None;
      hs.verified_retry = None;
      hs.retry_keys = None;
      hs.certificate_requested = None;
      self.incoming.extend(hs.held_application_data.drain(..));
      hs.held_application_data = VecDeque::new();
      std::mem::take(&mut hs.queued_writes)
    } else {
      VecDeque::new()
    };
    if self.pending_datagram.is_empty() {
      self.pending_datagram = BytesMut::new();
    }
    if let Some(cold) = &mut self.cold
      && cold.early_data.is_empty()
    {
      cold.early_data = VecDeque::new();
    }
    for data in queued {
      self.write_application_data(&data)?;
    }
    Ok(())
  }

  /// Releases idle scratch capacity (including the outbound record slab and empty queues) so
  /// quiescent associations do not hold heap memory or pin allocator arenas.
  pub(crate) fn shrink_idle(&mut self) {
    if self.send_slab.is_empty() && self.send_slab.capacity() > 0 {
      self.send_slab = BytesMut::new();
      self.send_slab_target = 0;
    }
    if self.pending_datagram.is_empty() && self.pending_datagram.capacity() > 0
    {
      self.pending_datagram = BytesMut::new();
    }
    if self.datagrams.is_empty() && self.datagrams.capacity() > 0 {
      self.datagrams = VecDeque::new();
    }
    if self.established {
      self.cookie_secret = None;
      let keep_handshake_state = self.post_handshake_auth
        || self.peer_offered_post_handshake_auth
        || self.has_ticket_issuer
        || self.has_session_store;
      if !keep_handshake_state {
        self.schedule = None;
        if self.hs.as_deref().is_some_and(Conn13Handshake::can_drop) {
          self.hs = None;
        }
      }
      if let Some(hs) = &mut self.hs {
        if !self.has_ticket_issuer
          && !self.has_session_store
          && !hs.peer_certificates.is_empty()
        {
          hs.peer_certificates = Vec::new();
        }
        if !hs.offered_extensions.is_empty() {
          hs.offered_extensions = Vec::new();
        }
        if !hs.client_psk_modes.is_empty() {
          hs.client_psk_modes = Vec::new();
        }
        if hs.received_records.is_empty() && hs.received_records.capacity() > 0
        {
          hs.received_records = Vec::new();
        }
      }
    } else if let Some(hs) = &mut self.hs
      && hs.received_records.is_empty()
      && hs.received_records.capacity() > 0
    {
      hs.received_records = Vec::new();
    }
    if let Some(cold) = &mut self.cold {
      if cold.pending_certificate_requests.is_empty()
        && cold.pending_certificate_requests.capacity() > 0
      {
        cold.pending_certificate_requests = Vec::new();
      }
      if cold
        .post_handshake_peer_certificates
        .as_ref()
        .is_some_and(Vec::is_empty)
      {
        cold.post_handshake_peer_certificates = None;
      }
      if cold.post_handshake.is_empty() && cold.post_handshake.capacity() > 0 {
        cold.post_handshake = Vec::new();
      }
      if cold.early_data.is_empty() && cold.early_data.capacity() > 0 {
        cold.early_data = VecDeque::new();
      }
      if cold.is_empty() {
        self.cold = None;
      }
    }
    if self.incoming.is_empty() && self.incoming.capacity() > 0 {
      self.incoming = VecDeque::new();
    }
    if self.read.capacity() > self.read.len() {
      self.read.shrink_to_fit();
    }
    if self.write.capacity() > self.write.len() {
      self.write.shrink_to_fit();
    }
  }

  // ------------------------------------------------------------------------------------
  // After the handshake: key updates and connection ids (RFC 9147 sections 8 and 9).
  // ------------------------------------------------------------------------------------

  /// How many post-handshake messages of this side wait for their acknowledgement.
  pub(crate) fn unacknowledged_post_handshake_messages(&self) -> usize {
    self.post_handshake_flights().len()
  }

  pub(crate) fn key_update_outstanding(&self) -> bool {
    self
      .post_handshake_flights()
      .iter()
      .any(|flight| flight.kind == FlightKind::KeyUpdate)
  }

  pub(crate) fn send_post_handshake(
    &mut self,
    kind: FlightKind,
    handshake_type: u8,
    body: Vec<u8>,
  ) -> Result<()> {
    let mut flight = Flight::new(kind);
    flight.push(self.next_send_seq, self.send_epoch(), handshake_type, body);
    self.next_send_seq = self.next_send_seq.wrapping_add(1);
    self.transmit(&mut flight)?;
    self.cold_mut().post_handshake.push(flight);
    Ok(())
  }

  /// Sends `messages` as one post-handshake flight: in order, and acknowledged together.
  pub(crate) fn send_post_handshake_messages(
    &mut self,
    kind: FlightKind,
    messages: Vec<(u8, Vec<u8>)>,
  ) -> Result<()> {
    let mut flight = Flight::new(kind);
    let epoch = self.send_epoch();
    for (handshake_type, body) in messages {
      flight.push(self.next_send_seq, epoch, handshake_type, body);
      self.next_send_seq = self.next_send_seq.wrapping_add(1);
    }
    self.transmit(&mut flight)?;
    self.cold_mut().post_handshake.push(flight);
    Ok(())
  }

  /// Sends a KeyUpdate: this side moves to new sending keys once the peer acknowledges
  /// it. `request_update` asks the peer to update its own as well.
  ///
  /// # Errors
  ///
  /// Before the handshake is complete, while an earlier KeyUpdate is unacknowledged (RFC
  /// 9147 section 8), and when the epoch would pass 2^48-1.
  pub(crate) fn send_key_update(&mut self, request_update: bool) -> Result<()> {
    if !self.established || self.closed {
      return Err(Error::ErrConnClosed);
    }
    if self.key_update_outstanding() {
      return Err(Error::Other(
        "a KeyUpdate is waiting for its acknowledgement".to_owned(),
      ));
    }
    if self.send_epoch() >= MAX_SEND_EPOCH {
      return Err(Error::ErrSequenceNumberOverflow);
    }
    // RFC 9846 section 4.7.3: no second update_requested before the peer's KeyUpdate;
    // this side's keys are updated all the same.
    let request_update = request_update && !self.awaiting_peer_key_update;
    self.send_post_handshake(
      FlightKind::KeyUpdate,
      KEY_UPDATE,
      key_update(request_update),
    )?;
    if request_update {
      self.awaiting_peer_key_update = true;
    }
    Ok(())
  }

  /// The peer acknowledged this side's KeyUpdate: the next sending keys take over.
  fn advance_write_keys(&mut self) -> Result<()> {
    let suite = self.suite()?;
    let current = self
      .local_traffic_secret
      .as_ref()
      .ok_or(Error::ErrCipherSuiteUnset)?;
    let next = KeySchedule::next_application_traffic_secret_for(
      suite,
      super::key_schedule::DTLS13_LABEL_PREFIX,
      self.provider.crypto(),
      current.as_ref(),
    )?;
    let epoch = self.send_epoch() + 1;
    self.install_write_epoch(epoch, next.as_ref())?;
    self.local_traffic_secret = Some(next);
    Ok(())
  }

  /// The peer sent a KeyUpdate: its next records are under its next keys.
  fn advance_read_keys(&mut self) -> Result<()> {
    let suite = self.suite()?;
    let current = self
      .remote_traffic_secret
      .as_ref()
      .ok_or(Error::ErrCipherSuiteUnset)?;
    let next = KeySchedule::next_application_traffic_secret_for(
      suite,
      super::key_schedule::DTLS13_LABEL_PREFIX,
      self.provider.crypto(),
      current.as_ref(),
    )?;
    let epoch = self
      .read
      .iter()
      .map(|read| read.epoch)
      .max()
      .unwrap_or(EPOCH_APPLICATION)
      + 1;
    self.install_read_epoch(epoch, next.as_ref())?;
    self.remote_traffic_secret = Some(next);
    // At most two application read epochs: the one announced and the one before it,
    // kept until a record under the new keys arrives (RFC 9147 section 8). The refusal
    // of a KeyUpdate under old keys (`on_post_handshake_message`) already holds the
    // number there; this is the bound itself, whatever path installs an epoch (F-2). The
    // handshake epoch stays as long as its own deadline keeps it.
    self.read.retain(|read| {
      read.epoch < EPOCH_APPLICATION || read.epoch.saturating_add(1) >= epoch
    });
    Ok(())
  }

  /// How many epochs this side holds read keys for: the fuzz oracle of F-2 (the handshake
  /// epoch, at most two application epochs, and 0-RTT's until the peer's application data).
  #[cfg(any(fuzzing, test))]
  pub(crate) fn read_epoch_count(&self) -> usize {
    self.read.len()
  }

  /// The epochs this side holds read keys for, in the order they were installed.
  #[cfg(test)]
  pub(crate) fn read_epochs_for_test(&self) -> Vec<u64> {
    self.read.iter().map(|read| read.epoch).collect()
  }

  /// Sends a NewConnectionId with `connection_ids` for the peer to use in records to this
  /// side (RFC 9147 section 9). With `immediate` the peer switches to one of them at
  /// once, and this side expects it from then on.
  pub(crate) fn send_new_connection_id(
    &mut self,
    connection_ids: Vec<Vec<u8>>,
    immediate: bool,
  ) -> Result<()> {
    if !self.established || self.closed {
      return Err(Error::ErrConnClosed);
    }
    // RFC 9147 section 9: not without a negotiated, non-empty connection id, and one
    // NewConnectionId at a time.
    let local_cid_len = self.local_connection_id().len();
    if !self.connection_ids_negotiated || local_cid_len == 0 {
      return Err(Error::Other("no connection id was negotiated".to_owned()));
    }
    if self
      .post_handshake_flights()
      .iter()
      .any(|flight| flight.kind == FlightKind::NewConnectionId)
    {
      return Err(Error::Other(
        "a NewConnectionId is waiting for its acknowledgement".to_owned(),
      ));
    }
    // The length of a connection id is not in a record, so every id this side hands out
    // has the length of the first.
    if connection_ids.iter().any(|id| id.len() != local_cid_len) {
      return Err(Error::Other(
        "connection ids of one association have one length".to_owned(),
      ));
    }
    let usage = if immediate { CID_IMMEDIATE } else { CID_SPARE };
    let body = new_connection_id(&connection_ids, usage);
    // Records under the ids handed out so far are still taken: the peer goes on using
    // the old one until this message reaches it.
    let cold = self.cold_mut();
    if cold.accepted_connection_ids.is_empty() {
      cold
        .accepted_connection_ids
        .push_back(cold.local_connection_id.clone());
    }
    for connection_id in &connection_ids {
      cold
        .accepted_connection_ids
        .push_back(connection_id.clone());
      if cold.accepted_connection_ids.len() > 2 * MAX_SPARE_CONNECTION_IDS {
        cold.accepted_connection_ids.pop_front();
      }
    }
    self.send_post_handshake(
      FlightKind::NewConnectionId,
      NEW_CONNECTION_ID,
      body,
    )
  }

  /// Asks the peer for `count` more connection ids (RFC 9147 section 9).
  pub(crate) fn send_request_connection_id(&mut self, count: u8) -> Result<()> {
    if !self.established || self.closed {
      return Err(Error::ErrConnClosed);
    }
    // Not when this side sends an empty connection id, and one request at a time.
    if !self.connection_ids_negotiated || self.remote_connection_id().is_empty()
    {
      return Err(Error::Other("no connection id was negotiated".to_owned()));
    }
    if self.connection_id_request_outstanding {
      return Err(Error::Other(
        "a RequestConnectionId is still unfulfilled".to_owned(),
      ));
    }
    self.connection_id_request_outstanding = true;
    self.send_post_handshake(
      FlightKind::RequestConnectionId,
      REQUEST_CONNECTION_ID,
      request_connection_id(count),
    )
  }

  /// Whether `datagram` starts with a protected record under a connection id of this
  /// association: how an endpoint finds the association of a datagram from an address it
  /// does not know (RFC 9146 section 6).
  pub(crate) fn owns_connection_id(&self, datagram: &[u8]) -> bool {
    let Some(cold) = self.cold.as_deref() else {
      return false;
    };
    let length = cold.local_connection_id.len();
    let Some(connection_id) = datagram.get(1..1 + length) else {
      return false;
    };
    length > 0
      && datagram[0] & 0xf0 == 0x30
      && (connection_id == cold.local_connection_id.as_slice()
        || cold
          .accepted_connection_ids
          .iter()
          .any(|accepted| accepted == connection_id))
  }

  /// Switches to the next spare connection id the peer provided, as an endpoint does when
  /// it sends on a new path (RFC 9147 section 9). `false` when there is none.
  pub(crate) fn use_next_connection_id(&mut self) -> bool {
    let Some(cold) = self.cold.as_deref_mut() else {
      return false;
    };
    match cold.spare_connection_ids.pop_front() {
      Some(connection_id) => {
        cold.remote_connection_id = connection_id;
        true
      }
      None => false,
    }
  }

  /// A handshake message after the handshake (RFC 9147 section 5.8.4).
  pub(crate) fn on_post_handshake_message(
    &mut self,
    handshake_type: u8,
    body: &[u8],
  ) -> std::result::Result<(), Refusal> {
    let unexpected =
      || refuse(alert::UNEXPECTED_MESSAGE, Error::ErrUnhandledContextType);
    // RFC 8446 section 4.6.2: the messages of a client's answer to a CertificateRequest
    // come together, with nothing of another type in between.
    if self
      .cold
      .as_deref()
      .is_some_and(|c| c.client_authentication.is_some())
      && !matches!(handshake_type, CERTIFICATE_VERIFY | FINISHED)
    {
      return Err(unexpected());
    }
    match handshake_type {
      // RFC 8446 section 4.6.2: only to a client that sent post_handshake_auth; to any
      // other it is an unexpected_message (the arm below).
      CERTIFICATE_REQUEST if self.is_client && self.post_handshake_auth => {
        self.on_post_handshake_certificate_request(body)?;
      }
      CERTIFICATE | CERTIFICATE_VERIFY | FINISHED if !self.is_client => {
        self.on_post_handshake_authentication(handshake_type, body)?;
      }
      NEW_SESSION_TICKET if self.is_client => {
        // Kept if this client resumes, dropped otherwise; acknowledged either way,
        // so that the server stops sending it.
        self.on_new_session_ticket(body)?;
      }
      KEY_UPDATE => {
        let update_requested = parse_key_update(body)?;
        // RFC 9147 section 8: a sender "MUST NOT send records with the new keys or
        // send a new KeyUpdate until the previous KeyUpdate has been acknowledged",
        // and once it has been it uses the new keys. A KeyUpdate under keys older
        // than the newest this side reads is therefore one the peer sent in breach of
        // that, or anyone's who holds an old key: it is refused rather than given yet
        // another read epoch. Each one used to install fresh keys, a replay window and
        // a copy of the traffic secret, without bound (security review F-2).
        if self.read.iter().any(|read| read.epoch > self.message_epoch) {
          return Err(refuse(
            alert::UNEXPECTED_MESSAGE,
            Error::Other(
              "a KeyUpdate under old keys after a KeyUpdate announced new ones"
                .to_owned(),
            ),
          ));
        }
        self.awaiting_peer_key_update = false;
        self
          .advance_read_keys()
          .map_err(|err| refuse(alert::INTERNAL_ERROR, err))?;
        if update_requested {
          // RFC 9147 section 8: answered with a KeyUpdate of our own, unless one
          // is on its way already or the epoch has no room.
          if self.key_update_outstanding() {
            self.key_update_requested_by_peer = false;
          } else if self.send_epoch() < MAX_SEND_EPOCH {
            let _ = self.send_key_update(false);
          }
        }
      }
      NEW_CONNECTION_ID => {
        // RFC 9147 section 9: only when connection ids were negotiated and the
        // peer is not being sent an empty one.
        if !self.connection_ids_negotiated
          || self.remote_connection_id().is_empty()
        {
          return Err(unexpected());
        }
        let (connection_ids, usage) = parse_new_connection_id(body)?;
        self.connection_id_request_outstanding = false;
        let mut connection_ids: VecDeque<Vec<u8>> = connection_ids.into();
        let cold = self.cold_mut();
        if usage == CID_IMMEDIATE {
          // One of the new ones is used for every record from now on.
          match connection_ids.pop_front() {
            Some(connection_id) => cold.remote_connection_id = connection_id,
            None => {
              return Err(refuse(
                alert::ILLEGAL_PARAMETER,
                Error::Other(
                  "cid_immediate without a connection id".to_owned(),
                ),
              ));
            }
          }
        }
        // Spare ones are used in the order given; more than are wanted are dropped.
        for connection_id in connection_ids {
          if cold.spare_connection_ids.len() < MAX_SPARE_CONNECTION_IDS {
            cold.spare_connection_ids.push_back(connection_id);
          }
        }
      }
      REQUEST_CONNECTION_ID => {
        let local_cid_len = self.local_connection_id().len();
        if !self.connection_ids_negotiated || local_cid_len == 0 {
          return Err(unexpected());
        }
        let count = parse_request_connection_id(body)?;
        // RFC 9147 section 9: an excessive number of requests may be answered with
        // too_many_cids_requested.
        self.connection_id_requests_received += 1;
        if self.connection_id_requests_received > MAX_CONNECTION_ID_REQUESTS {
          return Err(refuse(
            alert::TOO_MANY_CIDS_REQUESTED,
            Error::Other("too many RequestConnectionId messages".to_owned()),
          ));
        }
        // As many as asked for, up to what this side cares to track; none when a
        // NewConnectionId of ours is still unacknowledged.
        let count = usize::from(count).min(MAX_SPARE_CONNECTION_IDS);
        let mut connection_ids = vec![];
        for _ in 0..count {
          let mut connection_id = vec![0u8; local_cid_len];
          self
            .provider
            .random()
            .fill(&mut connection_id)
            .map_err(|err| {
              refuse(alert::INTERNAL_ERROR, Error::Crypto(err.to_string()))
            })?;
          connection_ids.push(connection_id);
        }
        let _ = self.send_new_connection_id(connection_ids, false);
      }
      // RFC 8446 section 4.6.2: post-handshake authentication was not offered, so a
      // CertificateRequest now is an unexpected_message; so is anything else.
      _ => return Err(unexpected()),
    }
    self.ack_now = true;
    Ok(())
  }
}
