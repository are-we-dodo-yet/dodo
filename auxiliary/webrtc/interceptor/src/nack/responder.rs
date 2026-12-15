//! NACK Responder Interceptor - Responds to NACK requests by retransmitting packets.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use sansio::Protocol;
use shared::TransportContext;
use shared::marshal::MarshalSize;

use super::send_buffer::SendBuffer;
use super::stream_supports_nack;
use crate::Attribute;
use crate::AttributedPacket;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::cc::probe::ProbePacket;
use crate::cc::probe::ProbeRequest;
use crate::cc::probe::ProbeUnsent;
use crate::error::Error;
use crate::stream_info::StreamInfo;

/// Builder for the NackResponderInterceptor.
///
/// # Example
///
/// ```
/// use rtci_interceptor::{Slot, Registry, NackResponderBuilder};
///
/// let chain = Registry::new()
///     .with(Slot::NackResponder, NackResponderBuilder::new()
///         .with_size(1024)
///         .build())
///     .build();
/// ```
pub struct NackResponderBuilder {
  /// Size of the send buffer (must be power of 2: 1, 2, 4, ..., 32768).
  size: u16,
  /// How long a sent packet stays available for retransmission.
  max_packet_age: Option<Duration>,
  /// How retransmissions are held to the congestion controller's target.
  rate_limit: RetransmissionRateLimit,
  /// The most of the target the retransmission reserve takes.
  max_reserve_fraction: f64,
  /// A packet written longer ago is not repaired.
  max_repair_age: Option<Duration>,
  /// Repairs waiting that would take this long or more at the target, after it halved, are
  /// given up.
  repair_backlog_bound: Option<Duration>,
  /// Whether probe clusters are filled with padding-only packets.
  probe_padding: bool,
}

impl Default for NackResponderBuilder {
  fn default() -> Self {
    Self {
      size: 1024,
      max_packet_age: None,
      rate_limit: RetransmissionRateLimit::default(),
      max_reserve_fraction: MAX_RETRANSMISSION_RESERVE,
      max_repair_age: Some(MAX_REPAIR_AGE),
      repair_backlog_bound: Some(REPAIR_BACKLOG_BOUND),
      probe_padding: true,
    }
  }
}

/// How the NACK responder holds its retransmissions to the congestion controller's target
/// (RFC 4588 section 7), read from [`Attribute::TargetBitrateChanged`] as it passes on the read
/// leg. Until a target has passed, and in a chain without a congestion controller, nothing is
/// held back.
///
/// The rate is counted over the last [`RETRANSMISSION_RATE_WINDOW`]. A NACKed packet that
/// does not fit now waits, oldest request first, and leaves when the window has room for it
/// ([`poll_timeout`](sansio::Protocol::poll_timeout) is that instant), for as long as the
/// receiver keeps asking for it ([`PENDING_REQUEST_LIFETIME`]). Section 7 lets the sender
/// "selectively retransmit only the packets that it deems important and ignore NACK messages
/// for other packets in order to limit the bitrate": a packet still asked for is the one
/// deemed important, one the receiver stopped asking for is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RetransmissionRateLimit {
  /// RFC 4588 section 7, both halves: "the acceptable packet rate and bitrate include both
  /// the original and retransmitted data", and "the sender SHOULD NOT send retransmission
  /// packets without reducing the packet rate and bitrate of the original stream (for
  /// example, by encoding the data at a lower rate)".
  ///
  /// Retransmissions take what the original packets of every local stream leave of the
  /// target. While retransmissions wait or were sent within the window, the target reported
  /// for the original media is the congestion controller's less a **retransmission
  /// reserve**: on the read leg [`Attribute::TargetBitrateChanged`] is lowered by it on its
  /// way to the application, and [`RetransmissionReserve`] rides down the write leg to the
  /// congestion controller, whose handle (`GccHandle::target_bitrate_bps`,
  /// `CongestionControlHandle::target_bitrate`) reports the lowered target and keeps the
  /// estimate itself readable (`estimate_bps`, `estimate_bitrate`). An encoder that follows
  /// the target leaves the reserve free, so the repairs have room.
  ///
  /// The reserve is what the waiting requests need to leave within about one round trip
  /// (their octets over the round-trip time the RTCP session measured, at most
  /// [`RETRANSMISSION_RATE_WINDOW`]), or the retransmission rate of the window when that is
  /// more, and never more than [`MAX_RETRANSMISSION_RESERVE`] of the target
  /// ([`NackResponderBuilder::with_max_reserve_fraction`]). It is released as the requests
  /// are served and the retransmissions leave the window: with nothing waiting and nothing
  /// retransmitted within the last window it is zero.
  ///
  /// **At the congestion controller's floor.** The controller's minimum bit rate is this
  /// engine's setting, not the RFC's, and the controller announces it with its target
  /// ([`MinimumTarget`]). The original media is never told less than that minimum (the least
  /// the application set its media to need). When lowering the original media by the reserve
  /// would take it under that floor (target − reserve < minimum), it cannot make the room:
  /// an encoder at its own minimum already fills the floor (in the capacity-cap test, 30
  /// kbit/s of video and 80 kbit/s of audio against a 100 kbit/s target), and the rule above
  /// would leave the repairs nothing for as long as the estimate stays near the floor. There
  /// the retransmissions of packets still asked for take the window's room first: they may
  /// send up to the target within the window, whatever the original packets took, and the
  /// original media is told the target less the reserve. Section 7 lets the sender
  /// "selectively retransmit only the packets that it deems important"; a packet still asked
  /// for is the one deemed important. An application at its minimum adds its own excess
  /// over the floor; the retransmissions never go over the target.
  ///
  /// What holds the sum on the wire when the application ignores the lowered target: with
  /// a pacer in the chain (the default interceptor set) the pacer sends at the controller's
  /// target, retransmissions and media alike; without one (a chain of NACK, TWCC and GCC
  /// alone) it is this rule: above the floor the retransmissions take only what the
  /// original packets leave, so the engine never adds to an application's excess; near the
  /// floor (target under the minimum plus the reserve, at most twice the minimum with the
  /// default reserve) they take at most the target.
  #[default]
  WithinTarget,
  /// A rate limiter on the retransmissions alone, its maximum the target (the form of
  /// libwebrtc's `RtpSender` when it is given a `retransmission_rate_limiter`,
  /// `modules/rtp_rtcp/source/rtp_sender.cc`): the retransmissions stay under the target
  /// whatever the original packets take, and the target reported for the original media is
  /// not lowered, so the sum may reach twice the target. A setting in no behaviour profile:
  /// libwebrtc gives its video senders no such limiter (`call/rtp_video_sender.cc:292-354`
  /// at a222406d; `rtp_rtcp_interface.h:92` defaults it to null) and lowers the encoder
  /// target by the protection share instead. Measured in
  /// `tests/capacity_cap_video_rtc2rtc.rs` against the default: longest freeze 0.84 to
  /// 1.29 s against 0.83 to 1.24 s, 17 to 27 retransmissions dropped at the capped link
  /// against 14 to 17.
  UpToTarget,
  /// No limit beyond the per-stream budget (one retransmission per original packet sent): the
  /// fork's behaviour before. Retransmissions are then not congestion controlled.
  Unlimited,
}

/// The window [`RetransmissionRateLimit`] measures the rates over (libwebrtc's
/// `kRetransmitWindowSizeMs`).
pub const RETRANSMISSION_RATE_WINDOW: Duration = Duration::from_secs(1);

/// The most of the congestion controller's target the retransmission reserve of
/// [`RetransmissionRateLimit::WithinTarget`] takes, by default: half.
pub const MAX_RETRANSMISSION_RESERVE: f64 = 0.5;

/// A request that waits for room is dropped when the receiver has not asked for the packet
/// again within this long, or within two round trips when that is longer: a receiver asks
/// again every round trip while the packet is missing, so one that stopped asking has the
/// packet or no longer wants it.
pub const PENDING_REQUEST_LIFETIME: Duration = Duration::from_secs(1);

/// The shortest round trip the reserve spreads the waiting requests over.
const MIN_RESERVE_HORIZON: Duration = Duration::from_millis(10);

/// The retransmission reserve of [`RetransmissionRateLimit::WithinTarget`], in bits per
/// second: the part of the congestion controller's target kept for retransmissions, which the
/// target reported for the original media leaves out.
///
/// The NACK responder sends it down the write leg (on a packet of its own, an empty RTCP
/// carrier, when it changes), so a congestion controller wire-ward of it reports the lowered
/// target through its handle. Read with [`AttributedPacket::custom`](crate::AttributedPacket::custom).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetransmissionReserve {
  /// The reserve, bits per second.
  pub bits_per_second: f64,
}

/// Rides with [`Attribute::TargetBitrateChanged`]: the congestion controller's minimum bit
/// rate, the floor its target never goes under. Where lowering the original media by the
/// retransmission reserve would take it under this floor the NACK responder lets the
/// retransmissions take the window's room first ([`RetransmissionRateLimit::WithinTarget`]).
/// Read with [`AttributedPacket::custom`](crate::AttributedPacket::custom).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimumTarget {
  /// The minimum, bits per second.
  pub bits_per_second: f64,
}

/// The target for the original media: the controller's `target` less the `reserve`, never
/// under the controller's `minimum` (the least the application set its media to need; near it
/// the retransmissions take the room first instead, see [`RetransmissionRateLimit::WithinTarget`]).
fn media_target(target: f64, reserve: f64, minimum: f64) -> f64 {
  (target - reserve).max(minimum.min(target)).max(0.0)
}

/// How much the reported reserve may move before a new one is announced: 5 % of the target,
/// at least 5 kbit/s, and any change to or from zero.
fn reserve_moved(announced: f64, reserve: f64, target_bps: f64) -> bool {
  (announced == 0.0) != (reserve == 0.0)
    || (reserve - announced).abs() >= (0.05 * target_bps).max(5_000.0)
}

/// Octets sent within the last [`RETRANSMISSION_RATE_WINDOW`].
#[derive(Default)]
struct RateWindow {
  sent: VecDeque<(Instant, usize)>,
  octets: usize,
}

/// The instant at which the entries of `windows` leaving [`RETRANSMISSION_RATE_WINDOW`] have
/// freed `deficit` octets, oldest first; `None` if all of them together free less.
fn freed_at(windows: &[&RateWindow], deficit: usize) -> Option<Instant> {
  let mut cursors = vec![0usize; windows.len()];
  let mut freed = 0usize;
  loop {
    let (index, &(at, octets)) = windows
      .iter()
      .zip(&cursors)
      .enumerate()
      .filter_map(|(index, (window, &cursor))| {
        window.sent.get(cursor).map(|e| (index, e))
      })
      .min_by_key(|(_, (at, _))| *at)?;
    cursors[index] += 1;
    freed += octets;
    if freed >= deficit {
      return Some(at + RETRANSMISSION_RATE_WINDOW);
    }
  }
}

/// A NACKed packet waiting for room in the rate limit.
struct PendingRetransmission {
  ssrc: u32,
  sequence_number: u16,
  /// The packet asked for: its serial in the stream. The request is for that packet, not
  /// for whichever has the sequence number when there is room.
  packet: u64,
  /// The size its retransmission has on the wire.
  octets: usize,
}

impl RateWindow {
  fn expire(&mut self, now: Instant) {
    let Some(cutoff) = now.checked_sub(RETRANSMISSION_RATE_WINDOW) else {
      return;
    };
    while let Some(&(at, octets)) = self.sent.front() {
      if at > cutoff {
        break;
      }
      self.sent.pop_front();
      self.octets -= octets;
    }
  }

  fn add(&mut self, now: Instant, octets: usize) {
    self.sent.push_back((now, octets));
    self.octets += octets;
  }

  /// Takes back `octets` added at `at`, if the entry is still in the window.
  fn forget(&mut self, at: Instant, octets: usize) {
    if let Some(entry) = self
      .sent
      .iter_mut()
      .rev()
      .find(|(sent, size)| *sent == at && *size == octets)
    {
      entry.1 = 0;
      self.octets -= octets;
    }
  }
}

impl NackResponderBuilder {
  /// Create a new builder with default settings.
  pub fn new() -> Self {
    Self::default()
  }

  /// Set the size of the send buffer.
  ///
  /// Size must be a power of 2 between 1 and 32768 (inclusive).
  /// Larger buffers can retransmit older packets but use more memory.
  pub fn with_size(mut self, size: u16) -> Self {
    self.size = size;
    self
  }

  /// Set how long a sent packet is kept for retransmission: the `rtx-time` of RFC 4588
  /// 8.1, when one is signalled. A NACK for a packet sent longer ago is not answered.
  ///
  /// Default: `None`, a packet is available for as long as the buffer holds it.
  pub fn with_max_packet_age(
    mut self,
    max_packet_age: Option<Duration>,
  ) -> Self {
    self.max_packet_age = max_packet_age;
    self
  }

  /// Set how retransmissions are held to the congestion controller's target (RFC 4588
  /// section 7). Default: [`RetransmissionRateLimit::WithinTarget`], the RFC's form;
  /// [`RetransmissionRateLimit::UpToTarget`] is the limiter libwebrtc's `RtpSender` has
  /// when it is given one.
  pub fn with_rate_limit(
    mut self,
    rate_limit: RetransmissionRateLimit,
  ) -> Self {
    self.rate_limit = rate_limit;
    self
  }

  /// Set the most of the congestion controller's target the retransmission reserve of
  /// [`RetransmissionRateLimit::WithinTarget`] takes, from 0 (no reserve: the target is
  /// never lowered) to 1. Default: [`MAX_RETRANSMISSION_RESERVE`].
  pub fn with_max_reserve_fraction(mut self, fraction: f64) -> Self {
    self.max_reserve_fraction = if fraction.is_finite() {
      fraction.clamp(0.0, 1.0)
    } else {
      MAX_RETRANSMISSION_RESERVE
    };
    self
  }

  /// Set how old a packet may be and still be repaired: a NACK for a packet written to the
  /// responder longer ago is declined (RFC 8834 section 6.1: "the likelihood of them
  /// arriving in time to be useful need\[s\] to be considered before RTP retransmission is
  /// used"; RFC 4588 section 7: the sender "MAY selectively retransmit only the packets that
  /// it deems important and ignore NACK messages for other packets").
  ///
  /// A receiver that still asks for a video packet that old is waiting for a picture
  /// nobody can use, so the first such request **gives the stream up**: everything sent on
  /// it so far is forgotten (its buffer, the requests waiting), the retransmission reserve
  /// they held is released at once, and the application is asked for a key frame (a Picture
  /// Loss Indication with sender SSRC 0, `RTCPeerConnectionEvent::OnKeyFrameRequest`, as at
  /// the pacer's flush). What is written afterwards is buffered and repaired as ever. An
  /// audio packet that old is not retransmitted and nothing else happens.
  ///
  /// Default: [`MAX_REPAIR_AGE`]. `None`: a packet is repaired for as long as the buffer
  /// holds it. This is the sender's own judgement and is not announced.
  ///
  /// **An `rtx-time` takes its place.** RFC 4588 section 8.1: `rtx-time` is "the maximum
  /// time a sender will keep an original RTP packet in its buffers available for
  /// retransmission". Where one is in force for a stream (announced in the session
  /// description or set by the application for its retransmission format,
  /// [`NackControl::LocalRtxTime`](super::NackControl::LocalRtxTime), or configured with
  /// [`with_max_packet_age`](Self::with_max_packet_age)), that is how old a packet of the
  /// stream may be and still be repaired, whether shorter or longer than this setting, and
  /// this setting does nothing for the stream: a packet older than the `rtx-time` is not
  /// retransmitted and nothing else happens (the stream is not given up, no key frame is
  /// asked for: the receiver was told the time and "should take into account the signalled
  /// sender retransmission buffer length", section 8.8).
  ///
  /// The `rtx-time` is that of the packet's own retransmission format (RFC 4588 section 8.6:
  /// a parameter of each RTX payload type, which `apt` ties to one original payload type):
  /// a RED packet's is the one announced for the RTX of `red`, a plain packet's the one of
  /// its codec's RTX. That one value decides all three for the packet: the cut at the time,
  /// this setting where there is no time, and whether the packet's age gives the stream up.
  /// A packet that is never sent again (a FEC packet in RED on a stream without RTX, a
  /// payload type without an RTX format on a stream that has RTX) gives nothing up by its
  /// age: the receiver is not waiting for a picture because of it.
  pub fn with_max_repair_age(
    mut self,
    max_repair_age: Option<Duration>,
  ) -> Self {
    self.max_repair_age = max_repair_age;
    self
  }

  /// Set the backlog of repairs past which they are given up when the path's capacity has
  /// collapsed: the requests waiting would take this long or more to leave at the congestion
  /// controller's whole target, and the target is at most half of the highest in force
  /// within the last two seconds. Every video stream with a request waiting is then given
  /// up as [`with_max_repair_age`](Self::with_max_repair_age) describes (forgotten, the
  /// reserve released, a key frame asked for). The targets from before a give-up no longer
  /// count: the next one needs the target to halve again. RFC 4588 section 7: "If
  /// congestion is not kept under control, then retransmission SHOULD NOT be used": such a
  /// backlog is repaired at a rate the path drops again, for seconds, while the original
  /// media is held at the reserve's floor.
  ///
  /// A backlog at a steady target (ordinary loss, however heavy) is never given up: it
  /// is repaired within the target. Audio requests count toward the backlog and are never
  /// given up. Without a congestion controller's target there is no such rule. An
  /// `rtx-time` does not change it: the time is the most a packet is kept, and a collapse
  /// ends the repairs of what was sent before it as the pacer's flush does.
  ///
  /// Default: [`REPAIR_BACKLOG_BOUND`]. `None`: every request is served in order.
  pub fn with_repair_backlog_bound(mut self, bound: Option<Duration>) -> Self {
    self.repair_backlog_bound = bound;
    self
  }

  /// Whether a probe cluster ([`ProbeRequest`]) that the pacer's media and the FEC encoder
  /// leave unfilled is filled with padding-only packets on the RTX stream.
  ///
  /// `true` by default, as libwebrtc (`modules/rtp_rtcp/source/rtp_sender.cc`,
  /// `RTPSender::GeneratePadding`, lines 451-456 @ a222406d: what its RTX payload padding
  /// leaves is sent as padding-only packets). `false` is RFC 7714 section 7.2's form: "It
  /// is RECOMMENDED that the RTP padding mechanism not be used unless it is necessary to
  /// disguise the length of the underlying Plaintext", and a probe's padding hides no
  /// length. The cluster then carries only the media and FEC repair packets it was filled
  /// with (RFC 8854 section 8: FEC as the probe's additional data); with nothing else to
  /// fill it and no pacer, it is reported to the congestion controller as unsent, as
  /// without RTX.
  pub fn with_probe_padding(mut self, probe_padding: bool) -> Self {
    self.probe_padding = probe_padding;
    self
  }

  /// Build the interceptor.
  pub fn build(self) -> NackResponderInterceptor {
    let mut interceptor = NackResponderInterceptor::new(self.size);
    interceptor.max_packet_age = self.max_packet_age;
    interceptor.rate_limit = self.rate_limit;
    interceptor.max_reserve_fraction = self.max_reserve_fraction;
    interceptor.max_repair_age = self.max_repair_age;
    interceptor.repair_backlog_bound = self.repair_backlog_bound;
    interceptor.probe_padding = self.probe_padding;
    interceptor
  }
}

/// The RID header extension (RFC 8852 3.1).
const RTP_STREAM_ID_URI: &str = "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id";
/// The repaired-RID header extension (RFC 8852 3.2), which an RTX packet carries instead.
const REPAIRED_RTP_STREAM_ID_URI: &str =
  "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id";
/// The MID header extension (RFC 9143 section 15).
const MID_URI: &str = "urn:ietf:params:rtp-hdrext:sdes:mid";

/// The one-byte or two-byte id `info` negotiated for `uri`.
fn extension_id(info: &StreamInfo, uri: &str) -> Option<u8> {
  info
    .rtp_header_extensions
    .iter()
    .find(|extension| extension.uri == uri)
    .and_then(|extension| u8::try_from(extension.id).ok())
}

/// The subtype of a MIME type (`video/rtx` -> `rtx`).
fn subtype(mime_type: &str) -> &str {
  mime_type
    .rsplit_once('/')
    .map_or(mime_type, |(_, subtype)| subtype)
}

/// The `(apt, rtx)` pairs of the retransmission formats of `info`'s m= section: every format
/// whose MIME subtype is `rtx` and whose fmtp names an associated payload type (RFC 4588
/// section 8.1: "apt (associated payload type) ... the value of this parameter is the
/// payload type of the associated original stream").
fn section_rtx_payload_types(info: &StreamInfo) -> Vec<(u8, u8)> {
  info
    .section_mime_types
    .iter()
    .filter(|(_, mime_type)| subtype(mime_type).eq_ignore_ascii_case("rtx"))
    .filter_map(|(rtx, _)| {
      let (_, fmtp) =
        info.section_fmtp_lines.iter().find(|(pt, _)| pt == rtx)?;
      let apt = fmtp
        .split(';')
        .filter_map(|parameter| parameter.trim().strip_prefix("apt="))
        .find_map(|value| value.trim().parse::<u8>().ok())?;
      Some((apt, *rtx))
    })
    .collect()
}

/// The `red` and `ulpfec` payload types of `info`'s m= section, when it has both: FEC is
/// then sent as RED packets of the media stream (RFC 5109 section 14.2).
fn section_fec_in_red(info: &StreamInfo) -> Option<(u8, u8)> {
  let payload_type = |name: &str| {
    info
      .section_mime_types
      .iter()
      .find(|(_, mime_type)| subtype(mime_type).eq_ignore_ascii_case(name))
      .map(|(payload_type, _)| *payload_type)
  };
  Some((payload_type("red")?, payload_type("ulpfec")?))
}

/// How a packet asked for again is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairForm {
  /// As a retransmission packet (RFC 4588 section 4) of this payload type on the stream's
  /// RTX SSRC.
  Rtx(u8),
  /// A FEC packet ([`LocalStream::is_fec`]): a retransmission packet of this payload type
  /// on the stream's RTX SSRC that carries the packet's sequence number and its RED block
  /// header and none of its FEC data. See [`LocalStream::repair_form`].
  RtxWithoutFec(u8),
  /// The stream negotiated no retransmission format: the packet again as it was sent, on
  /// the media SSRC under its sequence number (RFC 4585 section 6.2.1 leaves the form of a
  /// retransmission to the sender).
  Original,
  /// The stream negotiated RFC 8627 FlexFEC and no RTX (section 1.1.7: an answer to an
  /// offer of both keeps FlexFEC alone, its own retransmission in RTX's place): a FlexFEC
  /// retransmission packet (R=1, F=0, section 4.2.2.3) on the repair stream.
  FlexFec,
}

/// Per-stream state for the responder.
struct LocalStream {
  /// Buffer of sent packets for retransmission.
  send_buffer: SendBuffer,
  /// RTX SSRC for RFC4588 retransmission (if configured).
  ssrc_rtx: Option<u32>,
  /// RTX payload type for RFC4588 retransmission (if configured).
  payload_type_rtx: Option<u8>,
  /// The payload type the stream was bound with: the one `payload_type_rtx` repairs.
  payload_type: u8,
  /// The retransmission payload type of each payload type of the stream's m= section that
  /// has one: `(apt, rtx)` for every `rtx` format the binder listed
  /// ([`StreamInfo::section_mime_types`], [`StreamInfo::section_fmtp_lines`]). Empty when
  /// the binder did not list the section's formats: `payload_type_rtx` then stands for
  /// every packet. See [`LocalStream::repair_form`].
  rtx_payload_types: Vec<(u8, u8)>,
  /// The section's `red` and `ulpfec` payload types, when FEC is sent in RED packets of
  /// this stream. See [`LocalStream::is_fec`].
  fec_in_red: Option<(u8, u8)>,
  /// Sequence number counter for RTX packets.
  rtx_sequence_number: u16,
  /// The sequence number of the packet sent last, and when.
  last_sent: Option<(u16, Instant)>,
  /// When each sequence number was last retransmitted, so a repeated NACK within
  /// [`MIN_RETRANSMIT_INTERVAL`] does not resend it again.
  last_retransmit: BTreeMap<u16, Instant>,
  /// The RID extension id, if negotiated.
  rid_extension_id: Option<u8>,
  /// The repaired-RID extension id, if negotiated.
  repaired_rid_extension_id: Option<u8>,
  /// The MID extension id, if negotiated.
  mid_extension_id: Option<u8>,
  /// The MID and RID elements (id, value) of the newest packet written that carried them.
  /// The sender stops putting them on its packets once the receiver has reported on the
  /// stream (RFC 7941 section 4.2.3), but its RTX stream is a new SSRC to the receiver
  /// (section 4.2.4.1): each RTX packet carries them (the RID as the repaired RID), also
  /// when the packet it repairs went without them.
  identifiers: Vec<(u8, bytes::Bytes)>,
  /// Retransmissions this stream may still send: one more for each original packet sent, up
  /// to the send buffer's size, and one less per retransmission. A NACK naming the whole buffer
  /// may be answered once in full, but repeated NACKs cannot make the stream retransmit faster
  /// than it sends, so the peer cannot turn its NACKs into a multiple of our send rate.
  retransmit_budget: usize,
  /// The budget's ceiling: the send buffer's size.
  retransmit_budget_max: usize,
  /// Compact, lazily grown ring storing each buffered packet's send time, monotonic serial,
  /// and repair form, indexed by `seq & mask`.
  sent_at: SentLog,
  /// How many packets of the stream were written: each packet's serial, its place in the
  /// order written, which no later packet of the stream has again whatever its 16-bit
  /// sequence number (the extended sequence number, without trusting the application's
  /// numbering to be continuous).
  written: u64,
  /// What is remembered of the latest retransmission of a packet, by its sequence number.
  /// Each entry names its packet by the serial, so the packet that has the 16-bit number a
  /// cycle later does not inherit it, and each ends by the clock (see [`RepairState`]).
  /// Never more entries than the send buffer has places.
  repairs: Repairs,
  /// The sequence number each recent RTX packet of this stream was given → the packet it
  /// repairs and when the retransmission was made, oldest first in `repairs_order`: how
  /// RFC 8888 feedback, which reports the RTX stream under its own sequence numbers, names
  /// a retransmission.
  repairs_by_rtx: BTreeMap<u16, (u16, Instant)>,
  repairs_order: VecDeque<(u16, Instant)>,
  /// Whether the stream is video (not audio): a key frame can be asked for it.
  video: bool,
  /// The RFC 8627 FlexFEC repair stream (SSRC, payload type) when the stream negotiated
  /// FlexFEC and no RTX: its retransmissions go there in FlexFEC's retransmission form.
  flexfec: Option<(u32, u8)>,
  /// The newest packet the buffer held when it was last emptied (a give-up, the pacer's
  /// flush): the header of a probe's padding until the next packet is written.
  probe_template: Option<rtp::Packet>,
}

/// What is remembered of the retransmissions of one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Repair {
  /// The packet: its serial in the stream.
  packet: u64,
  /// When the first retransmission of the packet that is still remembered was made: a
  /// report on a retransmission made before it is about an earlier packet of the same
  /// 16-bit number.
  first_made: Instant,
  /// When the latest retransmission was made.
  made: Instant,
  state: RepairState,
}

/// Where the latest retransmission of a packet is, as far as the sender knows. Every state
/// ends by the engine's clock (the instant of the request, write, notice or timeout at hand),
/// whether or not another report ever comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairState {
  /// Waiting in the pacer since it was made, for [`IN_PACER_LIFETIME`] at most. The pacer
  /// holds one retransmission per (SSRC, 16-bit sequence number), so this one state holds
  /// for whatever packet has the number: nothing is made for it meanwhile.
  InPacer,
  /// Left toward the wire at `left`, no report yet: a request is held until two round trips
  /// and [`REPAIR_REPORT_MARGIN`] after.
  Unreported { left: Instant },
  /// Left at `left`, and the wait for its report ran out: requests are answered. A report
  /// still counts until [`RETRANSMISSION_REPORT_HORIZON`](crate::RETRANSMISSION_REPORT_HORIZON)
  /// after it left.
  Overdue { left: Instant },
  /// Reported received at `reported`: requests are declined for [`DELIVERED_MEMORY`].
  Delivered { reported: Instant },
}

/// Compact 24-byte metadata entry for one sent RTP packet (`serial == 0` marks an empty slot).
#[derive(Clone, Copy, Default)]
struct SentSlot {
  /// Monotonic packet serial (`0` = empty).
  serial: u64,
  /// Nanoseconds since [`SentLog::epoch`] when the packet was written.
  sent_ns: u64,
  /// Original 16-bit RTP sequence number.
  seq: u16,
  /// Encoded `Option<RepairForm>` tag (`0`=None, `1`=Rtx, `2`=RtxWithoutFec, `3`=Original, `4`=FlexFec).
  repair_tag: u8,
  /// RTX payload type when `repair_tag` is `1` or `2`.
  repair_pt: u8,
}

impl SentSlot {
  fn encode_form(form: Option<RepairForm>) -> (u8, u8) {
    match form {
      None => (0, 0),
      Some(RepairForm::Rtx(pt)) => (1, pt),
      Some(RepairForm::RtxWithoutFec(pt)) => (2, pt),
      Some(RepairForm::Original) => (3, 0),
      Some(RepairForm::FlexFec) => (4, 0),
    }
  }

  fn repair_form(self) -> Option<RepairForm> {
    match self.repair_tag {
      1 => Some(RepairForm::Rtx(self.repair_pt)),
      2 => Some(RepairForm::RtxWithoutFec(self.repair_pt)),
      3 => Some(RepairForm::Original),
      4 => Some(RepairForm::FlexFec),
      _ => None,
    }
  }
}

/// Lazily allocated power-of-two ring of [`SentSlot`] metadata, up to `max_size`.
struct SentLog {
  slots: Vec<SentSlot>,
  max_size: usize,
  mask: usize,
  epoch: Option<Instant>,
  highest_added: u16,
  started: bool,
}

impl SentLog {
  const INITIAL_SIZE: usize = 16;

  fn new(max_size: u16) -> Self {
    Self {
      slots: Vec::new(),
      max_size: usize::from(max_size).max(1),
      mask: 0,
      epoch: None,
      highest_added: 0,
      started: false,
    }
  }

  fn max_size(&self) -> usize {
    self.max_size
  }

  #[cold]
  #[inline(never)]
  fn grow(&mut self) {
    let new_size = (self.slots.len() << 1).min(self.max_size);
    let new_mask = new_size - 1;
    let mut new_slots = vec![SentSlot::default(); new_size];
    for slot in &self.slots {
      if slot.serial != 0 {
        new_slots[usize::from(slot.seq) & new_mask] = *slot;
      }
    }
    self.slots = new_slots;
    self.mask = new_mask;
  }

  fn insert(
    &mut self,
    seq: u16,
    now: Instant,
    serial: u64,
    repair_form: Option<RepairForm>,
  ) -> Option<(u16, u64)> {
    if self.slots.is_empty() {
      let initial = self.max_size.min(Self::INITIAL_SIZE);
      self.slots = vec![SentSlot::default(); initial];
      self.mask = initial - 1;
    }
    if !self.started {
      self.highest_added = seq;
      self.started = true;
    } else {
      let diff = seq.wrapping_sub(self.highest_added);
      if diff > 0 && diff < (1u16 << 15) {
        self.highest_added = seq;
      }
    }
    while self.slots.len() < self.max_size {
      let existing = self.slots[usize::from(seq) & self.mask];
      if existing.serial != 0 && existing.seq != seq {
        self.grow();
      } else {
        break;
      }
    }
    let epoch = *self.epoch.get_or_insert(now);
    let sent_ns = now
      .saturating_duration_since(epoch)
      .as_nanos()
      .min(u128::from(u64::MAX)) as u64;
    let (repair_tag, repair_pt) = SentSlot::encode_form(repair_form);
    let idx = usize::from(seq) & self.mask;
    let prev = self.slots[idx];
    self.slots[idx] = SentSlot {
      serial,
      sent_ns,
      seq,
      repair_tag,
      repair_pt,
    };
    (prev.serial != 0).then_some((prev.seq, prev.serial))
  }

  #[inline]
  fn get(&self, seq: u16) -> Option<SentSlot> {
    if self.slots.is_empty() {
      return None;
    }
    let slot = self.slots[usize::from(seq) & self.mask];
    (slot.serial != 0 && slot.seq == seq).then_some(slot)
  }

  #[inline]
  fn serial(&self, seq: u16) -> Option<u64> {
    self.get(seq).map(|slot| slot.serial)
  }

  #[inline]
  fn age(&self, seq: u16, now: Instant) -> Option<Duration> {
    let slot = self.get(seq)?;
    let sent = self.epoch? + Duration::from_nanos(slot.sent_ns);
    Some(now.saturating_duration_since(sent))
  }

  /// Repair form of `seq` if it is still within the `max_size` window of `highest_added`.
  #[inline]
  fn repair_form_in_window(&self, seq: u16) -> Option<RepairForm> {
    if !self.started {
      return None;
    }
    let diff = self.highest_added.wrapping_sub(seq);
    if diff >= (1u16 << 15) || usize::from(diff) >= self.max_size {
      return None;
    }
    self.get(seq)?.repair_form()
  }

  fn remove(&mut self, seq: u16) -> Option<Instant> {
    if self.slots.is_empty() {
      return None;
    }
    let idx = usize::from(seq) & self.mask;
    let slot = self.slots[idx];
    if slot.serial != 0 && slot.seq == seq {
      self.slots[idx] = SentSlot::default();
      return Some(self.epoch? + Duration::from_nanos(slot.sent_ns));
    }
    None
  }

  fn clear(&mut self) {
    self.slots.clear();
    self.slots.shrink_to_fit();
    self.mask = 0;
    self.epoch = None;
    self.highest_added = 0;
    self.started = false;
  }
}

/// The packet the send buffer holds under `seq` (its serial), if any.
fn held_packet(sent_at: &SentLog, seq: u16) -> Option<u64> {
  sent_at.serial(seq)
}

/// What is remembered of the retransmissions of a stream's packets ([`Repair`] by sequence
/// number), kept so that what ends by the clock or with its packet is ended without a pass over
/// every entry.
///
/// An entry ends ([`NackResponderInterceptor::repair_ended`]) either by the clock, at an
/// instant its state counts from plus a duration the same for every entry in that state at a
/// given moment (the made instant plus [`IN_PACER_LIFETIME`], the departure plus the report
/// wait or horizon, the report plus [`DELIVERED_MEMORY`]), or, outside the pacer, when the send
/// buffer's place of its packet is written again. So each state keeps its entries ordered by
/// that instant, and expiry takes them from the front while they are due: an entry is visited
/// when it ends or changes state, not at every request. The entries whose place was written
/// again are noted when it is ([`Repairs::written_over`]) and ended at the next expiry; one
/// still in the pacer stays until its time (the pacer holds one retransmission per number,
/// whatever packet has it) and is noted apart, for [`Repairs::retain_held`]. What expiry leaves
/// is exactly what a pass over every entry left (review perf-1 item H2: that pass cost about
/// 22 us per NACK with a full memory of 1024 entries, and a datagram can carry 75 NACKs).
#[derive(Default)]
struct Repairs {
  entries: BTreeMap<u16, Repair>,
  /// `(made, seq)` of the entries [`RepairState::InPacer`].
  in_pacer: BTreeSet<(Instant, u16)>,
  /// `(left, seq)` of the entries [`RepairState::Unreported`].
  unreported: BTreeSet<(Instant, u16)>,
  /// `(left, seq)` of the entries [`RepairState::Overdue`].
  overdue: BTreeSet<(Instant, u16)>,
  /// `(reported, seq)` of the entries [`RepairState::Delivered`].
  delivered: BTreeSet<(Instant, u16)>,
  /// Entries whose packet's place in the send buffer was written again since the last expiry.
  written_over: Vec<u16>,
  /// Entries in the pacer whose packet's place was written again: no longer of a packet held.
  stale_in_pacer: BTreeSet<u16>,
  /// Entries visited by [`Repairs::expire`]: the work expiry costs, which tests bound.
  expiry_visits: u64,
}

impl Repairs {
  fn len(&self) -> usize {
    self.entries.len()
  }

  fn contains_key(&self, seq: u16) -> bool {
    self.entries.contains_key(&seq)
  }

  fn get(&self, seq: u16) -> Option<&Repair> {
    self.entries.get(&seq)
  }

  /// The queue of entries in `state`, and the instant the entry counts from there.
  fn queue(
    &mut self,
    repair: &Repair,
  ) -> (&mut BTreeSet<(Instant, u16)>, Instant) {
    match repair.state {
      RepairState::InPacer => (&mut self.in_pacer, repair.made),
      RepairState::Unreported { left } => (&mut self.unreported, left),
      RepairState::Overdue { left } => (&mut self.overdue, left),
      RepairState::Delivered { reported } => (&mut self.delivered, reported),
    }
  }

  fn unqueue(&mut self, seq: u16, repair: &Repair) {
    let (queue, at) = self.queue(repair);
    queue.remove(&(at, seq));
  }

  fn enqueue(&mut self, seq: u16, repair: &Repair) {
    let (queue, at) = self.queue(repair);
    queue.insert((at, seq));
  }

  fn insert(&mut self, seq: u16, repair: Repair) {
    if let Some(old) = self.entries.insert(seq, repair) {
      self.unqueue(seq, &old);
    }
    self.stale_in_pacer.remove(&seq);
    self.enqueue(seq, &repair);
  }

  fn remove(&mut self, seq: u16) -> Option<Repair> {
    let repair = self.entries.remove(&seq)?;
    self.unqueue(seq, &repair);
    self.stale_in_pacer.remove(&seq);
    Some(repair)
  }

  fn set_state(&mut self, seq: u16, state: RepairState) {
    let Some(repair) = self.entries.get(&seq).copied() else {
      return;
    };
    self.unqueue(seq, &repair);
    let repair = Repair { state, ..repair };
    self.entries.insert(seq, repair);
    self.enqueue(seq, &repair);
  }

  fn clear(&mut self) {
    let visits = self.expiry_visits;
    *self = Repairs {
      expiry_visits: visits,
      ..Repairs::default()
    };
  }

  /// The send buffer's place of `seq`, which held the packet `serial`, is written again: an
  /// entry of that packet is no longer of a packet held.
  fn written_over(&mut self, seq: u16, serial: u64) {
    if self.entries.is_empty() {
      return;
    }
    if let Some(repair) = self.entries.get(&seq)
      && repair.packet == serial
    {
      self.written_over.push(seq);
      if repair.state == RepairState::InPacer {
        self.stale_in_pacer.insert(seq);
      }
    }
  }

  /// `repair` of `seq` brought up to `now` ([`NackResponderInterceptor::repair_ended`]):
  /// ended (removed, `None`) or kept, in the state it is in now.
  fn bring_up_to_date(
    &mut self,
    seq: u16,
    packet: Option<u64>,
    now: Instant,
    wait: Duration,
  ) -> Option<Repair> {
    let mut repair = *self.entries.get(&seq)?;
    let before = repair.state;
    if NackResponderInterceptor::repair_ended(&mut repair, packet, now, wait) {
      self.remove(seq);
      return None;
    }
    if repair.state != before {
      self.set_state(seq, repair.state);
    }
    Some(repair)
  }

  /// Takes from the front of `queue` the entries due at `now`: counted from `at`, `after`
  /// has passed.
  fn due(
    queue: &mut BTreeSet<(Instant, u16)>,
    now: Instant,
    after: Duration,
  ) -> Vec<u16> {
    let mut due = Vec::new();
    while let Some(&(at, seq)) = queue.first() {
      // `now.saturating_duration_since(at) >= after`, for a positive `after`.
      if at.checked_add(after).is_none_or(|end| now < end) {
        break;
      }
      queue.pop_first();
      due.push(seq);
    }
    due
  }

  /// Ends every entry that ran out by `now` ([`NackResponderInterceptor::repair_ended`] with
  /// the report wait `wait`), and turns the waits for a report that ran out into
  /// [`RepairState::Overdue`]: what a pass over every entry did, visiting only these.
  fn expire(&mut self, sent_at: &SentLog, now: Instant, wait: Duration) {
    // Outside the pacer an entry ends with its packet.
    for seq in std::mem::take(&mut self.written_over) {
      self.expiry_visits += 1;
      if let Some(repair) = self.entries.get(&seq)
        && repair.state != RepairState::InPacer
        && held_packet(sent_at, seq) != Some(repair.packet)
      {
        self.remove(seq);
      }
    }
    let horizon = crate::RETRANSMISSION_REPORT_HORIZON.max(wait);
    let queues = [
      (Self::due(&mut self.in_pacer, now, IN_PACER_LIFETIME), false),
      // The wait for the report is never longer than the horizon: an entry not due here
      // has not ended by the clock either.
      (Self::due(&mut self.unreported, now, wait), true),
      (Self::due(&mut self.overdue, now, horizon), false),
      (Self::due(&mut self.delivered, now, DELIVERED_MEMORY), false),
    ];
    for (due, may_go_on) in queues {
      for seq in due {
        self.expiry_visits += 1;
        // Out of its queue already; back in the right one if it goes on.
        let Some(mut repair) = self.entries.get(&seq).copied() else {
          continue;
        };
        if may_go_on
          && !NackResponderInterceptor::repair_ended(
            &mut repair,
            held_packet(sent_at, seq),
            now,
            wait,
          )
        {
          self.entries.insert(seq, repair);
          self.enqueue(seq, &repair);
        } else {
          self.entries.remove(&seq);
          self.stale_in_pacer.remove(&seq);
        }
      }
    }
  }

  /// Drops every entry whose packet the send buffer no longer holds under its number,
  /// whatever its state.
  fn retain_held(&mut self, sent_at: &SentLog) {
    let candidates: Vec<u16> = std::mem::take(&mut self.written_over)
      .into_iter()
      .chain(self.stale_in_pacer.iter().copied())
      .collect();
    for seq in candidates {
      if let Some(repair) = self.entries.get(&seq)
        && held_packet(sent_at, seq) != Some(repair.packet)
      {
        self.remove(seq);
      }
    }
    self.stale_in_pacer.clear();
  }

  /// Every entry, in no order (tests).
  #[cfg(test)]
  fn iter(&self) -> impl Iterator<Item = (&u16, &Repair)> {
    self.entries.iter()
  }

  /// Whether every entry is in the queue of its state under its instant, and nothing else is.
  #[cfg(test)]
  fn consistent(&self) -> bool {
    let queued = self.in_pacer.len()
      + self.unreported.len()
      + self.overdue.len()
      + self.delivered.len();
    queued == self.entries.len()
      && self.entries.iter().all(|(seq, repair)| {
        let key = |at: Instant| (at, *seq);
        match repair.state {
          RepairState::InPacer => self.in_pacer.contains(&key(repair.made)),
          RepairState::Unreported { left } => {
            self.unreported.contains(&key(left))
          }
          RepairState::Overdue { left } => self.overdue.contains(&key(left)),
          RepairState::Delivered { reported } => {
            self.delivered.contains(&key(reported))
          }
        }
      })
  }
}

impl LocalStream {
  /// Whether `packet` is a FEC packet: a RED packet of the stream whose one block is the
  /// section's `ulpfec` format (RFC 2198 section 3: the last block header is one octet,
  /// F = 0 and the block's payload type; RFC 5109 section 14.2).
  ///
  /// FEC data is not retransmitted: it repairs media that the receiver also asks for by
  /// NACK, and the media's own retransmission is what answers the NACK. libwebrtc does not
  /// keep FEC packets for retransmission at all (modules/rtp_rtcp/source/ulpfec_generator.cc:233
  /// at a222406d, `red_packet->set_allow_retransmission(false)`; rtp_sender_egress.cc:316
  /// puts a packet in the history only `if (options.is_media &&
  /// packet->allow_retransmission())`), so a NACK that names one finds nothing
  /// (rtp_sender.cc:348-351, `ReSendPacket`: "Packet not found or already queued for
  /// retransmission, ignore.") and its receiver asks until the request ages out
  /// (modules/video_coding/nack_requester.cc:34-39: 10 000 sequence numbers, 100 requests).
  /// The sequence number is answered here all the same: see [`Self::repair_form`].
  fn is_fec(&self, packet: &rtp::Packet) -> bool {
    self.fec_in_red.is_some_and(|(red, ulpfec)| {
      packet.header.payload_type == red
        && packet.payload.first() == Some(&ulpfec)
    })
  }

  /// How `packet`, sent on this stream, is sent again; `None` when it is not.
  ///
  /// RFC 4588 section 8.1 ties a retransmission format to ONE original payload type: "apt
  /// (associated payload type) ... the value of this parameter is the payload type of the
  /// associated original stream", and section 8.6: "the retransmission payload type is
  /// mapped to the payload type of the original stream with the apt parameter". A stream
  /// does not always leave under the payload type it was bound with: a FEC encoder
  /// application-ward of this interceptor rewrites video into RED packets (RFC 2198), whose
  /// retransmission format is the one whose `apt` names the `red` payload type
  /// (`a=fmtp:117 apt=116`), not the media format's; a source may switch between the
  /// formats of its section (RFC 7160). A receiver restores the payload type from the
  /// `apt` of the payload type the retransmission arrives under, so a RED packet
  /// retransmitted under the media format's RTX is restored as media with a RED header in
  /// front of it. libwebrtc looks the RTX payload type up by the payload type of the packet
  /// it retransmits and sends nothing when there is none
  /// (modules/rtp_rtcp/source/rtp_sender.cc, `BuildRtxPacket`:
  /// `rtx_payload_type_map_.find(packet.PayloadType())`).
  ///
  /// - A FEC packet ([`Self::is_fec`]) is answered with its sequence number alone
  ///   ([`RepairForm::RtxWithoutFec`]): the retransmission packet of the RED packet cut
  ///   down to its one-octet block header, three octets of payload with the original
  ///   sequence number. A FEC packet in RED has a sequence number of the media stream, and a
  ///   receiver that puts frames together in sequence-number order cannot tell a lost one
  ///   from a lost one-packet frame: it waits for it and then asks for a key frame.
  ///   Restored, the answer is a RED packet whose FEC block is empty, which a receiver
  ///   takes as it takes any FEC packet (present, no media; libwebrtc:
  ///   video/rtp_video_stream_receiver2.cc:1603-1612, a RED packet whose first octet is the
  ///   `ulpfec` payload type is an empty packet to its packet buffer and NACK module). On a
  ///   stream without retransmission a FEC packet is not sent again: the packet as it was
  ///   is all that can leave under its sequence number.
  /// - A stream without retransmission (no RTX SSRC or no RTX payload type): the packet as
  ///   it was.
  /// - Otherwise the RTX format whose `apt` is the packet's payload type, among the
  ///   section's formats and the stream's own pair. A payload type without one is not sent
  ///   again: never as a duplicate on the media SSRC of a stream that negotiated RTX (the
  ///   receiver of such a stream expects its repairs on the RTX stream, and a duplicate is
  ///   one more packet of the media stream's own sequence space on a path that just lost
  ///   packets).
  /// - When the binder listed no `rtx` format for the section, the stream's one RTX payload
  ///   type stands for every packet.
  fn repair_form(&self, packet: &rtp::Packet) -> Option<RepairForm> {
    let fec = self.is_fec(packet);
    let (Some(_), Some(stream_rtx)) = (self.ssrc_rtx, self.payload_type_rtx)
    else {
      if self.flexfec.is_some() {
        return (!fec).then_some(RepairForm::FlexFec);
      }
      return (!fec).then_some(RepairForm::Original);
    };
    let payload_type = packet.header.payload_type;
    let rtx = if self.rtx_payload_types.is_empty() {
      Some(stream_rtx)
    } else {
      self
        .rtx_payload_types
        .iter()
        .find(|(apt, _)| *apt == payload_type)
        .map(|(_, rtx)| *rtx)
        .or_else(|| (payload_type == self.payload_type).then_some(stream_rtx))
    };
    rtx.map(|rtx| {
      if fec {
        RepairForm::RtxWithoutFec(rtx)
      } else {
        RepairForm::Rtx(rtx)
      }
    })
  }

  /// The serial of the packet now held under `sequence_number`.
  fn packet(&self, sequence_number: u16) -> Option<u64> {
    self.sent_at.serial(sequence_number)
  }

  /// Remembers `repair` of the packet under `sequence_number`. The entries stay within the
  /// send buffer's places: when they are all taken, those whose packet the buffer no longer
  /// holds go (there is one, since a packet the buffer holds is being added).
  fn remember_repair(&mut self, sequence_number: u16, repair: Repair) {
    let cap = self.sent_at.max_size();
    if self.repairs.len() >= cap && !self.repairs.contains_key(sequence_number)
    {
      self.repairs.retain_held(&self.sent_at);
    }
    if self.repairs.len() < cap || self.repairs.contains_key(sequence_number) {
      self.repairs.insert(sequence_number, repair);
    }
  }
}

/// The most octets one probe cluster is filled with.
const MAX_PROBE_FILL_OCTETS: usize = crate::cc::probe::PROBE_MAX_OCTETS;

/// The most packets one probe cluster is filled with (64 × 267 B ≈ 17 KiB covers every WAN
/// probe rate up to ~9 Mbit/s in full while preventing 100+ simultaneous peers at high bitrates
/// from flooding the socket layer with 240+ tiny padding packets per cluster).
const MAX_PROBE_FILL_PACKETS: usize = 64;

/// The most probe clusters left to a FEC encoder that are remembered until it says how much of
/// each it filled.
const MAX_FEC_PROBE_PENDING: usize = 8;

/// The padding octets of one probe packet: the most RFC 3550 section 5.1 padding holds (its
/// count is one octet).
pub const PROBE_PADDING_OCTETS: u8 = 255;

/// A sequence number is retransmitted at most once per this interval, however often it is
/// NACKed. Receivers repeat NACKs while the repair is in flight; without this a peer can make
/// us resend the same packets as fast as it can send RTCP (an amplifier).
pub const MIN_RETRANSMIT_INTERVAL: std::time::Duration =
  std::time::Duration::from_millis(20);

/// How long after its retransmission a packet is not retransmitted again however often it is
/// asked for: [`MIN_RETRANSMIT_INTERVAL`]. libwebrtc waits a round trip
/// (`modules/rtp_rtcp/source/rtp_packet_history.cc`, `VerifyRtt`); measured here that loses
/// repairs: when a retransmission is itself lost, the receiver's next request can fall inside
/// that round trip and be ignored, and the one after waits for RFC 4585's early-feedback hold
/// (`tests/vp8_nack_jitter_buffer_rtc2rtc.rs`, seed 4: packet 1272 retransmitted again 1.42 s
/// after the lost copy, after the 2 s jitter buffer had played past it). A request that
/// crossed a repair in flight costs one duplicate instead.
fn resend_interval(round_trip_time: Option<Duration>) -> Duration {
  let _ = round_trip_time;
  MIN_RETRANSMIT_INTERVAL
}

/// How long after a retransmission left the transport-wide feedback on it is waited for, beyond
/// two round trips, before a request for the same packet is answered without it: the receiver's
/// feedback interval (100 ms by default, `TwccReceiverBuilder`).
pub const REPAIR_REPORT_MARGIN: Duration = Duration::from_millis(100);

/// How long a retransmission the feedback reported received is remembered: a request for its
/// packet within this long of the report crossed it and is not answered. The time is the
/// request's own (the engine's clock), so the memory ends whether or not another report
/// comes: a request after it is answered, which is also what bounds a receiver whose feedback
/// reports retransmissions it did not get. It is the memory of one packet (SSRC and extended
/// sequence number): it ends with the packet's place in the send buffer, its `rtx-time` or
/// its repair age, past which no request for it is answered anyway, and the packet that has
/// the same 16-bit number a cycle later starts without it.
///
/// Longer than the default repair age ([`MAX_REPAIR_AGE`]), under which no request for the
/// packet is answered once it is two seconds old whatever is remembered of it. The memory is
/// the bound for the configurations where a packet is repaired longer: an `rtx-time` over two
/// seconds, the repair age off (`PacerBacklog::Keep`, the `Chrome` profile). There a shorter
/// memory would answer a request that crossed its repair behind a deep queue.
pub const DELIVERED_MEMORY: Duration = Duration::from_secs(4);

/// What a request for a packet that was retransmitted before gets
/// ([`RetransmissionsReported`](crate::RetransmissionsReported)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Repeat {
  /// Answered as any request.
  Answer,
  /// Kept waiting until the feedback on the earlier retransmission comes, at most until then.
  Hold(Instant),
  /// Not answered: the earlier retransmission arrived.
  Decline,
}

/// How long a retransmission is taken to wait in the pacer at most: longer than the pacer's
/// queue time bound (2 s by default), past which the pacer drops it and says so. Not tied to
/// the repair age: it bounds a state (a pacer that never reports), and a retransmission made
/// of a packet just under the repair age may wait the pacer's bound after that.
const IN_PACER_LIFETIME: Duration = Duration::from_secs(4);

/// How old a packet may be and still be repaired, by default
/// ([`NackResponderBuilder::with_max_repair_age`]): two seconds, the pacer's queue time bound,
/// past which the pacer itself drops what waits as stale. One second (libwebrtc's shortest
/// packet history) was measured and is too short: behind a path queue of a second a NACK for a
/// packet still wanted arrives later than that.
pub const MAX_REPAIR_AGE: Duration = Duration::from_secs(2);

/// The backlog of repairs given up after the target halved, by default
/// ([`NackResponderBuilder::with_repair_backlog_bound`]): what would take two seconds or more
/// to leave at the target. One second was measured and gives up too early: the key frame asked
/// for goes into a path queue that is still full (200 calls per cell: 8 and 24 with no frame
/// for over 2 s behind queues of 100 ms and 1 s, against none with two seconds).
pub const REPAIR_BACKLOG_BOUND: Duration = Duration::from_secs(2);

/// How far back the highest target counts when a backlog of repairs is judged a collapse
/// (the pacer's queue time bound).
const COLLAPSE_LOOK_BACK: Duration = Duration::from_secs(2);

/// A backlog of repairs is a collapse when the target is at most this share of the highest
/// in force within [`COLLAPSE_LOOK_BACK`] (the pacer's `COLLAPSE_AT`).
const COLLAPSE_AT: f64 = 0.5;

/// The most target changes remembered.
const MAX_TARGETS_KEPT: usize = 256;

/// Most retransmissions queued and not yet taken by `poll_write`. Past it further NACKed
/// packets are not queued until the queue drains.
pub const MAX_QUEUED_RETRANSMISSIONS: usize = 1024;

/// The most retransmission SSRCs whose next sequence number is remembered after their stream
/// was unbound.
const MAX_REMEMBERED_RTX_SSRCS: usize = 1024;

/// Interceptor that responds to NACK requests by retransmitting packets.
///
/// This interceptor buffers outgoing RTP packets on local streams and
/// retransmits them when RTCP TransportLayerNack packets are received.
pub struct NackResponderInterceptor {
  /// Configuration
  size: u16,

  /// How long a sent packet stays available for retransmission (`rtx-time`).
  max_packet_age: Option<Duration>,
  /// The `rtx-time` this endpoint announced, by retransmission payload type
  /// ([`NackControl::LocalRtxTime`](super::NackControl::LocalRtxTime)): it replaces
  /// `max_packet_age` for the streams repaired under that payload type.
  local_rtx_times: BTreeMap<u8, Duration>,

  /// Send buffers per local stream SSRC, each behind a pointer: a B-tree node holds room
  /// for eleven streams (about 560 bytes each) however few there are.
  streams: BTreeMap<u32, Box<LocalStream>>,

  /// The next sequence number of each retransmission SSRC this interceptor has sent on,
  /// kept when its stream is unbound: a stream bound again with the same RTX SSRC (a
  /// renegotiation re-binding it) carries on from here. Starting over would repeat sequence
  /// numbers on a live SSRC, which SRTP refuses to protect twice (the packet index is the
  /// SSRC's rollover counter and sequence number).
  rtx_sequence_numbers: BTreeMap<u32, u16>,
  /// The RFC 8627 FlexFEC repair streams this responder retransmits on, by repair SSRC
  /// ([`FlexFecRepairStream`]).
  flexfec_repair: BTreeMap<u32, FlexFecRepairStream>,

  /// Queue for retransmitted packets
  write_queue: VecDeque<TaggedPacket>,
  /// Retransmissions in `write_queue` not yet taken by `poll_write`.
  retransmissions_queued: usize,
  /// Inbound packets ready for the next interceptor.
  read_queue: VecDeque<TaggedPacket>,
  /// The RTP session (transport) of each SSRC, from the peer connection's
  /// [`RtpSessionAssignment`](crate::RtpSessionAssignment)s; empty while there is one.
  sessions: BTreeMap<u32, usize>,
  /// The streams that may not send ([`StreamsNotSending`](crate::StreamsNotSending)): no
  /// NACK for them is answered and no probe is padded on their RTX streams.
  not_sending: BTreeSet<u32>,
  /// The streams a FEC encoder fills probe clusters for
  /// ([`FecProbeFiller`](crate::cc::probe::FecProbeFiller)): while one of them sends, a
  /// cluster the pacer sends is left to the FEC encoder (RFC 8854 section 8).
  fec_probe_streams: BTreeSet<u32>,
  /// The clusters left to the FEC encoder, newest last, until it says how much of each it
  /// filled ([`FecProbeFilled`](crate::cc::probe::FecProbeFilled)): the request, the pacer's
  /// fill (`None`: no pacer, the whole cluster) and the request's RTP session.
  fec_probe_pending: VecDeque<(ProbeRequest, Option<usize>, Option<usize>)>,

  /// See [`NackResponderBuilder::with_rate_limit`].
  rate_limit: RetransmissionRateLimit,
  /// The congestion controller's latest target, bits per second.
  target_bps: Option<f64>,
  /// The controller's minimum ([`MinimumTarget`]), bits per second.
  minimum_bps: Option<f64>,
  /// The original packets of the local streams, and the retransmissions, sent lately.
  originals: RateWindow,
  retransmitted: RateWindow,
  /// See [`NackResponderBuilder::with_max_reserve_fraction`].
  max_reserve_fraction: f64,
  /// The round trip the RTCP session measured last.
  round_trip_time: Option<Duration>,
  /// NACKed packets waiting for room, oldest request first.
  pending: VecDeque<PendingRetransmission>,
  /// When each waiting packet was last asked for, and which packet it is (its serial).
  pending_asked: BTreeMap<(u32, u16), (Instant, u64)>,
  /// The octets of `pending`.
  pending_octets: usize,
  /// The reserve last announced, bits per second.
  announced_reserve: f64,
  /// When the next waiting retransmission can leave, worked out since the last change:
  /// `None` when it has to be worked out again.
  release_at: Option<Option<Instant>>,
  /// Whether a pacer wire-ward reports its retransmissions' departures (it has once).
  pacer_reports: bool,
  /// Whether the pacer tells the source to pause ([`PacerPause`](crate::PacerPause)): the
  /// target the application reads is zero.
  paused: bool,
  /// Whether transport-wide feedback reports on the retransmissions
  /// ([`RetransmissionsReported`](crate::RetransmissionsReported)): it has once.
  repairs_reported: bool,
  /// See [`NackResponderBuilder::with_max_repair_age`].
  max_repair_age: Option<Duration>,
  /// See [`NackResponderBuilder::with_repair_backlog_bound`].
  repair_backlog_bound: Option<Duration>,
  /// See [`NackResponderBuilder::with_probe_padding`].
  probe_padding: bool,
  /// The targets set within [`COLLAPSE_LOOK_BACK`] (and the one in force before), oldest
  /// first; cleared when repairs are given up.
  targets: VecDeque<(Instant, f64)>,
  /// Retransmissions made before this instant no longer hold the reserve: what they
  /// repaired was given up.
  reserve_since: Option<Instant>,
}

impl NackResponderInterceptor {
  fn new(size: u16) -> Self {
    Self {
      read_queue: VecDeque::new(),
      size,
      max_packet_age: None,
      local_rtx_times: BTreeMap::new(),
      streams: BTreeMap::new(),
      rtx_sequence_numbers: BTreeMap::new(),
      flexfec_repair: BTreeMap::new(),
      write_queue: VecDeque::new(),
      retransmissions_queued: 0,
      sessions: BTreeMap::new(),
      not_sending: BTreeSet::new(),
      fec_probe_streams: BTreeSet::new(),
      fec_probe_pending: VecDeque::new(),
      rate_limit: RetransmissionRateLimit::default(),
      target_bps: None,
      minimum_bps: None,
      originals: RateWindow::default(),
      retransmitted: RateWindow::default(),
      max_reserve_fraction: MAX_RETRANSMISSION_RESERVE,
      round_trip_time: None,
      pending: VecDeque::new(),
      pending_asked: BTreeMap::new(),
      pending_octets: 0,
      announced_reserve: 0.0,
      release_at: None,
      pacer_reports: false,
      paused: false,
      repairs_reported: false,
      max_repair_age: Some(MAX_REPAIR_AGE),
      repair_backlog_bound: Some(REPAIR_BACKLOG_BOUND),
      probe_padding: true,
      targets: VecDeque::new(),
      reserve_since: None,
    }
  }

  /// Octets at `bits_per_second` over the window.
  fn window_octets(bits_per_second: f64) -> usize {
    (bits_per_second / 8.0 * RETRANSMISSION_RATE_WINDOW.as_secs_f64()) as usize
  }

  /// The octets retransmissions may still take within the window, `None` for no limit.
  fn retransmission_allowance(&mut self, now: Instant) -> Option<usize> {
    let target_bps = self.target_bps?;
    self.originals.expire(now);
    self.retransmitted.expire(now);
    let target = Self::window_octets(target_bps);
    let limit = match self.rate_limit {
      RetransmissionRateLimit::WithinTarget => {
        if self.at_floor() {
          // Near the floor the retransmissions take the window's room first.
          target
        } else {
          // What the originals leave, or the reserve the original media has already
          // been lowered by, whichever is more.
          target
            .saturating_sub(self.originals.octets)
            .max(Self::window_octets(self.announced_reserve))
        }
      }
      RetransmissionRateLimit::UpToTarget => target,
      RetransmissionRateLimit::Unlimited => return None,
    };
    Some(limit.saturating_sub(self.retransmitted.octets))
  }

  /// Whether lowering the original media by the reserve would take it under the
  /// controller's minimum (see [`RetransmissionRateLimit::WithinTarget`]).
  fn at_floor(&self) -> bool {
    self.rate_limit == RetransmissionRateLimit::WithinTarget
      && self.announced_reserve > 0.0
      && match (self.target_bps, self.minimum_bps) {
        (Some(target), Some(minimum)) => {
          target - self.announced_reserve < minimum
        }
        _ => false,
      }
  }

  /// The retransmission reserve at `now`, bits per second (see
  /// [`RetransmissionRateLimit::WithinTarget`]); zero under the other rules.
  fn reserve(&mut self, now: Instant) -> f64 {
    let Some(target_bps) = self.target_bps else {
      return 0.0;
    };
    if self.rate_limit != RetransmissionRateLimit::WithinTarget {
      return 0.0;
    }
    self.retransmitted.expire(now);
    // Retransmissions of what was given up since hold no reserve: nothing follows them.
    let retransmitted = match self.reserve_since {
      Some(since) => self
        .retransmitted
        .sent
        .iter()
        .filter(|(at, _)| *at >= since)
        .map(|(_, octets)| *octets)
        .sum(),
      None => self.retransmitted.octets,
    };
    if self.pending.is_empty() && retransmitted == 0 {
      return 0.0;
    }
    let horizon = self
      .round_trip_time
      .unwrap_or(RETRANSMISSION_RATE_WINDOW)
      .clamp(MIN_RESERVE_HORIZON, RETRANSMISSION_RATE_WINDOW);
    let needed = self.pending_octets as f64 * 8.0 / horizon.as_secs_f64();
    let in_use =
      retransmitted as f64 * 8.0 / RETRANSMISSION_RATE_WINDOW.as_secs_f64();
    needed
      .max(in_use)
      .min(self.max_reserve_fraction * target_bps)
  }

  /// How long a waiting request stays without being asked for again.
  fn pending_lifetime(&self) -> Duration {
    self
      .round_trip_time
      .map_or(PENDING_REQUEST_LIFETIME, |rtt| {
        (rtt * 2).max(PENDING_REQUEST_LIFETIME)
      })
  }

  /// Drops the waiting requests nobody asked for again within their lifetime.
  fn expire_pending(&mut self, now: Instant) {
    let lifetime = self.pending_lifetime();
    let before = self.pending.len();
    let asked = &mut self.pending_asked;
    let octets = &mut self.pending_octets;
    self.pending.retain(|entry| {
      let key = (entry.ssrc, entry.sequence_number);
      let fresh = asked
        .get(&key)
        .is_some_and(|(at, _)| now.saturating_duration_since(*at) <= lifetime);
      if !fresh {
        asked.remove(&key);
        *octets -= entry.octets;
      }
      fresh
    });
    if self.pending.len() != before {
      self.release_at = None;
    }
  }

  /// The wire size of the retransmission of `packet` in `form`: an RTX packet carries the
  /// original sequence number ahead of the payload (RFC 4588 section 4).
  fn retransmission_size(form: RepairForm, packet: &rtp::Packet) -> usize {
    match form {
      RepairForm::Rtx(_) => packet.marshal_size() + 2,
      // The header, the original sequence number and the RED block header.
      RepairForm::RtxWithoutFec(_) => {
        packet.marshal_size() - packet.payload.len() + 3
      }
      RepairForm::Original => packet.marshal_size(),
      // The repair stream's 12-octet header ahead of the whole original packet.
      RepairForm::FlexFec => packet.marshal_size() + 12,
    }
  }

  /// The `rtx-time` in force for a packet of `stream` sent again in `form` (RFC 4588 8.1: a
  /// packet is kept for retransmission that long): what the session description announced
  /// for the packet's retransmission format, the RTX payload type whose `apt` is the
  /// packet's payload type (RED's RTX for a RED packet; the stream's own, for a packet sent
  /// again as it was); without one, the configured age. RFC 4588 section 8.6 makes
  /// `rtx-time` a parameter of each retransmission payload type, so two formats of one
  /// stream may announce different times, or one and not the other.
  fn rtx_time(
    &self,
    stream: &LocalStream,
    form: RepairForm,
  ) -> Option<Duration> {
    let payload_type_rtx = match form {
      RepairForm::Rtx(payload_type_rtx)
      | RepairForm::RtxWithoutFec(payload_type_rtx) => Some(payload_type_rtx),
      RepairForm::Original | RepairForm::FlexFec => stream.payload_type_rtx,
    };
    payload_type_rtx
      .and_then(|payload_type_rtx| self.local_rtx_times.get(&payload_type_rtx))
      .copied()
      .or(self.max_packet_age)
  }

  /// Maximum packet age beyond which no packet of `stream` can ever be retransmitted
  /// (allowing `SendBuffer` to keep a compact ring on low-rate tracks without losing any
  /// repairable packets). Returns `None` when repair age is unbounded.
  fn effective_max_age(
    max_repair_age: Option<Duration>,
    max_packet_age: Option<Duration>,
    local_rtx_times: &BTreeMap<u8, Duration>,
    stream: &LocalStream,
  ) -> Option<Duration> {
    let mut max_age = max_repair_age?;
    if let Some(age) = max_packet_age {
      max_age = max_age.max(age);
    }
    if !local_rtx_times.is_empty() {
      if let Some(pt) = stream.payload_type_rtx
        && let Some(&t) = local_rtx_times.get(&pt)
      {
        max_age = max_age.max(t);
      }
      for &(_, rtx_pt) in &stream.rtx_payload_types {
        if let Some(&t) = local_rtx_times.get(&rtx_pt) {
          max_age = max_age.max(t);
        }
      }
    }
    Some(max_age)
  }

  /// How long ago `seq` of `stream` was written, if the stream holds it.
  fn age(stream: &LocalStream, seq: u16, now: Instant) -> Option<Duration> {
    stream.sent_at.age(seq, now)
  }

  /// Whether `seq` of `stream` may be retransmitted at `now` (it is still held, it has a
  /// form to be sent again in, see [`LocalStream::repair_form`], and it is not older than
  /// the `rtx-time` of that form or, without one, than the repair age), and its
  /// retransmission's size.
  fn retransmittable(
    &self,
    stream: &LocalStream,
    seq: u16,
    now: Instant,
  ) -> Option<usize> {
    let original_packet = stream.send_buffer.get(seq)?;
    let form = stream.repair_form(original_packet)?;
    if let Some(rtx_time) = self.rtx_time(stream, form)
      && Self::age(stream, seq, now).is_some_and(|age| age > rtx_time)
    {
      return None;
    }
    if self.too_old(stream, form, seq, now) {
      return None;
    }
    Some(Self::retransmission_size(form, original_packet))
  }

  /// Sends the waiting retransmissions the rate limit has room for, oldest request first.
  fn release(&mut self, now: Instant) {
    let mut allowance = self.retransmission_allowance(now);
    let resend_interval = resend_interval(self.round_trip_time);
    // Waits for the feedback that ended are over, reached below or not.
    self.expire_repairs(now);
    // A request held for the feedback on an earlier retransmission keeps its place; the
    // ones behind it are served meanwhile.
    let mut index = 0;
    while let Some(entry) = self.pending.get(index) {
      if self.retransmissions_queued >= MAX_QUEUED_RETRANSMISSIONS {
        break;
      }
      let (ssrc, seq) = (entry.ssrc, entry.sequence_number);
      if !self.holds(ssrc, seq, entry.packet) {
        // The packet asked for is gone; the one that has its number was not asked for.
        self.remove_pending(index);
        continue;
      }
      match self.repeat_state((ssrc, seq), now) {
        Repeat::Hold(_) => {
          index += 1;
          continue;
        }
        Repeat::Decline => {
          self.remove_pending(index);
          continue;
        }
        Repeat::Answer => {}
      }
      let in_pacer = self.in_pacer(ssrc, seq, now);
      let current = self.streams.get(&ssrc).and_then(|stream| {
        let recently = stream.last_retransmit.get(&seq).is_some_and(|at| {
          now.saturating_duration_since(*at) < resend_interval
        }) || in_pacer;
        if recently {
          None
        } else {
          self
            .retransmittable(stream, seq, now)
            .map(|size| (size, stream.retransmit_budget))
        }
      });
      let Some((size, budget)) = current else {
        // Gone from the buffer, too old, its stream unbound, or just sent.
        self.remove_pending(index);
        continue;
      };
      if budget == 0 {
        // Waits for the next original packet, which adds to the budget.
        break;
      }
      if let Some(left) = allowance.as_mut() {
        if size > *left {
          break;
        }
        *left -= size;
      }
      self.remove_pending(index);
      self.retransmit(now, ssrc, seq, size);
    }
  }

  /// Drops the requests of the video stream `ssrc` that wait for room.
  fn drop_waiting_requests(&mut self, ssrc: u32) {
    if !self.streams.get(&ssrc).is_some_and(|stream| stream.video) {
      return;
    }
    let mut index = 0;
    while let Some(entry) = self.pending.get(index) {
      if entry.ssrc == ssrc {
        self.remove_pending(index);
      } else {
        index += 1;
      }
    }
  }

  fn remove_pending(&mut self, index: usize) {
    if let Some(entry) = self.pending.remove(index) {
      self
        .pending_asked
        .remove(&(entry.ssrc, entry.sequence_number));
      self.pending_octets -= entry.octets;
      self.release_at = None;
    }
  }

  /// Queues the retransmission of `seq` of the stream `ssrc`.
  fn retransmit(&mut self, now: Instant, ssrc: u32, seq: u16, size: usize) {
    let earlier = self.repair(ssrc, seq, now);
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return;
    };
    // Held, and with a form to be sent again in (`retransmittable` said so already).
    let Some(form) = stream
      .send_buffer
      .get(seq)
      .and_then(|packet| stream.repair_form(packet))
    else {
      return;
    };
    stream.last_retransmit.insert(seq, now);
    if let Some(packet) = stream.packet(seq) {
      // An earlier retransmission of this same packet still remembered: reports on it
      // go on counting.
      let first_made = earlier
        .filter(|earlier| earlier.packet == packet)
        .map_or(now, |earlier| earlier.first_made);
      let state = if self.pacer_reports {
        RepairState::InPacer
      } else {
        // Without a pacer it leaves now.
        RepairState::Unreported { left: now }
      };
      stream.remember_repair(
        seq,
        Repair {
          packet,
          first_made,
          made: now,
          state,
        },
      );
    }
    stream.retransmit_budget -= 1;
    self.retransmissions_queued += 1;
    let Some(original_packet) = stream.send_buffer.get(seq) else {
      return;
    };

    let without_fec;
    let original_packet = if matches!(form, RepairForm::RtxWithoutFec(_)) {
      // The RED block header (RFC 2198 section 3: one octet, the block's payload
      // type), without the FEC data behind it.
      without_fec = rtp::Packet {
        header: original_packet.header.clone(),
        payload: original_packet
          .payload
          .slice(..original_packet.payload.len().min(1)),
      };
      &without_fec
    } else {
      original_packet
    };
    let packet = if let (
      RepairForm::Rtx(pt_rtx) | RepairForm::RtxWithoutFec(pt_rtx),
      Some(ssrc_rtx),
    ) = (form, stream.ssrc_rtx)
    {
      if stream.repairs_order.len() >= usize::from(self.size).max(1)
        && let Some((oldest, made)) = stream.repairs_order.pop_front()
        && stream
          .repairs_by_rtx
          .get(&oldest)
          .is_some_and(|(_, at)| *at == made)
      {
        stream.repairs_by_rtx.remove(&oldest);
      }
      stream
        .repairs_by_rtx
        .insert(stream.rtx_sequence_number, (seq, now));
      stream
        .repairs_order
        .push_back((stream.rtx_sequence_number, now));
      rtx_packet(
        &mut stream.rtx_sequence_number,
        (stream.rid_extension_id, stream.repaired_rid_extension_id),
        &stream.identifiers,
        original_packet,
        ssrc_rtx,
        pt_rtx,
      )
    } else if let (RepairForm::FlexFec, Some((ssrc_fec, pt_fec))) =
      (form, stream.flexfec)
    {
      let Some(packet) = flexfec_retransmission(
        self.flexfec_repair.entry(ssrc_fec).or_default(),
        now,
        original_packet,
        ssrc_fec,
        pt_fec,
      ) else {
        return;
      };
      // As for RTX: RFC 8888 feedback names the repair stream's packets by their
      // own sequence numbers.
      if stream.repairs_order.len() >= usize::from(self.size).max(1)
        && let Some((oldest, made)) = stream.repairs_order.pop_front()
        && stream
          .repairs_by_rtx
          .get(&oldest)
          .is_some_and(|(_, at)| *at == made)
      {
        stream.repairs_by_rtx.remove(&oldest);
      }
      stream
        .repairs_by_rtx
        .insert(packet.header.sequence_number, (seq, now));
      stream
        .repairs_order
        .push_back((packet.header.sequence_number, now));
      packet
    } else {
      // No RTX negotiated for the stream: retransmit the original packet as-is
      original_packet.clone()
    };
    self.retransmitted.add(now, size);
    self.release_at = None;

    // Tagged so a send history downstream counts it as new bytes on the wire rather
    // than as the original transmission. A bandwidth estimator that cannot tell the two
    // apart under-counts exactly when the path is lossy — it sees fewer bytes than are
    // really being sent, infers headroom, and raises the target during loss.
    self.write_queue.push_back(TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtp(packet))
        .with(Attribute::Retransmission),
    });
  }

  /// When the oldest waiting retransmission fits the rate limit: the instant enough of the
  /// window's packets have left it. `None` with nothing waiting, without a target to wait
  /// for, or while the stream's budget waits for an original packet (the write of that
  /// packet tries again).
  pub fn next_release(&mut self) -> Option<Instant> {
    if let Some(at) = self.release_at {
      return at;
    }
    let at = self.work_out_release();
    self.release_at = Some(at);
    at
  }

  fn work_out_release(&self) -> Option<Instant> {
    // A request held for the feedback on an earlier retransmission is due when its wait
    // ends (the feedback itself comes on the read leg); the first one not held is the
    // head. `release` forgets the waits that ended, so these are all ahead.
    let wait = self.report_wait();
    let held = |entry: &PendingRetransmission| {
      if !self.repairs_reported {
        return None;
      }
      let stream = self.streams.get(&entry.ssrc)?;
      let repair = stream.repairs.get(entry.sequence_number)?;
      match repair.state {
        RepairState::Unreported { left }
          if stream.packet(entry.sequence_number) == Some(repair.packet) =>
        {
          Some(left + wait)
        }
        _ => None,
      }
    };
    let hold_ends = self.pending.iter().filter_map(held).min();
    let Some(target_bps) = self.target_bps else {
      return hold_ends;
    };
    // With nothing waiting, the reserve falls to zero when the last retransmission leaves
    // the window.
    if self.pending.is_empty() {
      return (self.announced_reserve > 0.0)
        .then(|| self.retransmitted.sent.back())
        .flatten()
        .map(|(at, _)| *at + RETRANSMISSION_RATE_WINDOW);
    }
    // The lifetime of the oldest request ends: due then, to drop it.
    let lifetime = self.pending_lifetime();
    let stale = self
      .pending
      .iter()
      .filter_map(|entry| {
        self.pending_asked.get(&(entry.ssrc, entry.sequence_number))
      })
      .map(|(asked, _)| *asked)
      .min()
      .map(|asked| asked + lifetime + Duration::from_micros(1));
    let stale = stale.into_iter().chain(hold_ends).min();
    let Some(entry) = self.pending.iter().find(|entry| held(entry).is_none())
    else {
      return stale;
    };
    if self
      .streams
      .get(&entry.ssrc)
      .is_none_or(|stream| stream.retransmit_budget == 0)
    {
      return stale;
    }
    let size = entry.octets;
    let target = Self::window_octets(target_bps);
    let (originals, retransmitted) =
      (self.originals.octets, self.retransmitted.octets);
    let fits = match self.rate_limit {
      RetransmissionRateLimit::WithinTarget if !self.at_floor() => {
        let by_share = freed_at(
          &[&self.originals, &self.retransmitted],
          (originals + retransmitted + size)
            .saturating_sub(target)
            .max(1),
        )
        .filter(|_| size <= target);
        // The reserve frees as the retransmissions leave the window.
        let reserve = Self::window_octets(self.announced_reserve);
        let by_reserve = freed_at(
          &[&self.retransmitted],
          (retransmitted + size).saturating_sub(reserve).max(1),
        )
        .filter(|_| size <= reserve);
        by_share.into_iter().chain(by_reserve).min()
      }
      // Near the floor the room is the retransmissions' first: only they leaving the
      // window frees it.
      RetransmissionRateLimit::WithinTarget
      | RetransmissionRateLimit::UpToTarget => freed_at(
        &[&self.retransmitted],
        (retransmitted + size).saturating_sub(target).max(1),
      )
      .filter(|_| size <= target),
      RetransmissionRateLimit::Unlimited => None,
    };
    fits.into_iter().chain(stale).min()
  }

  /// Announces a reserve that moved: down the write leg for the congestion controller, and
  /// up the read leg as the lowered target for the application.
  /// The carrier that tells the application its target when only the reserve moved: the
  /// controller's target less the reserve, or, while the pacer has the source paused, zero
  /// with the controller's target riding along as the pacer's own announcement of a pause
  /// has it ([`PacerPause`](crate::PacerPause)). Without it a reader of the carrier takes
  /// the zero for the congestion controller's estimate (`availableOutgoingBitrate` read
  /// nothing until the next target from the pacer).
  fn target_carrier(
    &self,
    now: Instant,
    target_bps: f64,
    reserve: f64,
  ) -> TaggedPacket {
    let mut message = AttributedPacket::new(Packet::Rtcp(vec![]));
    if self.paused {
      message.add(Attribute::TargetBitrateChanged {
        bits_per_second: 0.0,
      });
      message.add(Attribute::Custom(std::sync::Arc::new(crate::PacerPause {
        target_bits_per_second: target_bps,
      })));
    } else {
      message.add(Attribute::TargetBitrateChanged {
        bits_per_second: media_target(
          target_bps,
          reserve,
          self.minimum_bps.unwrap_or(0.0),
        ),
      });
    }
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message,
    }
  }

  fn announce_reserve(&mut self, now: Instant, carrier: bool) {
    let Some(target_bps) = self.target_bps else {
      return;
    };
    let reserve = self.reserve(now);
    if !reserve_moved(self.announced_reserve, reserve, target_bps) {
      return;
    }
    self.announced_reserve = reserve;
    self.release_at = None;
    self.write_queue.push_back(TaggedPacket {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtcp(vec![])).with(
        Attribute::Custom(std::sync::Arc::new(RetransmissionReserve {
          bits_per_second: reserve,
        })),
      ),
    });
    if carrier {
      let carrier = self.target_carrier(now, target_bps, reserve);
      self.read_queue.push_back(carrier);
    }
    if self.at_floor() {
      // Near the floor the window's room is the retransmissions': use it now.
      self.release(now);
    }
  }

  /// Fills a probe cluster ([`ProbeRequest`]) with padding-only packets on the RTX stream of
  /// the media stream that sent most recently.
  ///
  /// A probe needs a burst of packets at a multiple of the target rate, and an application
  /// that follows the target does not have one waiting. Each packet is an RTP packet of the
  /// RTX stream with no payload and [`PROBE_PADDING_OCTETS`] of padding (RFC 3550 section
  /// 5.1): an RTX packet too short to hold the original sequence number of RFC 4588 section
  /// 4 carries no media, and every receiver drops it after its transport-wide sequence
  /// number has been recorded (this crate's endpoint, libwebrtc's `RtxReceiveStream`). A
  /// retransmission of a packet already delivered would be a duplicate the receiving
  /// application may play twice. The header is the newest packet's, with its extensions
  /// (MID, the repaired RID in place of the RID), so the packet is demultiplexed as that
  /// stream's repair flow. Without RTX negotiated nothing is added: padding under the media
  /// SSRC would take sequence numbers the application owns. Not charged to the NACK budget:
  /// it answers no NACK.
  ///
  /// In a chain without a pacer (the request carries no [`ProbeFill`](crate::ProbeFill)) the
  /// padding is the whole cluster and leaves as one burst, marked here with the cluster's
  /// [`ProbePacket`]: without the mark the congestion controller would count no packet for
  /// the cluster and wait for a result that cannot come.
  ///
  /// With several RTP sessions (transports) a cluster is the session's that asked for it
  /// (the request carries its [`RtpSession`](crate::RtpSession)): it is filled on a stream of
  /// that session only, so the probe travels the path whose capacity it measures (RFC 8836
  /// section 2: each path its own capacity).
  fn fill_probe(
    &mut self,
    now: Instant,
    request: &ProbeRequest,
    fill: Option<usize>,
    session: Option<usize>,
  ) {
    let sessions = &self.sessions;
    let not_sending = &self.not_sending;
    let in_session = |ssrc: &u32| match session {
      Some(session) if !sessions.is_empty() => {
        sessions.get(ssrc) == Some(&session)
      }
      _ => true,
    };
    // RFC 8854 section 8: "when probing bandwidth ... FEC data SHOULD be used as the
    // additional data". A FEC encoder that fills clusters for a stream of the session that
    // sends gets the request next and fills it; the pacer (`fill`) sends what it makes, or
    // without a pacer it leaves at once, marked by the encoder. What its repair packets
    // leave unfilled is padded when it says how much it filled (`fec_probe_filled`): the
    // cluster is always the size asked for.
    if self
      .fec_probe_streams
      .iter()
      .any(|ssrc| in_session(ssrc) && !not_sending.contains(ssrc))
    {
      if self.fec_probe_pending.len() == MAX_FEC_PROBE_PENDING {
        self.fec_probe_pending.pop_front();
      }
      self.fec_probe_pending.push_back((*request, fill, session));
      return;
    }
    self.pad_probe(now, request, fill, session);
  }

  /// The FEC encoder filled `filled.octets` of a cluster left to it: the rest of what the
  /// pacer asked to be filled is padded here.
  fn fec_probe_filled(
    &mut self,
    now: Instant,
    filled: &crate::cc::probe::FecProbeFilled,
  ) {
    let Some(at) = self
      .fec_probe_pending
      .iter()
      .position(|(request, _, _)| request.cluster == filled.cluster)
    else {
      return;
    };
    let Some((request, fill, session)) = self.fec_probe_pending.remove(at)
    else {
      return;
    };
    let rest = fill
      .unwrap_or(request.octets)
      .min(request.octets)
      .saturating_sub(filled.octets);
    if rest > 0 {
      self.pad_probe_octets(
        now,
        &request,
        rest,
        fill.is_some(),
        filled.octets == 0,
        session,
      );
    }
  }

  /// Pads `request`'s cluster on the RTX stream of the session's media stream that sent
  /// most recently: `fill` octets when a pacer sends it, the whole cluster otherwise (see
  /// `fill_probe`).
  fn pad_probe(
    &mut self,
    now: Instant,
    request: &ProbeRequest,
    fill: Option<usize>,
    session: Option<usize>,
  ) {
    // The pacer says how much padding the cluster needs beyond the media it holds
    // ([`ProbeFill`](crate::ProbeFill)); without a pacer, the whole cluster.
    let wanted =
      fill.map_or(request.octets, |octets| octets.min(request.octets));
    self.pad_probe_octets(now, request, wanted, fill.is_some(), true, session);
  }

  /// Pads `wanted` octets of `request`'s cluster (see [`Self::pad_probe`]). `paced`: a pacer
  /// sends the cluster (the padding leaves through it); otherwise it leaves at once, marked
  /// with the cluster here. `unsent_if_none`: with nothing to pad on and no pacer, the
  /// cluster is reported unsent (nothing else left for it).
  fn pad_probe_octets(
    &mut self,
    now: Instant,
    request: &ProbeRequest,
    wanted: usize,
    paced: bool,
    unsent_if_none: bool,
    session: Option<usize>,
  ) {
    let fill = paced.then_some(wanted);
    let unsent = |this: &mut Self| {
      if unsent_if_none {
        this.probe_unsent(now, request, fill, session);
      }
    };
    // RFC 7714 section 7.2 (`with_probe_padding(false)`): no padding-only packets; the
    // cluster keeps what the pacer's media and the FEC encoder put in it.
    if !self.probe_padding {
      unsent(self);
      return;
    }
    let sessions = &self.sessions;
    let not_sending = &self.not_sending;
    let Some(stream) = self
      .streams
      .iter_mut()
      .filter(|(ssrc, _)| match session {
        Some(session) if !sessions.is_empty() => {
          sessions.get(ssrc) == Some(&session)
        }
        _ => true,
      })
      .filter(|(ssrc, stream)| {
        !not_sending.contains(ssrc)
          && !stream
            .ssrc_rtx
            .is_some_and(|rtx| not_sending.contains(&rtx))
      })
      .map(|(_, stream)| stream)
      .filter(|stream| {
        stream.ssrc_rtx.is_some() && stream.payload_type_rtx.is_some()
      })
      .filter(|stream| stream.last_sent.is_some())
      .max_by_key(|stream| stream.last_sent.map(|(_, at)| at))
    else {
      unsent(self);
      return;
    };
    let (Some(ssrc_rtx), Some(pt_rtx), Some((newest, _))) =
      (stream.ssrc_rtx, stream.payload_type_rtx, stream.last_sent)
    else {
      unsent(self);
      return;
    };

    // The newest packet still held gives the header; after the buffer was emptied (a
    // give-up, the pacer's flush) and before the next packet is written, the newest it
    // held then.
    let Some(template) = stream
      .send_buffer
      .get(newest)
      .cloned()
      .or_else(|| stream.probe_template.clone())
    else {
      unsent(self);
      return;
    };

    let wanted = wanted.min(MAX_PROBE_FILL_OCTETS);
    let mut filled = 0usize;
    for _ in 0..MAX_PROBE_FILL_PACKETS {
      if filled >= wanted
        || self.retransmissions_queued >= MAX_QUEUED_RETRANSMISSIONS
      {
        break;
      }
      let packet = padding_packet(
        &mut stream.rtx_sequence_number,
        (stream.rid_extension_id, stream.repaired_rid_extension_id),
        &stream.identifiers,
        &template,
        ssrc_rtx,
        pt_rtx,
      );
      filled += packet.marshal_size();
      self.retransmissions_queued += 1;
      let mut message = AttributedPacket::new(Packet::Rtp(packet))
        .with(Attribute::Retransmission);
      if fill.is_none() {
        // No pacer took the request on its way here: nothing below releases this
        // padding at the cluster's rate or marks it, so it leaves as one burst and
        // carries the cluster's mark from here. The congestion controller measures
        // such a cluster by how the path spread it (`burst_estimate`).
        message.add(Attribute::Custom(std::sync::Arc::new(ProbePacket {
          cluster: request.cluster,
        })));
      }
      self.write_queue.push_back(TaggedPacket {
        now,
        transport: TransportContext::default(),
        message,
      });
    }
  }

  /// Tells the congestion controller that nothing here could pad `request`'s cluster, when
  /// no pacer took it either (`fill` absent: the pacer adds [`ProbeFill`](crate::ProbeFill)
  /// to every request and sends a cluster from the media it holds): no packet leaves for the
  /// cluster ([`ProbeUnsent`]). The controller then counts it as never asked for and asks
  /// again once a stream that can carry it has sent, instead of waiting a second for a
  /// result and spending a start-up cluster on it (the first audio packet of a call asks
  /// before the video, whose RTX stream carries the padding, has sent).
  fn probe_unsent(
    &mut self,
    now: Instant,
    request: &ProbeRequest,
    fill: Option<usize>,
    session: Option<usize>,
  ) {
    if fill.is_none() {
      self.write_queue.push_back(
        ProbeUnsent {
          cluster: request.cluster,
        }
        .into_packet(now, session),
      );
    }
  }

  /// Forgets the packets the pacer discarded ([`PacerDiscard`](crate::PacerDiscard)): out of
  /// the retransmission buffer, so a NACK for one is answered by nothing (RFC 4588 section 7:
  /// the sender "MAY selectively retransmit only the packets that it deems important"; a frame
  /// the pacer gave up is not), out of the requests waiting, and out of the original packets
  /// counted against the target, since they never used the link.
  fn forget_discarded(&mut self, discard: &crate::PacerDiscard) {
    if let Some(stream) = self.streams.get_mut(&discard.ssrc) {
      for &seq in &discard.sequence_numbers {
        let Some(packet) = stream.send_buffer.remove(seq) else {
          continue;
        };
        if let Some(at) = stream.sent_at.remove(seq) {
          self.originals.forget(at, packet.marshal_size());
        }
        stream.repairs.remove(seq);
      }
    }
    let before = self.pending.len();
    let asked = &mut self.pending_asked;
    let octets = &mut self.pending_octets;
    self.pending.retain(|entry| {
      let discarded = entry.ssrc == discard.ssrc
        && discard.sequence_numbers.contains(&entry.sequence_number);
      if discarded {
        asked.remove(&(entry.ssrc, entry.sequence_number));
        *octets -= entry.octets;
      }
      !discarded
    });
    if self.pending.len() != before {
      self.release_at = None;
    }
  }

  /// The pacer gave its queue up at a collapse of the target
  /// ([`PacerFlush`](crate::PacerFlush)): everything sent before on the streams it names is
  /// forgotten (the retransmission buffer, the requests waiting, the retransmissions
  /// counted as waiting in the pacer), so a NACK for any of it is answered by nothing.
  /// Those packets belong to frames sized for a rate the path no longer carries, and the
  /// stream restarts at the key frame the pacer asks the application for (RFC 8834 section
  /// 6.1: "the likelihood of them arriving in time to be useful need[s] to be considered";
  /// RFC 4588 section 7: the sender "MAY selectively retransmit only the packets that it
  /// deems important"). What is written after it is buffered and repaired as ever.
  fn forget_flushed(&mut self, flush: &crate::PacerFlush) {
    self.forget_streams(&flush.ssrcs);
  }

  /// Forgets everything sent so far on the streams `ssrcs`: their retransmission buffers,
  /// what is remembered of their repairs, the requests waiting.
  fn forget_streams(&mut self, ssrcs: &[u32]) {
    let size = self.size;
    for ssrc in ssrcs {
      let Some(stream) = self.streams.get_mut(ssrc) else {
        continue;
      };
      // A probe cluster asked for before the next packet is written still needs a
      // header to pad under: without one no padding leaves, the cluster goes
      // unanswered and a chain without a pacer stops asking.
      if let Some(newest) = stream
        .last_sent
        .and_then(|(newest, _)| stream.send_buffer.get(newest))
      {
        stream.probe_template = Some(newest.clone());
      }
      if let Some(buffer) = SendBuffer::new(size) {
        stream.send_buffer = buffer;
      }
      stream.sent_at.clear();
      stream.last_retransmit.clear();
      // What was remembered of the repairs of those packets goes with them. Not needed
      // for what is sent: with the buffer emptied no flushed packet can be retransmitted
      // again whatever this memory says (`retransmittable` finds none), and the entries
      // would age out (`expire_repairs`). Cleared so that a report still in flight on
      // one of those repairs finds nothing to hold a later request against, and the
      // stream's memory starts empty with the key frame, as its buffer does.
      stream.repairs.clear();
      stream.repairs_by_rtx.clear();
      stream.repairs_order.clear();
    }
    let before = self.pending.len();
    let asked = &mut self.pending_asked;
    let octets = &mut self.pending_octets;
    self.pending.retain(|entry| {
      let flushed = ssrcs.contains(&entry.ssrc);
      if flushed {
        asked.remove(&(entry.ssrc, entry.sequence_number));
        *octets -= entry.octets;
      }
      !flushed
    });
    if self.pending.len() != before {
      self.release_at = None;
    }
  }

  /// Gives up the repair of everything sent so far on the video streams among `ssrcs` and
  /// asks the application for a key frame of each (a Picture Loss Indication with sender
  /// SSRC 0 marked [`Attribute::DeliverToApplication`], as the pacer's flush does, and
  /// carrying [`LocalKeyFrameRequest::RepairGivenUp`](crate::LocalKeyFrameRequest)). The
  /// reserve those repairs held is released: the retransmissions made so far no longer count
  /// as in use. Audio streams are left as they are.
  fn give_up(&mut self, now: Instant, ssrcs: &[u32]) {
    let mut ssrcs: Vec<u32> = ssrcs
      .iter()
      .copied()
      .filter(|ssrc| self.streams.get(ssrc).is_some_and(|stream| stream.video))
      .collect();
    ssrcs.sort_unstable();
    ssrcs.dedup();
    if ssrcs.is_empty() {
      return;
    }
    self.forget_streams(&ssrcs);
    self.reserve_since = Some(now);
    self.release_at = None;
    // No target from before counts again: what is written from here on (the key frame)
    // is written for the target now.
    if let Some(target) = self.target_bps {
      self.targets.clear();
      self.targets.push_back((now, target));
    }
    for ssrc in ssrcs {
      self.read_queue.push_back(TaggedPacket {
                now,
                transport: TransportContext::default(),
                message: AttributedPacket::new(Packet::Rtcp(vec![Box::new(
                    rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication {
                        sender_ssrc: 0,
                        media_ssrc: ssrc,
                    },
                )]))
                .with(Attribute::DeliverToApplication)
                .with(Attribute::Custom(std::sync::Arc::new(
                    crate::LocalKeyFrameRequest::RepairGivenUp,
                ))),
            });
    }
  }

  /// Notes the target `target` set at `now` (for [`Self::backlog_collapsed`]).
  fn note_target(&mut self, now: Instant, target: f64) {
    if self.targets.back().is_some_and(|(_, last)| *last == target) {
      return;
    }
    self.targets.push_back((now, target));
    while self.targets.len() > 1
      && now.saturating_duration_since(self.targets[1].0) >= COLLAPSE_LOOK_BACK
    {
      self.targets.pop_front();
    }
    while self.targets.len() > MAX_TARGETS_KEPT {
      self.targets.pop_front();
    }
  }

  /// Whether the requests waiting are a backlog the path will not carry in time
  /// ([`NackResponderBuilder::with_repair_backlog_bound`]): they would take the bound or
  /// more to leave if they had the whole target, and the target is at most [`COLLAPSE_AT`]
  /// of the highest in force within [`COLLAPSE_LOOK_BACK`].
  fn backlog_collapsed(&self, now: Instant) -> bool {
    let (Some(bound), Some(target)) =
      (self.repair_backlog_bound, self.target_bps)
    else {
      return false;
    };
    if self.pending.is_empty() || target <= 0.0 {
      return false;
    }
    if (self.pending_octets as f64 * 8.0 / target) < bound.as_secs_f64() {
      return false;
    }
    let mut highest: f64 = 0.0;
    for (index, (_, in_force)) in self.targets.iter().enumerate() {
      let superseded = self.targets.get(index + 1).is_some_and(|(next, _)| {
        now.saturating_duration_since(*next) >= COLLAPSE_LOOK_BACK
      });
      if !superseded {
        highest = highest.max(*in_force);
      }
    }
    highest > 0.0 && target <= COLLAPSE_AT * highest
  }

  /// Gives up a collapsed backlog at `now`: the video streams with requests waiting. The
  /// give-up forgets the targets from before it ([`Self::give_up`]), so the key frame that
  /// answers it is not given up in its turn unless the target halves again.
  fn give_up_a_backlog(&mut self, now: Instant) {
    if !self.backlog_collapsed(now) {
      return;
    }
    let ssrcs: Vec<u32> = self.pending.iter().map(|entry| entry.ssrc).collect();
    self.give_up(now, &ssrcs);
  }

  /// Whether `seq` of `stream`, sent again in `form`, was written longer ago than the
  /// sender's own judgement repairs ([`NackResponderBuilder::with_max_repair_age`]). Never
  /// with an `rtx-time` in force for that form ([`Self::rtx_time`]): that time is then the
  /// one that counts ([`Self::retransmittable`]). One rule per packet: the same per-form
  /// value is the age cut, this switch, and the switch of the give-up in the NACK handler.
  fn too_old(
    &self,
    stream: &LocalStream,
    form: RepairForm,
    seq: u16,
    now: Instant,
  ) -> bool {
    self.rtx_time(stream, form).is_none()
      && self.max_repair_age.is_some_and(|bound| {
        Self::age(stream, seq, now).is_some_and(|age| age > bound)
      })
  }

  /// The pacer's report of retransmissions that left it or were dropped
  /// ([`RetransmissionsLeft`](crate::RetransmissionsLeft)): no longer on their way. One that
  /// left counts its resend interval from now, the instant it went toward the wire, not from
  /// when it was made (libwebrtc's `RtpPacketHistory` sets the send time when the pacer sends
  /// it); one that was dropped may be asked for again.
  fn retransmissions_left(
    &mut self,
    now: Instant,
    notice: &crate::RetransmissionsLeft,
  ) {
    self.pacer_reports = true;
    for &(ssrc, seq) in &notice.departed {
      let Some(stream) = self
        .media_ssrc(ssrc)
        .and_then(|media| self.streams.get_mut(&media))
      else {
        continue;
      };
      let packet = stream.packet(seq);
      if let Some(repair) = stream.repairs.get(seq).copied()
        && repair.state == RepairState::InPacer
      {
        if packet == Some(repair.packet) {
          stream
            .repairs
            .set_state(seq, RepairState::Unreported { left: now });
          stream.last_retransmit.insert(seq, now);
        } else {
          // The packet it repaired is no longer held: nothing of it is asked for
          // again, and the packet that has the number now starts afresh.
          stream.repairs.remove(seq);
        }
      }
    }
    for &(ssrc, seq) in &notice.dropped {
      if let Some(stream) = self
        .media_ssrc(ssrc)
        .and_then(|media| self.streams.get_mut(&media))
        && stream
          .repairs
          .get(seq)
          .is_some_and(|repair| repair.state == RepairState::InPacer)
      {
        stream.repairs.remove(seq);
      }
    }
    // A pacer drops what waited its queue time bound and says so; anything older than
    // that is no longer there.
    self.expire_repairs(now);
    self.release_at = None;
  }

  /// What is remembered at `now` of the latest retransmission under `seq` of the stream
  /// `ssrc`. A state that ran out by the clock is ended here (a wait for the report becomes
  /// [`RepairState::Overdue`], anything else is forgotten), and so is what is remembered of
  /// a packet the stream no longer holds under that number, except a retransmission still
  /// in the pacer (see [`RepairState::InPacer`]).
  fn repair(&mut self, ssrc: u32, seq: u16, now: Instant) -> Option<Repair> {
    let wait = self.report_wait();
    let stream = self.streams.get_mut(&ssrc)?;
    let packet = stream.packet(seq);
    stream.repairs.bring_up_to_date(seq, packet, now, wait)
  }

  /// Brings `repair`, of the packet `packet` holds now, up to `now`; whether it is over.
  fn repair_ended(
    repair: &mut Repair,
    packet: Option<u64>,
    now: Instant,
    wait: Duration,
  ) -> bool {
    let same = packet == Some(repair.packet);
    let horizon = crate::RETRANSMISSION_REPORT_HORIZON.max(wait);
    match repair.state {
      RepairState::InPacer => {
        now.saturating_duration_since(repair.made) >= IN_PACER_LIFETIME
      }
      RepairState::Unreported { left } => {
        if same && now >= left + wait {
          repair.state = RepairState::Overdue { left };
        }
        !same || now.saturating_duration_since(left) >= horizon
      }
      RepairState::Overdue { left } => {
        !same || now.saturating_duration_since(left) >= horizon
      }
      RepairState::Delivered { reported } => {
        !same || now.saturating_duration_since(reported) >= DELIVERED_MEMORY
      }
    }
  }

  /// Ends everything remembered of retransmissions that ran out by `now` (see
  /// [`Self::repair`]), and the RTX sequence numbers too old for a report to count.
  fn expire_repairs(&mut self, now: Instant) {
    let wait = self.report_wait();
    let horizon =
      IN_PACER_LIFETIME + crate::RETRANSMISSION_REPORT_HORIZON.max(wait);
    for stream in self.streams.values_mut() {
      stream.repairs.expire(&stream.sent_at, now, wait);
      while let Some(&(rtx_sequence, made)) = stream.repairs_order.front() {
        if now.saturating_duration_since(made) < horizon {
          break;
        }
        stream.repairs_order.pop_front();
        if stream
          .repairs_by_rtx
          .get(&rtx_sequence)
          .is_some_and(|(_, at)| *at == made)
        {
          stream.repairs_by_rtx.remove(&rtx_sequence);
        }
      }
    }
  }

  /// Whether the stream `ssrc` holds the packet `packet` under `seq`.
  fn holds(&self, ssrc: u32, seq: u16, packet: u64) -> bool {
    self
      .streams
      .get(&ssrc)
      .is_some_and(|stream| stream.packet(seq) == Some(packet))
  }

  /// Whether a retransmission under `seq` of the stream `ssrc` waits in the pacer at `now`.
  fn in_pacer(&mut self, ssrc: u32, seq: u16, now: Instant) -> bool {
    self
      .repair(ssrc, seq, now)
      .is_some_and(|repair| repair.state == RepairState::InPacer)
  }

  /// How long a request waits for the feedback on an earlier retransmission of its packet:
  /// two round trips and [`REPAIR_REPORT_MARGIN`], or [`PENDING_REQUEST_LIFETIME`] before a
  /// round trip is known.
  fn report_wait(&self) -> Duration {
    self
      .round_trip_time
      .map_or(PENDING_REQUEST_LIFETIME, |rtt| {
        rtt * 2 + REPAIR_REPORT_MARGIN
      })
  }

  /// What a request for `key` gets at `now`, given what the feedback reported on its earlier
  /// retransmission (see [`RetransmissionsReported`](crate::RetransmissionsReported)). Without
  /// such reports every request is answered as before. A wait that ran out is forgotten.
  fn repeat_state(&mut self, key: (u32, u16), now: Instant) -> Repeat {
    if !self.repairs_reported {
      return Repeat::Answer;
    }
    let (ssrc, seq) = key;
    match self.repair(ssrc, seq, now).map(|repair| repair.state) {
      Some(RepairState::Delivered { .. }) => Repeat::Decline,
      Some(RepairState::Unreported { left }) => {
        Repeat::Hold(left + self.report_wait())
      }
      // In the pacer: not asked here (nothing is made while it waits there).
      Some(RepairState::InPacer | RepairState::Overdue { .. }) | None => {
        Repeat::Answer
      }
    }
  }

  /// The media SSRC of `ssrc`: itself, or the stream whose retransmission SSRC it is.
  fn media_ssrc(&self, ssrc: u32) -> Option<u32> {
    if self.streams.contains_key(&ssrc) {
      Some(ssrc)
    } else {
      self
        .streams
        .iter()
        .find(|(_, stream)| stream.ssrc_rtx == Some(ssrc))
        .map(|(media, _)| *media)
    }
  }

  /// The transport-wide feedback on retransmissions
  /// ([`RetransmissionsReported`](crate::RetransmissionsReported)). RFC 4588 section 7: the
  /// sender "MAY selectively retransmit only the packets that it deems important and ignore
  /// NACK messages for other packets"; RFC 8834 section 6.1: "It is not appropriate to blindly
  /// retransmit RTP packets in response to a NACK." A request for a packet whose
  /// retransmission the receiver got crossed that retransmission on the way (the receiver
  /// asks again while the packet is missing, and it waited in the path's queue): it is not
  /// answered. One whose retransmission was lost is answered at once.
  fn repairs_reported(
    &mut self,
    now: Instant,
    report: &crate::RetransmissionsReported,
  ) {
    self.repairs_reported = true;
    // The clock first: a report counts only for what is still remembered at `now`.
    self.expire_repairs(now);
    let mut delivered = Vec::new();
    for reported in &report.received {
      let Some(media) = self.media_ssrc(reported.ssrc) else {
        continue;
      };
      let seq = reported.sequence_number;
      // Of this packet (not an earlier one of the same number), and not known already:
      // a report that comes again does not begin the memory again.
      if let Some(repair) = self.repair(media, seq, now)
        && self.holds(media, seq, repair.packet)
        && reported.sent >= repair.first_made
        && !matches!(repair.state, RepairState::Delivered { .. })
        && let Some(stream) = self.streams.get_mut(&media)
        && stream.repairs.contains_key(seq)
      {
        stream
          .repairs
          .set_state(seq, RepairState::Delivered { reported: now });
        delivered.push((media, seq));
      }
    }
    for reported in &report.lost {
      let Some(media) = self.media_ssrc(reported.ssrc) else {
        continue;
      };
      let seq = reported.sequence_number;
      // The latest retransmission of this packet was lost: asked for again, it is
      // answered. The loss of an earlier one says nothing of the one on its way.
      if let Some(repair) = self.repair(media, seq, now)
        && reported.sent >= repair.made
        && matches!(
          repair.state,
          RepairState::Unreported { .. } | RepairState::Overdue { .. }
        )
        && let Some(stream) = self.streams.get_mut(&media)
      {
        stream.repairs.remove(seq);
      }
    }
    if !delivered.is_empty() {
      let asked = &mut self.pending_asked;
      let octets = &mut self.pending_octets;
      self.pending.retain(|entry| {
        let key = (entry.ssrc, entry.sequence_number);
        let keep = !delivered.contains(&key);
        if !keep {
          asked.remove(&key);
          *octets -= entry.octets;
        }
        keep
      });
    }
    self.release_at = None;
  }

  /// What RFC 8888 congestion control feedback (`CcFeedbackReport`) in `rtcp_packets` says
  /// of the retransmissions: it reports the packets of the RTX stream under their own
  /// sequence numbers, each mapped back to the packet it repaired. The counterpart of the
  /// TWCC sender's [`RetransmissionsReported`](crate::RetransmissionsReported) for streams
  /// whose feedback is RFC 8888.
  fn ccfb_report(
    &self,
    rtcp_packets: &[Box<dyn rtcp::Packet>],
  ) -> crate::RetransmissionsReported {
    let mut report = crate::RetransmissionsReported::default();
    for feedback in rtcp_packets.iter().filter_map(|packet| {
            packet
                .as_any()
                .downcast_ref::<rtcp::transport_feedbacks::cc_feedback_report::CcFeedbackReport>()
        }) {
            let (_, per_stream) = crate::rtpfb::convert::convert_ccfb(feedback);
            for (ssrc, acknowledgements) in per_stream {
                // The RTX stream of one stream, or a FlexFEC repair stream that one or more
                // streams retransmit on (named then by the media SSRC).
                let streams: Vec<(u32, &LocalStream)> = self
                    .streams
                    .iter()
                    .filter_map(|(media, stream)| {
                        if stream.ssrc_rtx == Some(ssrc) {
                            Some((ssrc, &**stream))
                        } else if stream.flexfec.is_some_and(|(fec, _)| fec == ssrc) {
                            Some((*media, &**stream))
                        } else {
                            None
                        }
                    })
                    .collect();
                for acknowledgement in acknowledgements {
                    if let Some((named, &(sequence_number, sent))) =
                        streams.iter().find_map(|(named, stream)| {
                            stream
                                .repairs_by_rtx
                                .get(&acknowledgement.sequence_number)
                                .map(|repair| (*named, repair))
                        })
                    {
                        let reported = crate::ReportedRetransmission {
                            ssrc: named,
                            sequence_number,
                            sent,
                        };
                        if acknowledgement.arrived {
                            report.received.push(reported);
                        } else {
                            report.lost.push(reported);
                        }
                    }
                }
            }
        }
    report
  }

  /// Direct raw-wire RFC 8888 CCFB repair-reporting fast path for `DefaultMediaChain`.
  ///
  /// Returns `true` when any repair was reported and pending requests may have been released.
  pub(crate) fn on_read_raw_ccfb_direct(
    &mut self,
    now: Instant,
    wire: &[u8],
  ) -> bool {
    if !self.streams.values().any(|s| !s.repairs_by_rtx.is_empty()) {
      return false;
    }
    let mut report = crate::RetransmissionsReported::default();
    crate::rtcp_wire::for_each_subpacket(wire, |sub| {
      if sub.pt == crate::rtcp_wire::PT_RTPFB
        && sub.count == crate::rtcp_wire::FMT_CCFB
      {
        crate::rtcp_wire::for_each_ccfb_block(
          sub.body,
          |ssrc, begin_seq, num_reports, metrics| {
            let streams: Vec<(u32, &LocalStream)> = self
              .streams
              .iter()
              .filter_map(|(media, stream)| {
                if stream.ssrc_rtx == Some(ssrc) {
                  Some((ssrc, &**stream))
                } else if stream.flexfec.is_some_and(|(fec, _)| fec == ssrc) {
                  Some((*media, &**stream))
                } else {
                  None
                }
              })
              .collect();
            if streams.is_empty() {
              return;
            }
            for idx in 0..num_reports {
              let word =
                u16::from_be_bytes([metrics[idx * 2], metrics[idx * 2 + 1]]);
              let arrived = (word & 0x8000) != 0;
              let rtx_seq = begin_seq.wrapping_add(idx as u16);
              if let Some((named, &(sequence_number, sent))) =
                streams.iter().find_map(|(named, stream)| {
                  stream
                    .repairs_by_rtx
                    .get(&rtx_seq)
                    .map(|repair| (*named, repair))
                })
              {
                let reported = crate::ReportedRetransmission {
                  ssrc: named,
                  sequence_number,
                  sent,
                };
                if arrived {
                  report.received.push(reported);
                } else {
                  report.lost.push(reported);
                }
              }
            }
          },
        );
      }
    });
    if !report.received.is_empty() || !report.lost.is_empty() {
      self.repairs_reported(now, &report);
      self.release(now);
      return !self.write_queue.is_empty();
    }
    false
  }

  /// Handle a NACK request by queuing retransmissions.
  fn handle_nack(
    &mut self,
    now: Instant,
    nack: &rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack,
  ) {
    // Collect sequence numbers to retransmit
    let mut seqs_to_retransmit = Vec::new();

    for nack_pair in &nack.nacks {
      // Check the base packet ID
      seqs_to_retransmit.push(nack_pair.packet_id);

      // Check each bit in lost_packets bitmap
      for i in 0..16 {
        if nack_pair.lost_packets & (1 << i) != 0 {
          let seq = nack_pair.packet_id.wrapping_add(i + 1);
          seqs_to_retransmit.push(seq);
        }
      }
    }

    let ssrc = nack.media_ssrc;
    // A stream that may not send is not repaired either (RFC 8866 section 6.7.4).
    if self.not_sending.contains(&ssrc) {
      return;
    }
    let resend_interval = resend_interval(self.round_trip_time);
    let Some(stream) = self.streams.get_mut(&ssrc) else {
      return;
    };

    // A NACK may name the same packet in several pairs; resend each once.
    seqs_to_retransmit.sort_unstable();
    seqs_to_retransmit.dedup();
    // Forget suppression entries old enough not to matter.
    stream
      .last_retransmit
      .retain(|_, at| now.saturating_duration_since(*at) < resend_interval);

    // A packet asked for that was written too long ago to be of use
    // (`with_max_repair_age`). For a video stream the repair of everything sent so far
    // is given up and a key frame asked for; an audio packet is simply not retransmitted
    // (`retransmittable`). Only a packet that would be answered counts: one without a
    // repair form (a FEC packet in RED on a stream without RTX, a payload type without
    // an RTX format on a stream that has RTX) is never sent again, so the receiver is
    // not kept waiting for a picture by it, and it is skipped here as it is below.
    if let Some(stream) = self.streams.get(&ssrc)
      && stream.video
      && seqs_to_retransmit.iter().any(|seq| {
        stream
          .sent_at
          .repair_form_in_window(*seq)
          .is_some_and(|form| self.too_old(stream, form, *seq, now))
      })
    {
      self.give_up(now, &[ssrc]);
      return;
    }

    // Every packet asked for joins the requests waiting, oldest request first (one asked
    // for again keeps its place and is asked for afresh), and leaves as the rate limit has
    // room (RFC 4588 section 7): what does not fit now leaves when the window has room.
    for seq in seqs_to_retransmit {
      let Some(stream) = self.streams.get(&ssrc) else {
        return;
      };
      if stream.last_retransmit.contains_key(&seq) {
        continue;
      }
      let Some(octets) = self.retransmittable(stream, seq, now) else {
        continue;
      };
      if self.in_pacer(ssrc, seq, now)
        || self.repeat_state((ssrc, seq), now) == Repeat::Decline
      {
        continue;
      }
      let Some(stream) = self.streams.get(&ssrc) else {
        return;
      };
      let budget = stream.retransmit_budget;
      let Some(packet) = stream.packet(seq) else {
        continue;
      };
      // A request still waiting under this number for a packet since replaced ends here.
      if self
        .pending_asked
        .get(&(ssrc, seq))
        .is_some_and(|(_, waiting)| *waiting != packet)
        && let Some(waiting) = self.pending.iter().position(|waiting| {
          waiting.ssrc == ssrc && waiting.sequence_number == seq
        })
      {
        self.remove_pending(waiting);
      }
      match self.pending_asked.get_mut(&(ssrc, seq)) {
        Some((asked, _)) => *asked = now,
        None => {
          // The budget (one retransmission per original sent) refuses it: not
          // kept, the receiver asks again. Only the rate limit makes a request wait.
          if budget == 0 || self.pending.len() >= MAX_QUEUED_RETRANSMISSIONS {
            break;
          }
          self.pending_asked.insert((ssrc, seq), (now, packet));
          // A stream's oldest packet first, whenever it was asked for: a receiver
          // that plays in order waits for its oldest gap, and a packet asked for
          // again (its repair was lost) would otherwise wait behind every newer one.
          let at = self
            .pending
            .iter()
            .position(|waiting| {
              waiting.ssrc == ssrc
                && waiting.sequence_number.wrapping_sub(seq) < 0x8000
            })
            .unwrap_or(self.pending.len());
          self.pending.insert(
            at,
            PendingRetransmission {
              ssrc,
              sequence_number: seq,
              packet,
              octets,
            },
          );
          self.pending_octets += octets;
        }
      }
    }
    self.release_at = None;
    self.expire_pending(now);
    // The original media is lowered by the reserve before any of these is sent (RFC 4588
    // section 7: "the sender SHOULD NOT send retransmission packets without reducing the
    // packet rate and bitrate of the original stream"); the retransmissions may then use it.
    // A backlog the collapsed path will not carry in time is given up instead (the same
    // section: "If congestion is not kept under control, then retransmission SHOULD NOT
    // be used").
    self.give_up_a_backlog(now);
    self.announce_reserve(now, false);
    self.release(now);
  }
}

/// An RFC 8627 FlexFEC repair stream as the NACK responder sees it: the sequence numbers of
/// its packets, which the responder owns (the FEC encoder's repair packets pass it on their way
/// to the wire and are numbered here, so its retransmissions share one sequence space with
/// them), and the timestamp of its last packet, from which a retransmission's is read.
#[derive(Debug, Default)]
struct FlexFecRepairStream {
  /// The next sequence number; `None` until the first packet (the encoder's first, or, for a
  /// retransmission before any, a start drawn from the repair SSRC: random as the SSRC is,
  /// RFC 3550 section 5.1, and the same in every run of a seeded call).
  next: Option<u16>,
  /// The last packet's instant and RTP timestamp on the repair stream's clock.
  last: Option<(Instant, u32)>,
}

impl FlexFecRepairStream {
  /// The sequence number the next packet on the repair stream takes; `seen` is the one the
  /// encoder gave a packet of its own (the start of the space when nothing came before).
  fn take(&mut self, seen: Option<u16>, ssrc: u32) -> u16 {
    let next = *self
      .next
      .get_or_insert_with(|| seen.unwrap_or((ssrc >> 16) as u16 ^ ssrc as u16));
    self.next = Some(next.wrapping_add(1));
    next
  }
}

/// RFC 8627 section 4.2.2.3, a FlexFEC retransmission packet (R=1, F=0) that carries
/// `original` again on the repair stream: the repair stream's SSRC, payload type, next sequence
/// number and timestamp (its last packet's moved on by the time since, on a 90 kHz clock, or
/// the original's when the stream has sent nothing yet), and as payload the original RTP
/// packet as it was sent ("The retransmission includes the RTP header of the source packet in
/// addition to the payload", section 1.1.7: version 2 reads as R=1 F=0).
fn flexfec_retransmission(
  repair: &mut FlexFecRepairStream,
  now: Instant,
  original_packet: &rtp::Packet,
  ssrc_fec: u32,
  pt_fec: u8,
) -> Option<rtp::Packet> {
  use shared::marshal::Marshal;
  let mut source = original_packet.clone();
  source.header.version = 2;
  source.header.padding = false;
  source.header.padding_size = 0;
  let payload = source.marshal().ok()?.freeze();
  let timestamp =
    repair
      .last
      .map_or(original_packet.header.timestamp, |(at, ts)| {
        let ticks =
          now.saturating_duration_since(at).as_nanos() * 90_000 / 1_000_000_000;
        ts.wrapping_add(ticks as u32)
      });
  repair.last = Some((now, timestamp));
  Some(rtp::Packet {
    header: rtp::header::Header {
      version: 2,
      payload_type: pt_fec,
      sequence_number: repair.take(None, ssrc_fec),
      timestamp,
      ssrc: ssrc_fec,
      ..Default::default()
    },
    payload,
  })
}

/// The FlexFEC repair stream (SSRC, payload type) a stream's retransmissions go to: one that
/// negotiated RFC 8627 FlexFEC and no RTX (section 1.1.7).
fn flexfec_retransmission_stream(info: &StreamInfo) -> Option<(u32, u8)> {
  if info.ssrc_rtx.is_some() || !info.fec_is_flexfec() {
    return None;
  }
  Some((info.ssrc_fec?, info.payload_type_fec?))
}

/// The RTX packet (RFC 4588 section 4) that carries `original` again: the RTX SSRC and
/// payload type, the next sequence number of the RTX stream, and the original sequence number
/// ahead of the payload.
fn rtx_packet(
  rtx_sequence_number: &mut u16,
  rid_extension_ids: (Option<u8>, Option<u8>),
  identifiers: &[(u8, bytes::Bytes)],
  original_packet: &rtp::Packet,
  ssrc_rtx: u32,
  pt_rtx: u8,
) -> rtp::Packet {
  let (rid_extension_id, repaired_rid_extension_id) = rid_extension_ids;
  let original_seq = original_packet.header.sequence_number;
  let mut rtx_payload = Vec::with_capacity(2 + original_packet.payload.len());
  rtx_payload.extend_from_slice(&original_seq.to_be_bytes());
  rtx_payload.extend_from_slice(&original_packet.payload);

  let rtx_seq = *rtx_sequence_number;
  *rtx_sequence_number = rtx_sequence_number.wrapping_add(1);

  // RFC 4588 4: the RTX packet carries the original's header "as is" apart from the SSRC,
  // payload type and sequence number, so its CSRCs and header extensions (audio level,
  // abs-send-time, mid, ...) go with it. Building a fresh header used to drop them. Version
  // is set explicitly: a buffered packet built with a defaulted header is version 0, which
  // receivers discard on arrival. Padding is not carried: the RTX payload is the original
  // payload alone.
  let mut header = original_packet.header.clone();
  header.version = 2;
  header.ssrc = ssrc_rtx;
  header.payload_type = pt_rtx;
  header.sequence_number = rtx_seq;
  header.padding = false;
  header.padding_size = 0;
  // RFC 7941 section 4.2.4.1: the stream's MID and RID go on every RTX packet, also when the
  // original went without them (its stream was acknowledged).
  for (id, value) in identifiers {
    if header.get_extension_ref(*id).is_none() {
      let _ = header.set_extension_upgrading_slice(*id, value);
    }
  }
  // RFC 8852 3.2: a repair packet names the stream it repairs with the repaired-RID, not
  // the RID, so a receiver never takes the RTX SSRC for a simulcast layer of its own.
  if let Some(rid_id) = rid_extension_id
    && let Some(rid) = header.get_extension(rid_id)
  {
    let _ = header.del_extension(rid_id);
    if let Some(repaired_id) = repaired_rid_extension_id {
      let _ = header.set_extension(repaired_id, rid);
    }
  }

  rtp::Packet {
    header,
    payload: rtx_payload.into(),
  }
}

/// A padding-only packet of the RTX stream (a bandwidth probe): `template`'s header on the RTX
/// SSRC and payload type with the next RTX sequence number, no payload, and
/// [`PROBE_PADDING_OCTETS`] of padding.
fn padding_packet(
  rtx_sequence_number: &mut u16,
  rid_extension_ids: (Option<u8>, Option<u8>),
  identifiers: &[(u8, bytes::Bytes)],
  template: &rtp::Packet,
  ssrc_rtx: u32,
  pt_rtx: u8,
) -> rtp::Packet {
  let (rid_extension_id, repaired_rid_extension_id) = rid_extension_ids;
  let rtx_seq = *rtx_sequence_number;
  *rtx_sequence_number = rtx_sequence_number.wrapping_add(1);

  let mut header = template.header.clone();
  header.version = 2;
  header.ssrc = ssrc_rtx;
  header.payload_type = pt_rtx;
  header.sequence_number = rtx_seq;
  header.marker = false;
  header.padding = true;
  header.padding_size = PROBE_PADDING_OCTETS;
  for (id, value) in identifiers {
    if header.get_extension_ref(*id).is_none() {
      let _ = header.set_extension_upgrading_slice(*id, value);
    }
  }
  if let Some(rid_id) = rid_extension_id
    && let Some(rid) = header.get_extension(rid_id)
  {
    let _ = header.del_extension(rid_id);
    if let Some(repaired_id) = repaired_rid_extension_id {
      let _ = header.set_extension(repaired_id, rid);
    }
  }

  rtp::Packet {
    header,
    payload: bytes::Bytes::new(),
  }
}

impl NackResponderInterceptor {
  /// Direct fast path for an RTT measurement from `RtcpSession`.
  pub(crate) fn on_rtt_direct(&mut self, rtt: Duration) {
    self.round_trip_time = Some(rtt);
    self.release_at = None;
  }

  /// Returns `true` when `handle_timeout(now)` has pending retransmissions, active reserve,
  /// or remembered repairs to expire.
  pub(crate) fn needs_timeout(&mut self, now: Instant) -> bool {
    !self.pending.is_empty()
      || self.announced_reserve > 0.0
      || self.poll_timeout().is_some_and(|t| t <= now)
      || self.streams.values().any(|s| !s.repairs_order.is_empty())
  }

  /// Direct fast path for a steady-state outbound RTP packet with empty attributes.
  ///
  /// Returns `false` if FlexFEC repair numbering or pending NACK retransmission release
  /// requires the full `handle_write` path.
  pub(crate) fn on_write_rtp_direct(
    &mut self,
    now: Instant,
    rtp_packet: &rtp::Packet,
    wire_len: usize,
  ) -> bool {
    if !self.flexfec_repair.is_empty()
      || !self.pending.is_empty()
      || self.announced_reserve > 0.0
    {
      return false;
    }
    self.originals.expire(now);
    self.originals.add(now, wire_len);
    if let Some(stream) = self.streams.get_mut(&rtp_packet.header.ssrc) {
      if !rtp_packet.header.extensions.is_empty() {
        for id in [stream.mid_extension_id, stream.rid_extension_id]
          .into_iter()
          .flatten()
        {
          if let Some(value) = rtp_packet.header.get_extension_ref(id) {
            match stream
              .identifiers
              .iter_mut()
              .find(|(known, _)| *known == id)
            {
              Some(entry) => {
                if entry.1.as_ref() != value {
                  entry.1 = bytes::Bytes::copy_from_slice(value);
                }
              }
              None => stream
                .identifiers
                .push((id, bytes::Bytes::copy_from_slice(value))),
            }
          }
        }
      }
      let max_age = Self::effective_max_age(
        self.max_repair_age,
        self.max_packet_age,
        &self.local_rtx_times,
        stream,
      );
      let sent_at = &stream.sent_at;
      stream
        .send_buffer
        .add_cloned_with_live(rtp_packet, |old_seq| match max_age {
          Some(limit) => {
            sent_at.age(old_seq, now).is_some_and(|age| age <= limit)
          }
          None => true,
        });
      let repair_form = stream.repair_form(rtp_packet);
      stream.last_sent = Some((rtp_packet.header.sequence_number, now));
      stream.written += 1;
      if let Some((held, serial)) = stream.sent_at.insert(
        rtp_packet.header.sequence_number,
        now,
        stream.written,
        repair_form,
      ) {
        stream.repairs.written_over(held, serial);
      }
      stream.retransmit_budget =
        (stream.retransmit_budget + 1).min(stream.retransmit_budget_max);
    }
    self.release_at = None;
    true
  }

  /// Direct fast path for a `TargetBitrateChanged` update from `CongestionControl` in
  /// `DefaultMediaChain`, returning `(effective_target_bps, wrote_any)`.
  pub(crate) fn on_target_bitrate_direct(
    &mut self,
    now: Instant,
    mut bits_per_second: f64,
    minimum_bps: Option<f64>,
    pause: Option<crate::PacerPause>,
  ) -> (f64, bool) {
    if bits_per_second.is_finite() && bits_per_second >= 0.0 {
      self.target_bps = Some(bits_per_second);
      self.minimum_bps = minimum_bps.filter(|m| m.is_finite());
      self.release_at = None;
    }
    self.paused = pause.is_some();
    if let Some(pause) = pause
      && pause.target_bits_per_second.is_finite()
      && pause.target_bits_per_second >= 0.0
    {
      self.target_bps = Some(pause.target_bits_per_second);
    }
    if let Some(target) = self.target_bps {
      self.note_target(now, target);
      self.give_up_a_backlog(now);
    }
    self.release(now);
    self.announce_reserve(now, false);
    if self.announced_reserve > 0.0 {
      let (reserve, minimum) =
        (self.announced_reserve, self.minimum_bps.unwrap_or(0.0));
      bits_per_second = media_target(bits_per_second, reserve, minimum);
    }
    (bits_per_second, !self.write_queue.is_empty())
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for NackResponderInterceptor {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
    let now = msg.now;
    let announced_before = self.announced_reserve;
    // The congestion controller's target, which the retransmissions are held to.
    let carries_target =
      if let Some(Attribute::TargetBitrateChanged { bits_per_second }) =
        msg.message.get(&Attribute::TargetBitrateChanged {
          bits_per_second: 0.0,
        })
      {
        if bits_per_second.is_finite() && *bits_per_second >= 0.0 {
          self.target_bps = Some(*bits_per_second);
          self.minimum_bps = msg
            .message
            .custom::<MinimumTarget>()
            .map(|minimum| minimum.bits_per_second)
            .filter(|minimum| minimum.is_finite());
          self.release_at = None;
        }
        true
      } else {
        false
      };

    // The round trip the RTCP session measured: the reserve's horizon.
    if let Some(crate::RtcpSessionEvent::RoundTripTime { rtt, .. }) =
      msg.message.custom::<crate::RtcpSessionEvent>()
    {
      self.round_trip_time = Some(*rtt);
      self.release_at = None;
    }

    // While the pacer tells the source to pause, the target on the packet is zero and the
    // congestion controller's rides with it: the rate the retransmissions are held to.
    if carries_target {
      let pause = msg.message.custom::<crate::PacerPause>().copied();
      self.paused = pause.is_some();
      if let Some(pause) = pause
        && pause.target_bits_per_second.is_finite()
        && pause.target_bits_per_second >= 0.0
      {
        self.target_bps = Some(pause.target_bits_per_second);
      }
    }

    if carries_target && let Some(target) = self.target_bps {
      self.note_target(now, target);
      // The target fell under what the waiting repairs need.
      self.give_up_a_backlog(now);
    }

    // Retransmissions that left the pacer (or were dropped there).
    if let Some(notice) = msg.message.custom::<crate::RetransmissionsLeft>() {
      let notice = notice.clone();
      self.retransmissions_left(now, &notice);
    }

    // What RFC 8888 feedback reports on the RTX streams: read here, where the sequence
    // number each RTX packet was given is known.
    if let Packet::Rtcp(ref rtcp_packets) = msg.message.packet {
      let report = self.ccfb_report(rtcp_packets);
      if !report.received.is_empty() || !report.lost.is_empty() {
        self.repairs_reported(now, &report);
        self.release(now);
      }
    }

    // What transport-wide feedback reported on the retransmissions.
    if let Some(report) = msg.message.custom::<crate::RetransmissionsReported>()
    {
      let report = report.clone();
      self.repairs_reported(now, &report);
      // A request held for a retransmission now reported lost leaves at once.
      self.release(now);
    }

    // Packets the pacer (wire-ward of here) discarded: never resent.
    if let Some(discard) = msg.message.custom::<crate::PacerDiscard>() {
      let discard = discard.clone();
      self.forget_discarded(&discard);
    }

    // The pacer gave its queue up at a collapse: nothing sent before is repaired.
    if let Some(flush) = msg.message.custom::<crate::PacerFlush>() {
      let flush = flush.clone();
      self.forget_flushed(&flush);
    }

    // A probe cluster the congestion controller asks for: fill it.
    if let Some(request) = msg.message.custom::<ProbeRequest>().copied() {
      let session = crate::RtpSession::of(&msg.message);
      let fill = msg
        .message
        .custom::<crate::ProbeFill>()
        .filter(|fill| fill.cluster == request.cluster)
        .map(|fill| fill.octets);
      self.fill_probe(now, &request, fill, session);
    }

    // Process NACK packets
    if let Packet::Rtcp(ref rtcp_packets) = msg.message.packet {
      for rtcp_packet in rtcp_packets {
        if let Some(nack) = rtcp_packet
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>()
                {
                    self.handle_nack(now, nack);
                }
        // A key-frame request (PLI, RFC 4585 6.3.1; FIR, RFC 5104 4.3.1): the receiver
        // decodes the video stream again from the next key frame, and the packets it
        // asked for before are of no use to it (RFC 4588 7: the sender may "selectively
        // retransmit only the packets that it deems important"). Those still waiting
        // for room are dropped, so the room goes to the key frame's repairs.
        let any = rtcp_packet.as_any();
        let ssrcs: Vec<u32> = if let Some(pli) = any
                    .downcast_ref::<rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication>()
                {
                    vec![pli.media_ssrc]
                } else if let Some(fir) = any
                    .downcast_ref::<rtcp::payload_feedbacks::full_intra_request::FullIntraRequest>()
                {
                    fir.fir.iter().map(|entry| entry.ssrc).collect()
                } else {
                    Vec::new()
                };
        for ssrc in ssrcs {
          self.drop_waiting_requests(ssrc);
        }
      }
    }
    if carries_target {
      // A new target may leave room for what waits.
      self.release(now);
    }

    // The application's target is the controller's less the reserve (RFC 4588 section
    // 7): lowered on the packet that carries it, or announced on a carrier of its own when
    // only the reserve moved.
    if !carries_target
      && self.announced_reserve != announced_before
      && let Some(target_bps) = self.target_bps
    {
      // Moved while the NACK was read: the application hears of it here.
      let carrier =
        self.target_carrier(now, target_bps, self.announced_reserve);
      self.read_queue.push_back(carrier);
    }
    self.announce_reserve(now, !carries_target);
    if carries_target && self.announced_reserve > 0.0 {
      let (reserve, minimum) =
        (self.announced_reserve, self.minimum_bps.unwrap_or(0.0));
      for attribute in &mut msg.message.attributes {
        if let Attribute::TargetBitrateChanged { bits_per_second } = attribute {
          *bits_per_second = media_target(*bits_per_second, reserve, minimum);
        }
      }
    }

    crate::enqueue(&mut self.read_queue, msg);

    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    self.read_queue.pop_front()
  }

  fn handle_write(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
    // A packet of a FlexFEC repair stream this responder retransmits on (the encoder's
    // repair packets): numbered in the one sequence space the retransmissions share.
    if let Packet::Rtp(packet) = &mut msg.message.packet
      && let Some(repair) = self.flexfec_repair.get_mut(&packet.header.ssrc)
    {
      packet.header.sequence_number =
        repair.take(Some(packet.header.sequence_number), packet.header.ssrc);
      repair.last = Some((msg.now, packet.header.timestamp));
    }
    if let Some(assignment) =
      msg.message.custom::<crate::RtpSessionAssignment>()
    {
      for ssrc in &assignment.ssrcs {
        self.sessions.insert(*ssrc, assignment.session);
      }
    }
    if let Some(filler) =
      msg.message.custom::<crate::cc::probe::FecProbeFiller>()
    {
      self.fec_probe_streams.insert(filler.ssrc);
    }
    // How much of a cluster left to it the FEC encoder filled: the rest is padded. The
    // carrier ends here.
    if let Some(filled) = msg
      .message
      .custom::<crate::cc::probe::FecProbeFilled>()
      .copied()
    {
      self.fec_probe_filled(msg.now, &filled);
      return Ok(());
    }
    // Streams that may not send from now on: what was sent of them is forgotten, so that
    // nothing of it is sent again, now or once they send again.
    if let Some(notice) = msg.message.custom::<crate::StreamsNotSending>() {
      let stopped: Vec<u32> = notice
        .ssrcs
        .iter()
        .copied()
        .filter(|ssrc| !self.not_sending.contains(ssrc))
        .collect();
      self.not_sending = notice.ssrcs.iter().copied().collect();
      self.forget_streams(&stopped);
    }
    if let Some(super::NackControl::LocalRtxTime {
      payload_type_rtx,
      rtx_time,
    }) = msg.message.custom::<super::NackControl>()
    {
      match rtx_time {
        Some(rtx_time) => {
          self.local_rtx_times.insert(*payload_type_rtx, *rtx_time)
        }
        None => self.local_rtx_times.remove(payload_type_rtx),
      };
    }
    // Every original packet counts against the target (RFC 4588 section 7), whether or
    // not its stream is repaired.
    if let Packet::Rtp(ref rtp_packet) = msg.message.packet
      && !msg.message.has(&Attribute::Retransmission)
    {
      self.originals.expire(msg.now);
      self.originals.add(msg.now, rtp_packet.marshal_size());
    }
    // Buffer outgoing RTP packets
    if let Packet::Rtp(ref rtp_packet) = msg.message.packet
      && let Some(stream) = self.streams.get_mut(&rtp_packet.header.ssrc)
    {
      for id in [stream.mid_extension_id, stream.rid_extension_id]
        .into_iter()
        .flatten()
      {
        if let Some(value) = rtp_packet.header.get_extension_ref(id) {
          match stream
            .identifiers
            .iter_mut()
            .find(|(known, _)| *known == id)
          {
            Some(entry) => {
              if entry.1.as_ref() != value {
                entry.1 = bytes::Bytes::copy_from_slice(value);
              }
            }
            None => stream
              .identifiers
              .push((id, bytes::Bytes::copy_from_slice(value))),
          }
        }
      }
      let max_age = Self::effective_max_age(
        self.max_repair_age,
        self.max_packet_age,
        &self.local_rtx_times,
        stream,
      );
      let sent_at = &stream.sent_at;
      stream
        .send_buffer
        .add_cloned_with_live(rtp_packet, |old_seq| match max_age {
          Some(limit) => sent_at
            .age(old_seq, msg.now)
            .is_some_and(|age| age <= limit),
          None => true,
        });
      let repair_form = stream.repair_form(rtp_packet);
      stream.last_sent = Some((rtp_packet.header.sequence_number, msg.now));
      stream.written += 1;
      if let Some((held, serial)) = stream.sent_at.insert(
        rtp_packet.header.sequence_number,
        msg.now,
        stream.written,
        repair_form,
      ) {
        // What is remembered of that packet's repair no longer has a packet.
        stream.repairs.written_over(held, serial);
      }
      stream.retransmit_budget =
        (stream.retransmit_budget + 1).min(stream.retransmit_budget_max);
    }
    if matches!(msg.message.packet, Packet::Rtp(_)) {
      self.release_at = None;
      if !self.pending.is_empty() {
        // The budget may have room again.
        self.release(msg.now);
      }
      if !self.pending.is_empty() || self.announced_reserve > 0.0 {
        self.announce_reserve(msg.now, true);
      }
    }

    crate::enqueue(&mut self.write_queue, msg);

    Ok(())
  }

  fn poll_write(&mut self) -> Option<TaggedPacket> {
    // First drain retransmitted packets
    let packet = self.write_queue.pop_front()?;
    if packet.message.has(&Attribute::Retransmission) {
      self.retransmissions_queued =
        self.retransmissions_queued.saturating_sub(1);
    }
    Some(packet)
  }

  fn handle_timeout(&mut self, now: Instant) -> Result<(), Self::Error> {
    // What is remembered of retransmissions ends by this clock, with or without a
    // request or a report to end it.
    self.expire_repairs(now);
    if !self.pending.is_empty() || self.announced_reserve > 0.0 {
      // Worked out afresh: a deadline that passed without a change must not be handed
      // back again (a driver would spin on it).
      self.release_at = None;
      self.expire_pending(now);
      self.give_up_a_backlog(now);
      self.release(now);
      self.announce_reserve(now, true);
    }
    Ok(())
  }

  /// Due at once while packets wait in the write queue. A retransmission or a probe cluster's
  /// padding is made on the read leg (a NACK, a [`ProbeRequest`]), which a driver reaches
  /// after its `poll_write` (`poll_write`, `poll_event`, `poll_read`, then `poll_timeout`
  /// and sleep, as the crate's event loop has it): without a deadline the packets would wait
  /// for whatever wakes the driver next, a timer or an incoming datagram, which can be a
  /// long time on a connection with little traffic. The deadline is the instant they were
  /// made, so the driver's `handle_timeout` and the `poll_write` after it take them out at
  /// once; it is gone when the queue is drained.
  ///
  /// A retransmission the rate limit holds back is not in the write queue: its deadline is
  /// the instant the limit next has room for it ([`Self::next_release`]), never earlier (a
  /// driver woken at once would spin), and the same for a waiting request running out and
  /// the reserve falling back to zero.
  fn poll_timeout(&mut self) -> Option<Self::Time> {
    let queued = self.write_queue.front().map(|packet| packet.now);
    queued.into_iter().chain(self.next_release()).min()
  }
}

impl Interceptor for NackResponderInterceptor {
  /// Its output is queued by the calls into it.
  fn idle_until_called(&self) -> bool {
    true
  }

  fn read_quiescent(&self) -> bool {
    self.read_queue.is_empty()
  }

  fn write_quiescent(&self) -> bool {
    self.write_queue.is_empty()
  }

  fn bind_local_stream(&mut self, info: &StreamInfo) {
    if stream_supports_nack(info)
      && let Some(send_buffer) = SendBuffer::new(self.size)
    {
      // RFC 4588 4: the initial sequence number of the retransmission stream is random
      // (RFC 3550 5.1), and the stream is the RTX SSRC's, not the binding's: a stream
      // bound again continues where the SSRC left off.
      let rtx_sequence_number = info
        .ssrc_rtx
        .and_then(|ssrc_rtx| self.rtx_sequence_numbers.get(&ssrc_rtx).copied())
        .unwrap_or_else(shared::random::random::<u16>);
      self.streams.insert(
        info.ssrc,
        Box::new(LocalStream {
          send_buffer,
          ssrc_rtx: info.ssrc_rtx,
          payload_type_rtx: info.payload_type_rtx,
          payload_type: info.payload_type,
          rtx_payload_types: section_rtx_payload_types(info),
          fec_in_red: section_fec_in_red(info),
          rtx_sequence_number,
          last_sent: None,
          last_retransmit: BTreeMap::new(),
          rid_extension_id: extension_id(info, RTP_STREAM_ID_URI),
          repaired_rid_extension_id: extension_id(
            info,
            REPAIRED_RTP_STREAM_ID_URI,
          ),
          mid_extension_id: extension_id(info, MID_URI),
          identifiers: Vec::new(),
          retransmit_budget: usize::from(self.size),
          retransmit_budget_max: usize::from(self.size),
          sent_at: SentLog::new(self.size),
          written: 0,
          repairs: Repairs::default(),
          repairs_by_rtx: BTreeMap::new(),
          repairs_order: VecDeque::new(),
          video: !info.mime_type.to_ascii_lowercase().starts_with("audio/"),
          probe_template: None,
          flexfec: flexfec_retransmission_stream(info),
        }),
      );
      if let Some((ssrc_fec, _)) = flexfec_retransmission_stream(info) {
        self.flexfec_repair.entry(ssrc_fec).or_default();
      }
    }
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    self.fec_probe_streams.remove(&info.ssrc);
    let before = self.pending.len();
    let asked = &mut self.pending_asked;
    let octets = &mut self.pending_octets;
    self.pending.retain(|entry| {
      let drop_entry = entry.ssrc == info.ssrc;
      if drop_entry {
        asked.remove(&(entry.ssrc, entry.sequence_number));
        *octets -= entry.octets;
      }
      !drop_entry
    });
    if self.pending.len() != before {
      self.release_at = None;
    }
    if !self.write_queue.is_empty() {
      let mut kept = VecDeque::with_capacity(self.write_queue.len());
      for packet in std::mem::take(&mut self.write_queue) {
        let is_unbound = matches!(
            &packet.message.packet,
            Packet::Rtp(rtp)
                if rtp.header.ssrc == info.ssrc
                    || info.ssrc_rtx == Some(rtp.header.ssrc)
                    || info.ssrc_fec == Some(rtp.header.ssrc)
        );
        if is_unbound {
          if packet.message.has(&Attribute::Retransmission) {
            self.retransmissions_queued =
              self.retransmissions_queued.saturating_sub(1);
          }
        } else {
          kept.push_back(packet);
        }
      }
      self.write_queue = kept;
    }
    if let Some(stream) = self.streams.remove(&info.ssrc)
      && let Some(ssrc_rtx) = stream.ssrc_rtx
    {
      if self.rtx_sequence_numbers.len() >= MAX_REMEMBERED_RTX_SSRCS
        && !self.rtx_sequence_numbers.contains_key(&ssrc_rtx)
      {
        self.rtx_sequence_numbers.clear();
      }
      self
        .rtx_sequence_numbers
        .insert(ssrc_rtx, stream.rtx_sequence_number);
    }
  }

  fn bind_remote_stream(&mut self, _info: &StreamInfo) {}

  fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack;
  use rtcp::transport_feedbacks::transport_layer_nack::nack_pairs_from_sequence_numbers;

  use super::*;
  use crate::stream_info::RTCPFeedback;

  const SSRC: u32 = 0x1234;
  const RTX_SSRC: u32 = 0x5678;
  const SIZE: u16 = 64;

  /// A B-tree node holds room for eleven values however few there are: the streams are held
  /// behind a pointer, so a connection's few streams take a small node (it was about 6 KB
  /// with the streams inline).
  #[test]
  fn the_streams_are_held_behind_a_pointer() {
    fn value_size<K, V>(_: &BTreeMap<K, V>) -> usize {
      std::mem::size_of::<V>()
    }
    let responder = NackResponderBuilder::new().build();
    assert_eq!(value_size(&responder.streams), std::mem::size_of::<usize>());
  }

  fn responder() -> NackResponderInterceptor {
    let mut responder = NackResponderBuilder::new()
      .with_size(SIZE)
      .with_rate_limit(RetransmissionRateLimit::Unlimited)
      .build();
    responder.bind_local_stream(&StreamInfo {
      ssrc: SSRC,
      ssrc_rtx: Some(RTX_SSRC),
      payload_type_rtx: Some(97),
      payload_type: 96,
      rtcp_feedback: vec![RTCPFeedback {
        typ: "nack".to_string(),
        parameter: String::new(),
      }],
      ..Default::default()
    });
    responder
  }

  fn tagged(now: Instant, message: AttributedPacket) -> TaggedPacket {
    TaggedPacket {
      now,
      transport: TransportContext::default(),
      message,
    }
  }

  fn original(
    responder: &mut NackResponderInterceptor,
    now: Instant,
    sequence_number: u16,
  ) {
    let packet = rtp::Packet {
      header: rtp::header::Header {
        version: 2,
        payload_type: 96,
        sequence_number,
        ssrc: SSRC,
        ..Default::default()
      },
      payload: vec![0u8; 100].into(),
    };
    responder
      .handle_write(tagged(now, AttributedPacket::new(Packet::Rtp(packet))))
      .unwrap();
  }

  /// The sizes of everything the responder remembers of repairs and requests.
  fn remembered(responder: &NackResponderInterceptor) -> [usize; 5] {
    let stream = &responder.streams[&SSRC];
    [
      stream.repairs.len(),
      stream.repairs_by_rtx.len(),
      stream.repairs_order.len(),
      responder.pending.len(),
      responder.pending_asked.len(),
    ]
  }

  /// A receiver that asks for everything, over and over, and reports whatever it likes of
  /// the retransmissions (received, lost, both, for packets retransmitted or not, with any
  /// instant) cannot make the responder remember more than its send buffer has places:
  /// what is kept of repairs is at most one entry per packet held. And the engine's clock
  /// alone empties it: with no further request or report, a timeout past the longest
  /// memory leaves nothing.
  #[test]
  fn requests_and_reports_without_end_do_not_grow_what_is_remembered() {
    let mut responder = responder();
    let base = Instant::now();
    let size = usize::from(SIZE);
    let mut now = base;
    let mut most = 0;
    // Reports come and a pacer is there, so every state is in use. From step 10 000 the
    // pacer says nothing more, and from step 20 000 no report comes either: every
    // retransmission then stays "in the pacer", the one state kept for whatever packet has
    // the number, for four seconds (8 000 steps) while the buffer turns over every 64.
    for step in 0..30_000u32 {
      now = base + Duration::from_micros(500) * step;
      let sequence_number = step as u16;
      original(&mut responder, now, sequence_number);
      // Ask for the whole buffer, and for numbers far outside it.
      let mut asked: Vec<u16> = (0..SIZE)
        .map(|back| sequence_number.wrapping_sub(back))
        .collect();
      asked.extend(
        (0..SIZE).map(|far| sequence_number.wrapping_add(0x4000 + far * 97)),
      );
      asked.sort_unstable();
      responder
        .handle_read(tagged(
          now,
          AttributedPacket::new(Packet::Rtcp(vec![Box::new(
            TransportLayerNack {
              sender_ssrc: 1,
              media_ssrc: SSRC,
              nacks: nack_pairs_from_sequence_numbers(&asked),
            },
          )])),
        ))
        .unwrap();
      // Reports on every sequence number there is, a different mix each time.
      let reported = |sequence_number: u16| crate::ReportedRetransmission {
        ssrc: RTX_SSRC,
        sequence_number,
        sent: now,
      };
      let numbers = (0..512u16)
        .map(|index| index.wrapping_mul(128).wrapping_add(step as u16));
      let report = match step % 3 {
        0 => crate::RetransmissionsReported {
          received: numbers.map(reported).collect(),
          lost: vec![],
        },
        1 => crate::RetransmissionsReported {
          received: vec![],
          lost: numbers.map(reported).collect(),
        },
        _ => crate::RetransmissionsReported {
          received: asked.iter().copied().map(reported).collect(),
          lost: asked.iter().copied().map(reported).collect(),
        },
      };
      let mut message = AttributedPacket::new(Packet::Rtcp(vec![]))
        .with(Attribute::Custom(Arc::new(report)));
      if step < 10_000 && step % 7 == 0 {
        // The pacer's notices, as arbitrary.
        message.add(Attribute::Custom(Arc::new(crate::RetransmissionsLeft {
          departed: asked.iter().map(|seq| (RTX_SSRC, *seq)).collect(),
          dropped: vec![(RTX_SSRC, sequence_number)],
        })));
      }
      if step < 20_000 {
        responder.handle_read(tagged(now, message)).unwrap();
      }
      while responder.poll_write().is_some() {}
      while responder.poll_read().is_some() {}
      let [repairs, by_rtx, order, pending, asked] = remembered(&responder);
      assert!(
        repairs <= size && by_rtx <= size && order <= size,
        "step {step}: {repairs} repairs, {by_rtx} RTX numbers ({order}) remembered, \
                 the buffer holds {size}"
      );
      assert!(pending <= MAX_QUEUED_RETRANSMISSIONS && asked == pending);
      most = most.max(repairs);
    }
    assert!(
      most > size / 2,
      "most of the buffer's places were remembered at some point: {most} of {size}"
    );
    // Nothing more arrives. The clock alone:
    responder
      .handle_timeout(now + Duration::from_secs(30))
      .unwrap();
    assert_eq!([0; 5], remembered(&responder));
  }

  /// A responder with a send buffer of `size` places, retransmitting without a rate limit.
  fn responder_of(size: u16) -> NackResponderInterceptor {
    let mut responder = NackResponderBuilder::new()
      .with_size(size)
      .with_rate_limit(RetransmissionRateLimit::Unlimited)
      .build();
    responder.bind_local_stream(&StreamInfo {
      ssrc: SSRC,
      ssrc_rtx: Some(RTX_SSRC),
      payload_type_rtx: Some(97),
      payload_type: 96,
      rtcp_feedback: vec![RTCPFeedback {
        typ: "nack".to_string(),
        parameter: String::new(),
      }],
      ..Default::default()
    });
    responder
  }

  fn nack_of(now: Instant, asked: &[u16]) -> TaggedPacket {
    tagged(
      now,
      AttributedPacket::new(Packet::Rtcp(vec![Box::new(TransportLayerNack {
        sender_ssrc: 1,
        media_ssrc: SSRC,
        nacks: nack_pairs_from_sequence_numbers(asked),
      })])),
    )
  }

  /// One datagram with a NACK of its own for each of `asked` (a compound RTCP packet).
  fn nacks_of(now: Instant, asked: impl Iterator<Item = u16>) -> TaggedPacket {
    tagged(
      now,
      AttributedPacket::new(Packet::Rtcp(
        asked
          .map(|seq| {
            Box::new(TransportLayerNack {
              sender_ssrc: 1,
              media_ssrc: SSRC,
              nacks: nack_pairs_from_sequence_numbers(&[seq]),
            }) as Box<dyn rtcp::Packet>
          })
          .collect(),
      )),
    )
  }

  fn expiry_visits(responder: &NackResponderInterceptor) -> u64 {
    responder.streams[&SSRC].repairs.expiry_visits
  }

  /// With what is remembered of repairs filling every place of a 1024-packet send buffer, a
  /// datagram of 75 NACKs (about what a 1200-byte compound RTCP packet holds) and timeouts
  /// cost expiry no pass over that memory: an entry is visited when it ends or changes state,
  /// and only then. Each NACK and each timeout used to visit every entry (review perf-1 H2:
  /// about 22 us an answer, 75 x 1024 visits a datagram).
  #[test]
  fn expiry_visits_an_entry_only_when_it_ends_or_changes_state_however_many_nacks_come()
   {
    const SIZE: u16 = 1024;
    let mut responder = responder_of(SIZE);
    let base = Instant::now();
    let at = |ms: u64| base + Duration::from_millis(ms);
    for seq in 0..SIZE {
      original(&mut responder, at(0), seq);
    }
    while responder.poll_write().is_some() {}
    // Every packet asked for and retransmitted: a repair remembered in every place.
    for chunk in (0..SIZE).collect::<Vec<_>>().chunks(64) {
      responder.handle_read(nack_of(at(10), chunk)).unwrap();
      while responder.poll_write().is_some() {}
    }
    let remembered = responder.streams[&SSRC].repairs.len();
    assert_eq!(
      usize::from(SIZE),
      remembered,
      "precondition: the memory is full"
    );

    let before = expiry_visits(&responder);
    // 75 NACKs in one datagram, eight times, and timeouts between them: nothing ends.
    for round in 0..8u16 {
      responder
        .handle_read(nacks_of(
          at(20 + u64::from(round)),
          (0..75).map(|i| (i * 13 + round) % SIZE),
        ))
        .unwrap();
      responder.handle_timeout(at(20 + u64::from(round))).unwrap();
      while responder.poll_write().is_some() {}
    }
    assert_eq!(
      usize::from(SIZE),
      responder.streams[&SSRC].repairs.len(),
      "nothing ended yet"
    );
    let nacks_cost = expiry_visits(&responder) - before;
    assert!(
      nacks_cost == 0,
      "600 NACKs and 8 timeouts visited {nacks_cost} remembered repairs, none of which ended"
    );

    // The clock: past the wait for a report (1 s without a round trip) every entry becomes
    // overdue, past the horizon (4 s) every one ends. Each is visited once for each.
    responder.handle_timeout(at(1_500)).unwrap();
    responder.handle_timeout(at(10_000)).unwrap();
    assert_eq!(0, responder.streams[&SSRC].repairs.len());
    let total = expiry_visits(&responder) - before;
    assert!(
      total <= 2 * u64::from(SIZE),
      "{total} visits to end {SIZE} entries"
    );
  }

  /// What a pass over every entry leaves, computed from a copy: the old `expire_repairs`.
  fn expired_by_a_full_pass(
    responder: &NackResponderInterceptor,
    now: Instant,
  ) -> BTreeMap<u16, Repair> {
    let wait = responder.report_wait();
    let stream = &responder.streams[&SSRC];
    let mut entries: BTreeMap<u16, Repair> = stream
      .repairs
      .iter()
      .map(|(seq, repair)| (*seq, *repair))
      .collect();
    entries.retain(|seq, repair| {
      !NackResponderInterceptor::repair_ended(
        repair,
        held_packet(&stream.sent_at, *seq),
        now,
        wait,
      )
    });
    entries
  }

  /// Expiry leaves exactly what a pass over every entry left, through requests, reports
  /// (received and lost, true and not), the pacer's notices, round trips that move the report
  /// wait, packets written over and timeouts at any instant: checked against a full pass over
  /// a copy before each timeout. And every entry whose packet is no longer held is one expiry
  /// or `retain_held` will find.
  #[test]
  fn expiry_leaves_what_a_pass_over_every_entry_leaves() {
    let mut responder = responder_of(SIZE);
    let base = Instant::now();
    let mut checked = 0;
    let mut removed = 0;
    for step in 0..6_000u32 {
      let now = base + Duration::from_micros(700) * step;
      let seq = step as u16;
      original(&mut responder, now, seq);
      if step % 2 == 0 {
        let asked: Vec<u16> = (1..20u16)
          .map(|back| seq.wrapping_sub(back * 3 + (step as u16 % 5)))
          .collect::<std::collections::BTreeSet<_>>()
          .into_iter()
          .collect();
        responder.handle_read(nack_of(now, &asked)).unwrap();
      }
      let mut message = AttributedPacket::new(Packet::Rtcp(vec![]));
      let reported = |back: u16| crate::ReportedRetransmission {
        ssrc: RTX_SSRC,
        sequence_number: seq.wrapping_sub(back),
        sent: now - Duration::from_millis(u64::from(back % 7) * 20),
      };
      if step % 3 == 1 {
        message.add(Attribute::Custom(Arc::new(
          crate::RetransmissionsReported {
            received: (5..15).map(reported).collect(),
            lost: (15..25).map(reported).collect(),
          },
        )));
      }
      if step % 5 == 2 && step < 4_000 {
        message.add(Attribute::Custom(Arc::new(crate::RetransmissionsLeft {
          departed: (3..30)
            .map(|back| (RTX_SSRC, seq.wrapping_sub(back)))
            .collect(),
          dropped: vec![(RTX_SSRC, seq.wrapping_sub(31))],
        })));
      }
      responder.handle_read(tagged(now, message)).unwrap();
      if step % 400 == 0 {
        // The report wait follows the round trip.
        responder.round_trip_time =
          Some(Duration::from_millis(u64::from(step % 1_200) / 2 + 1));
      }
      while responder.poll_write().is_some() {}
      while responder.poll_read().is_some() {}

      let stream = &responder.streams[&SSRC];
      for (seq, repair) in stream.repairs.iter() {
        if held_packet(&stream.sent_at, *seq) != Some(repair.packet) {
          assert!(
            stream.repairs.written_over.contains(seq)
              || stream.repairs.stale_in_pacer.contains(seq),
            "step {step}: the repair of {seq} has no packet and nothing notes it"
          );
        }
      }
      if step % 7 == 3 {
        // Now and then far ahead, the clock alone ending much.
        let later = now + Duration::from_millis(u64::from(step % 11) * 450);
        let expected = expired_by_a_full_pass(&responder, later);
        let before = responder.streams[&SSRC].repairs.len();
        responder.expire_repairs(later);
        let repairs = &responder.streams[&SSRC].repairs;
        let left: BTreeMap<u16, Repair> = repairs
          .iter()
          .map(|(seq, repair)| (*seq, *repair))
          .collect();
        assert_eq!(expected, left, "step {step}");
        assert!(repairs.consistent(), "step {step}");
        checked += 1;
        removed += before - left.len();
      }
    }
    assert!(
      checked > 800 && removed > 100,
      "{checked} checks, {removed} ended"
    );
  }

  /// What is remembered of a repair ends with the engine's clock at a timeout, with no
  /// request and no report to end it: a retransmission reported received is forgotten four
  /// seconds after the report.
  #[test]
  fn a_timeout_alone_ends_the_memory_of_a_delivered_retransmission() {
    let mut responder = responder();
    let base = Instant::now();
    for sequence_number in 0..10 {
      original(&mut responder, base, sequence_number);
    }
    let at = |milliseconds: u64| base + Duration::from_millis(milliseconds);
    responder
      .handle_read(tagged(
        at(100),
        AttributedPacket::new(Packet::Rtcp(vec![Box::new(
          TransportLayerNack {
            sender_ssrc: 1,
            media_ssrc: SSRC,
            nacks: nack_pairs_from_sequence_numbers(&[3]),
          },
        )])),
      ))
      .unwrap();
    responder
      .handle_read(tagged(
        at(200),
        AttributedPacket::new(Packet::Rtcp(vec![])).with(Attribute::Custom(
          Arc::new(crate::RetransmissionsReported {
            received: vec![crate::ReportedRetransmission {
              ssrc: RTX_SSRC,
              sequence_number: 3,
              sent: at(100),
            }],
            lost: vec![],
          }),
        )),
      ))
      .unwrap();
    let state = |responder: &NackResponderInterceptor| {
      responder.streams[&SSRC]
        .repairs
        .get(3)
        .map(|repair| repair.state)
    };
    assert_eq!(
      Some(RepairState::Delivered { reported: at(200) }),
      state(&responder)
    );
    responder.handle_timeout(at(4_199)).unwrap();
    assert!(state(&responder).is_some(), "1 ms before the memory ends");
    responder.handle_timeout(at(4_200)).unwrap();
    assert_eq!(None, state(&responder));
  }
}
