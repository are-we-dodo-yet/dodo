//! Emits RFC 8888 congestion control feedback for the streams being received.

use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use rtcp::transport_feedbacks::cc_feedback_report::Ecn;
use sansio::Protocol;
use shared::EcnCodepoint;
use shared::TransportContext;
use shared::error::Error;
use shared::marshal::MarshalSize;
use shared::time::SystemInstant;
use shared::time::near_leap_second;

use super::recorder::CcFeedbackRecorder;
use crate::Attribute;
use crate::AttributedPacket;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::cc::feedback_cadence::CongestionFeedbackCadence;
use crate::cc::feedback_cadence::FeedbackCadence;
use crate::stream_info::StreamInfo;
use crate::twcc::flow_ssrcs;

/// How often feedback is sent when no interval is configured.
pub const DEFAULT_INTERVAL: Duration = Duration::from_millis(100);

/// Byte budget for one report, chosen to sit inside a conservative path MTU.
pub const DEFAULT_MAX_REPORT_SIZE: usize = 1200;

/// The least time between a report and an early one (a report sent before the interval because
/// what waits fills it, RFC 8888 section 3.1). Without a floor the arrivals of a remote peer
/// alone decide how often this endpoint sends a 1200-octet report. Five milliseconds allows 200
/// early reports a second, twenty times the default interval's rate; a stream that fills a
/// report faster than that (over 118,000 packets a second at the default report size) has the
/// rest split into a second feedback packet instead.
const MIN_EARLY_REPORT_SPACING: Duration = Duration::from_millis(5);

/// Whether an RFC 8888 report timestamp (the middle 32 bits of an NTP timestamp, RFC 8888
/// section 3.1) falls in the two seconds around the end of a month (RFC 7164 sections 5 and
/// 5.1), read against `local_ntp`, this endpoint's NTP time when the report arrived: the 16
/// bits of seconds the report carries are completed with the high bits of the local time
/// nearest to it, as an RFC 6051 56-bit timestamp is.
pub(crate) fn report_timestamp_near_leap_second(
  report_timestamp: u32,
  local_ntp: u64,
) -> bool {
  let local = i128::from(local_ntp >> 16);
  let period = 1i128 << 32;
  let base = (local & !(period - 1)) | i128::from(report_timestamp);
  let full = [base - period, base, base + period]
    .into_iter()
    .filter(|candidate| *candidate >= 0)
    .min_by_key(|candidate| (candidate - local).abs())
    .unwrap_or(base);
  near_leap_second((full as u64) << 16)
}

/// The RFC 8888 marking for the codepoint a datagram arrived with (`None` is Not-ECT).
fn ecn_of(codepoint: Option<EcnCodepoint>) -> Ecn {
  match codepoint {
    None => Ecn::NotEct,
    Some(EcnCodepoint::Ect0) => Ecn::Ect0,
    Some(EcnCodepoint::Ect1) => Ecn::Ect1,
    Some(EcnCodepoint::Ce) => Ecn::Ce,
  }
}

/// Builder for [`Rfc8888Interceptor`].
///
/// # Example
///
/// ```
/// use rtci_interceptor::{Slot, Registry, Rfc8888Builder};
/// use std::time::Duration;
///
/// let chain = Registry::new()
///     .with(Slot::Rfc8888, Rfc8888Builder::new().with_interval(Duration::from_millis(50)).build())
///     .build();
/// ```
pub struct Rfc8888Builder {
  interval: Duration,
  adaptive_interval: bool,
  cadence: CongestionFeedbackCadence,
  feedback_share: f64,
  max_adaptive_interval: Duration,
  max_report_size: usize,
  sender_ssrc: Option<u32>,
  /// The wall-clock anchor report timestamps derive from (`None`: the process-wide one).
  wall_clock: Option<SystemInstant>,
  /// RFC 7164's form: no report in the two seconds around a month end.
  leap_second_window: bool,
  /// See [`Self::with_stability_stretch`].
  stability_stretch: bool,
}

impl Default for Rfc8888Builder {
  fn default() -> Self {
    Self {
      interval: DEFAULT_INTERVAL,
      adaptive_interval: true,
      cadence: CongestionFeedbackCadence::default(),
      feedback_share: crate::cc::feedback_cadence::FEEDBACK_SHARE,
      max_adaptive_interval: crate::cc::feedback_cadence::MAX_ADAPTIVE_INTERVAL,
      max_report_size: DEFAULT_MAX_REPORT_SIZE,
      sender_ssrc: None,
      wall_clock: None,
      leap_second_window: false,
      stability_stretch: false,
    }
  }
}

/// Whether a stream negotiated RFC 8888 feedback: `a=rtcp-fb:<pt> ack ccfb` (RFC 8888
/// section 6).
pub(crate) fn stream_supports_ccfb(info: &StreamInfo) -> bool {
  info
    .rtcp_feedback
    .iter()
    .any(|feedback| feedback.typ == "ack" && feedback.parameter == "ccfb")
}

/// An SSRC for a participant that sends no media: random, and never 0 (RFC 3550 section 8).
pub(crate) fn random_ssrc() -> u32 {
  loop {
    let ssrc: u32 = shared::random::random();
    if ssrc != 0 {
      return ssrc;
    }
  }
}

impl Rfc8888Builder {
  /// Create a builder with the default interval and report size.
  pub fn new() -> Self {
    Self::default()
  }

  /// How often feedback is sent.
  ///
  /// Congestion control wants this often — the estimate is only as fresh as the feedback
  /// driving it — traded against the RTCP bandwidth it costs.
  pub fn with_interval(mut self, interval: Duration) -> Self {
    self.interval = interval;
    self
  }

  /// Whether the interval follows the cadence ([`Self::with_cadence`]) or stays fixed at
  /// [`Self::with_interval`] (`false`). On by default.
  pub fn with_adaptive_interval(mut self, adaptive_interval: bool) -> Self {
    self.adaptive_interval = adaptive_interval;
    self
  }

  /// When a report is built while the interval is not fixed: see
  /// [`CongestionFeedbackCadence`]. Default [`CongestionFeedbackCadence::ReceivedMedia`],
  /// the engine's own form, which no specification has (RFC 8888 section 4 leaves the
  /// interval to the application: "Applications need to negotiate an appropriate congestion
  /// control feedback interval"). [`CongestionFeedbackCadence::PerFrame`] is the form of
  /// the texts (RFC 8888 section 4, "sending feedback once per frame is an upper bound
  /// before the reporting overhead becomes excessive", and "Specifications for RTP
  /// congestion control algorithms can also provide guidance": draft-ietf-rmcat-gcc-02
  /// section 3, "once per received video frame or at least once every 30 ms if audio-only
  /// or multi-stream", up to 100 ms where the overhead needs to be limited): measured
  /// worse as the default, it is the `StrictRfc` behaviour profile's.
  pub fn with_cadence(mut self, cadence: CongestionFeedbackCadence) -> Self {
    self.cadence = cadence;
    self
  }

  /// The share of the rate it is sized to that the feedback may take with
  /// [`CongestionFeedbackCadence::SendEstimate`] and
  /// [`CongestionFeedbackCadence::ReceivedMedia`]. Default 0.05; the `Performance`
  /// behaviour profile takes 0.025. [`CongestionFeedbackCadence::PerFrame`] does not use it.
  pub fn with_feedback_share(mut self, share: f64) -> Self {
    self.feedback_share = share;
    self
  }

  /// The longest interval of [`CongestionFeedbackCadence::SendEstimate`] and
  /// [`CongestionFeedbackCadence::ReceivedMedia`] while media flows. Default 250 ms; the
  /// `Performance` behaviour profile takes 500 ms.
  pub fn with_max_adaptive_interval(mut self, max_interval: Duration) -> Self {
    self.max_adaptive_interval = max_interval;
    self
  }

  /// Byte budget for one report.
  ///
  /// A report larger than the path MTU is fragmented or dropped, and feedback that does not
  /// arrive is worth nothing, so feedback that exceeds the budget is split into several
  /// reports (RFC 8888 section 3.1). The interval is cut short when the packets waiting fill
  /// one report, so the report leaves whole instead (section 3.1: the interval "SHOULD be
  /// chosen such that feedback packets ... fit within the path MTU").
  pub fn with_max_report_size(mut self, max_report_size: usize) -> Self {
    self.max_report_size = max_report_size;
    self
  }

  /// The SSRC these reports are sent from.
  ///
  /// Left unset, the interceptor uses the SSRC of the first local stream bound to it (the
  /// RTCP packet sender is then the endpoint's own media source), and while there is none, a
  /// random non-zero SSRC chosen when it is built, as a receive-only RTP participant has
  /// (RFC 3550 section 8). It is never 0.
  pub fn with_sender_ssrc(mut self, sender_ssrc: u32) -> Self {
    self.sender_ssrc = Some(sender_ssrc);
    self
  }

  /// The wall-clock anchor the reports' timestamps derive from (RFC 8888 section 3.1: the
  /// clock of the RTCP sender reports' NTP timestamps, so give the RTCP session the same).
  /// Default: the process-wide [`SystemInstant::shared`]. Give one per peer connection for
  /// reproducible virtual-time runs: two runs in one process otherwise map the same instants
  /// to NTP times as far apart as the real time between them.
  pub fn with_wall_clock(mut self, anchor: SystemInstant) -> Self {
    self.wall_clock = Some(anchor);
    self
  }

  /// RFC 7164 section 5's form for the report timestamp: "generating or using NTP timestamps
  /// during the entire last second of a day on which a positive leap second has been
  /// scheduled SHOULD be avoided", one assumed at the end of every month (section 5.1). With
  /// `true` no report is generated in the two seconds around a month end; what arrived meanwhile
  /// is reported in the first report after them. Default `false`: reports go on, stamped,
  /// because they are congestion control's input and two seconds without them cut the
  /// sender's rate (RFC 8836 requirement 10; measured: audit row RFC7164-5-3). The
  /// `StrictRfc` behaviour profile turns it on
  /// (`DefaultInterceptorOptions::rfc8888_leap_second_window`).
  pub fn with_leap_second_window(mut self, avoided: bool) -> Self {
    self.leap_second_window = avoided;
    self
  }

  /// RFC 8836 section 2, requirement 8c: the adaptive interval doubles (up to 500 ms) while
  /// the path reads stable, and comes back at once when it does not; see
  /// [`TwccReceiverBuilder::with_stability_stretch`](crate::TwccReceiverBuilder::with_stability_stretch).
  /// Off by default.
  pub fn with_stability_stretch(mut self, stretch: bool) -> Self {
    self.stability_stretch = stretch;
    self
  }

  /// Build the interceptor.
  pub fn build(self) -> Rfc8888Interceptor {
    let mut interceptor = Rfc8888Interceptor::new(
      self.interval,
      self.adaptive_interval,
      self.max_report_size,
      self.sender_ssrc,
    );
    interceptor.cadence =
      FeedbackCadence::new(self.interval, self.adaptive_interval)
        .with_form(self.cadence)
        .with_limits(self.feedback_share, self.max_adaptive_interval)
        .with_stability_stretch(self.stability_stretch);
    interceptor.epoch = self.wall_clock;
    interceptor.leap_second_window = self.leap_second_window;
    interceptor
  }
}

/// Reports when each packet of each bound remote stream arrived ([RFC 8888]).
///
/// # Differences from upstream
///
/// `pion/interceptor` injects a `SenderTicker` and a `SenderNow` so its tests can control time.
/// Sans-I/O needs neither: every instant arrives as a parameter, so the tests drive the clock by
/// passing one. Both are dropped.
///
/// Upstream's `Recorder` also never sets its sender SSRC, so every report it builds claims to come
/// from SSRC 0. Here it is configured.
///
/// [RFC 8888]: https://www.rfc-editor.org/rfc/rfc8888
pub struct Rfc8888Interceptor {
  /// When a report is built ([`Rfc8888Builder::with_cadence`]).
  cadence: FeedbackCadence,
  max_report_size: usize,
  /// The SSRC set on the builder, if one was.
  configured_ssrc: Option<u32>,
  /// The SSRC reports are sent from when none was configured and no local stream is bound.
  receiver_ssrc: u32,
  /// Local streams in the order they were bound: the first is the RTCP packet sender.
  local_ssrcs: Vec<u32>,
  recorder: CcFeedbackRecorder,
  /// Remote streams being reported on.
  streams: BTreeSet<u32>,
  next_timeout: Option<Instant>,
  /// When reports were last built: an early report waits [`MIN_EARLY_REPORT_SPACING`] after it.
  last_report: Option<Instant>,
  /// Wall-clock reference, captured from the first instant handed over, so a monotonic `Instant`
  /// can be turned into the NTP timestamp a report carries.
  epoch: Option<SystemInstant>,
  /// [`Rfc8888Builder::with_leap_second_window`].
  leap_second_window: bool,
  write_queue: VecDeque<TaggedPacket>,
  /// Inbound packets ready for the next interceptor.
  read_queue: VecDeque<TaggedPacket>,
  /// Reusable scratch buffers for zero-allocation raw CCFB wire serialization.
  scratch_ssrcs: Vec<u32>,
  scratch_wire: Vec<u8>,
}

impl Rfc8888Interceptor {
  fn new(
    interval: Duration,
    adaptive_interval: bool,
    max_report_size: usize,
    sender_ssrc: Option<u32>,
  ) -> Self {
    Self {
      read_queue: VecDeque::new(),
      cadence: FeedbackCadence::new(interval, adaptive_interval),
      max_report_size,
      configured_ssrc: sender_ssrc,
      receiver_ssrc: random_ssrc(),
      local_ssrcs: Vec::new(),
      recorder: CcFeedbackRecorder::new(),
      streams: BTreeSet::new(),
      next_timeout: None,
      last_report: None,
      epoch: None,
      leap_second_window: false,
      write_queue: VecDeque::new(),
      scratch_ssrcs: Vec::new(),
      scratch_wire: Vec::new(),
    }
  }

  /// The SSRC the next report is sent from (RFC 8888 section 3.1: the SSRC of the RTCP packet
  /// sender).
  pub fn sender_ssrc(&self) -> u32 {
    self
      .configured_ssrc
      .or_else(|| self.local_ssrcs.first().copied())
      .unwrap_or(self.receiver_ssrc)
  }

  /// The middle 32 bits of the NTP timestamp for `now`, which is what a report carries.
  ///
  /// Stamped in the two seconds around the end of a month too by default, where RFC 7164
  /// section 5 says generating NTP timestamps "SHOULD be avoided" (unless
  /// [`Rfc8888Builder::with_leap_second_window`]): the reports are congestion
  /// control's input, and holding them two seconds would cut the sender's rate (RFC 8836
  /// requirement 10, the feedback timeout). A departure, recorded in
  /// docs/conformance/draft-work.md ("RFC 7164 section 5 and RFC 8888 report timestamps");
  /// this timeline counts seconds uniformly (one wall-clock reading plus monotonic time), so
  /// the difference between two report timestamps stays right across the window.
  fn report_timestamp(&mut self, now: Instant) -> u32 {
    let epoch = self.epoch.get_or_insert_with(|| SystemInstant::shared(now));
    (epoch.ntp(now) >> 16) as u32
  }

  /// Builds the reports on what arrived since the last ones.
  fn build_reports(&mut self, now: Instant) {
    self.cadence.reported(now);
    self.last_report = Some(now);
    if self.recorder.is_empty() {
      return;
    }
    // RFC 7164 section 5, with `with_leap_second_window`: no report stamped in the two
    // seconds around a month end. What waits stays recorded for the first report after.
    if self.leap_second_window {
      let epoch = *self.epoch.get_or_insert_with(|| SystemInstant::shared(now));
      if near_leap_second(epoch.ntp(now)) {
        return;
      }
    }
    let report_timestamp = self.report_timestamp(now);
    let sender_ssrc = self.sender_ssrc();
    for report in self.recorder.build_reports(
      now,
      sender_ssrc,
      report_timestamp,
      self.max_report_size,
    ) {
      if report.report_blocks.is_empty() {
        continue;
      }
      self.cadence.on_feedback(report.marshal_size());
      self.write_queue.push_back(TaggedPacket {
        now,
        transport: TransportContext::default(),
        message: AttributedPacket::new(Packet::Rtcp(vec![Box::new(report)])),
      });
    }
  }

  /// Arm the interval from the first instant this interceptor is given.
  fn arm(&mut self, now: Instant) {
    if self.next_timeout.is_none()
      && !self.streams.is_empty()
      && !self.cadence.is_off()
    {
      self.next_timeout = Some(now + self.cadence.interval(now));
    }
  }
}

impl Rfc8888Interceptor {
  /// Direct fast path for a steady-state inbound RTP packet with empty attributes.
  ///
  /// Returns `true` if any feedback was queued into `self.write_queue`.
  pub(crate) fn on_read_rtp_direct(
    &mut self,
    now: Instant,
    rtp_packet: &rtp::Packet,
    wire_len: usize,
    ecn: Option<shared::EcnCodepoint>,
  ) -> bool {
    let frame_ended =
      self
        .cadence
        .on_rtp_direct(now, &rtp_packet.header, wire_len);
    if let (Some(due), Some(next)) =
      (self.cadence.stretched_deadline(now), self.next_timeout)
      && due < next
    {
      self.next_timeout = Some(due.max(now));
    }
    let (ssrc, sequence_number) =
      (rtp_packet.header.ssrc, rtp_packet.header.sequence_number);
    if self.streams.contains(&ssrc) {
      self
        .recorder
        .add_packet(now, ssrc, sequence_number, ecn_of(ecn));
      self.arm(now);
      if frame_ended {
        self.next_timeout = Some(now + self.cadence.interval(now));
        self.build_reports(now);
      } else if !self.cadence.is_off()
        && self.recorder.fills_a_report(self.max_report_size)
      {
        let early = self
          .last_report
          .map_or(now, |last| now.max(last + MIN_EARLY_REPORT_SPACING));
        self.next_timeout =
          Some(self.next_timeout.map_or(early, |due| due.min(early)));
      }
    }
    !self.write_queue.is_empty()
  }
  /// Builds reports directly onto the wire without allocating `CcFeedbackReport` objects.
  fn build_reports_raw(
    &mut self,
    now: Instant,
    mut on_report: impl FnMut(&[u8]),
  ) {
    self.cadence.reported(now);
    self.last_report = Some(now);
    if self.recorder.is_empty() {
      return;
    }
    if self.leap_second_window {
      let epoch = *self.epoch.get_or_insert_with(|| SystemInstant::shared(now));
      if near_leap_second(epoch.ntp(now)) {
        return;
      }
    }
    let report_timestamp = self.report_timestamp(now);
    let sender_ssrc = self.sender_ssrc();
    let cadence = &mut self.cadence;
    self.recorder.write_reports_wire(
      now,
      sender_ssrc,
      report_timestamp,
      self.max_report_size,
      &mut self.scratch_ssrcs,
      &mut self.scratch_wire,
      |wire| {
        cadence.on_feedback(wire.len());
        on_report(wire);
      },
    );
  }

  /// Zero-allocation timeout handler when `RtcpSession` can transmit raw CCFB directly.
  pub(crate) fn on_timeout_raw(
    &mut self,
    now: Instant,
    on_report: impl FnMut(&[u8]),
  ) {
    self.arm(now);
    if let Some(next_timeout) = self.next_timeout
      && now >= next_timeout
    {
      self.next_timeout = Some(now + self.cadence.interval(now));
      self.build_reports_raw(now, on_report);
    }
  }

  /// Zero-allocation inbound RTP fast path when `RtcpSession` can transmit raw CCFB directly.
  pub(crate) fn on_read_rtp_direct_raw(
    &mut self,
    now: Instant,
    rtp_packet: &rtp::Packet,
    wire_len: usize,
    ecn: Option<shared::EcnCodepoint>,
    on_report: impl FnMut(&[u8]),
  ) -> bool {
    let frame_ended =
      self
        .cadence
        .on_rtp_direct(now, &rtp_packet.header, wire_len);
    if let (Some(due), Some(next)) =
      (self.cadence.stretched_deadline(now), self.next_timeout)
      && due < next
    {
      self.next_timeout = Some(due.max(now));
    }
    let (ssrc, sequence_number) =
      (rtp_packet.header.ssrc, rtp_packet.header.sequence_number);
    let mut emitted = false;
    if self.streams.contains(&ssrc) {
      self
        .recorder
        .add_packet(now, ssrc, sequence_number, ecn_of(ecn));
      self.arm(now);
      if frame_ended {
        self.next_timeout = Some(now + self.cadence.interval(now));
        let mut cb = on_report;
        self.build_reports_raw(now, |wire| {
          emitted = true;
          cb(wire);
        });
      } else if !self.cadence.is_off()
        && self.recorder.fills_a_report(self.max_report_size)
      {
        let early = self
          .last_report
          .map_or(now, |last| now.max(last + MIN_EARLY_REPORT_SPACING));
        self.next_timeout =
          Some(self.next_timeout.map_or(early, |due| due.min(early)));
      }
    }
    emitted || !self.write_queue.is_empty()
  }

  /// Direct fast path for an RTCP bandwidth share update from `RtcpSession`.
  pub(crate) fn on_rtcp_share_direct(
    &mut self,
    now: Instant,
    share: crate::RtcpBandwidthShare,
  ) {
    self.cadence.on_rtcp_share_direct(share);
    if let (Some(due), Some(next)) =
      (self.cadence.stretched_deadline(now), self.next_timeout)
      && due < next
    {
      self.next_timeout = Some(due.max(now));
    }
  }

  /// Direct fast path for a `SendEstimate` update from `CongestionControl`.
  pub(crate) fn on_send_estimate_direct(
    &mut self,
    now: Instant,
    bits_per_second: f64,
  ) {
    self.cadence.on_send_estimate_direct(bits_per_second);
    if let (Some(due), Some(next)) =
      (self.cadence.stretched_deadline(now), self.next_timeout)
      && due < next
    {
      self.next_timeout = Some(due.max(now));
    }
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for Rfc8888Interceptor {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    // Whether this packet ends a frame the cadence reports at once (per-frame feedback).
    let frame_ended = self.cadence.on_packet(&msg);
    // A report scheduled with a stretched interval is due sooner once the path stops
    // reading stable (RFC 8836 section 2, requirement 8c).
    if let (Some(due), Some(next)) =
      (self.cadence.stretched_deadline(msg.now), self.next_timeout)
      && due < next
    {
      self.next_timeout = Some(due.max(msg.now));
    }
    if let Packet::Rtp(rtp_packet) = &msg.message.packet {
      // An RTX packet reaches the chain rewritten into the original it carries; what
      // arrived on the wire was a packet of the retransmission stream, and that is what
      // the report describes (RFC 8888 section 3.1: a block "for each RTP stream", and
      // section 6: feedback for every payload type in use, retransmission included). Its
      // SSRC and sequence number are the ones the sender's history knows the RTX packet
      // by; reporting it as the original would tell the sender a lost packet arrived.
      let (ssrc, sequence_number) = msg
        .message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
          Attribute::Retransmitted {
            ssrc,
            sequence_number,
          } => Some((*ssrc, *sequence_number)),
          _ => None,
        })
        .unwrap_or((rtp_packet.header.ssrc, rtp_packet.header.sequence_number));
      if self.streams.contains(&ssrc) {
        // ECN lives in the IP header, which a sans-I/O interceptor never sees: the
        // application's socket layer reads it and hands it over in the transport
        // context. A datagram without one is reported Not-ECT, which is what an
        // endpoint without ECN support reports anyway.
        self.recorder.add_packet(
          msg.now,
          ssrc,
          sequence_number,
          ecn_of(msg.transport.ecn),
        );
        self.arm(msg.now);
        if frame_ended {
          self.next_timeout = Some(msg.now + self.cadence.interval(msg.now));
          self.build_reports(msg.now);
        } else if !self.cadence.is_off()
          && self.recorder.fills_a_report(self.max_report_size)
        {
          // RFC 8888 section 3.1: the reporting interval SHOULD keep a report inside
          // the path MTU. Once what waits fills one, the report is due now rather
          // than at the interval, where it would have to be split; the interval
          // starts again when it is sent. Never sooner than the floor after the last
          // report, and never later than the report already due.
          let early = self.last_report.map_or(msg.now, |last| {
            msg.now.max(last + MIN_EARLY_REPORT_SPACING)
          });
          self.next_timeout =
            Some(self.next_timeout.map_or(early, |due| due.min(early)));
        }
      }
    }
    crate::enqueue(&mut self.read_queue, msg);
    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    self.read_queue.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    // The media this endpoint sends is part of the session bandwidth, and what the RTCP
    // session is told about its bandwidth passes here on its way to it.
    self.cadence.on_write(&msg);
    crate::enqueue(&mut self.write_queue, msg);
    Ok(())
  }

  fn poll_write(&mut self) -> Option<TaggedPacket> {
    // Rejoins the belt and passes every interceptor between here and the wire, so a pacer
    // meters it and a send history counts its bytes like any other outgoing packet.
    self.write_queue.pop_front()
  }

  fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
    self.arm(now);

    if let Some(next_timeout) = self.next_timeout
      && now >= next_timeout
    {
      self.next_timeout = Some(now + self.cadence.interval(now));
      self.build_reports(now);
    }
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    self.next_timeout
  }
}

impl Interceptor for Rfc8888Interceptor {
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

  /// Only a stream that negotiated `ack ccfb` is reported on: RTCP feedback is sent for the
  /// payload types whose `a=rtcp-fb` line names it and for no other (RFC 4585 section 4.2,
  /// RFC 8888 section 6). A peer that declined `ack ccfb` gets no report.
  ///
  /// The stream's retransmission and FEC SSRCs are reported with it: the feedback covers
  /// every packet of the session's negotiated payload types, repair included (section 6).
  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    if stream_supports_ccfb(info) {
      self.streams.extend(flow_ssrcs(info));
      self.cadence.bind_remote(info);
    }
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    for ssrc in flow_ssrcs(info) {
      self.streams.remove(&ssrc);
      self.recorder.remove_stream(ssrc);
    }
    self.cadence.unbind_remote(info);
    if self.streams.is_empty() {
      self.next_timeout = None;
    }
  }

  fn bind_local_stream(&mut self, info: &StreamInfo) {
    if !self.local_ssrcs.contains(&info.ssrc) {
      self.local_ssrcs.push(info.ssrc);
    }
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    self.local_ssrcs.retain(|ssrc| *ssrc != info.ssrc);
  }
}

#[cfg(test)]
mod report_timestamp_test {
  use std::time::Duration;

  use super::*;
  use crate::report::sender_stream::SenderStream;

  /// RFC 8888 section 3.1: the report timestamp is "the middle 32 bits of an NTP format
  /// timestamp ... derived from the same clock used to generate the NTP timestamp field in
  /// RTCP SR packets". A stream that started sending well before the first feedback report
  /// (thirty seconds of a clock the caller drives) and the report agree on the time.
  #[test]
  fn the_report_timestamp_is_on_the_clock_of_the_sender_reports() {
    let start = Instant::now();
    let mut stream = SenderStream::new(0x1234, 90_000, false);
    stream.process_rtp(
      start,
      &rtp::packet::Packet {
        header: rtp::header::Header {
          ssrc: 0x1234,
          timestamp: 1,
          ..Default::default()
        },
        payload: bytes::Bytes::from_static(b"media"),
      },
    );

    let later = start + Duration::from_secs(30);
    let mut feedback = Rfc8888Builder::new().build();
    let rts = feedback.report_timestamp(later);
    let sr = stream.generate_report(later).expect("a sender report");
    assert_eq!((sr.ntp_time >> 16) as u32, rts);
  }
}
