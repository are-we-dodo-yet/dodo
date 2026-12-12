//! Receiver Report Interceptor - Generates RTCP Receiver Reports.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use sansio::Protocol;
use shared::TransportContext;
use shared::error::Error;
use shared::time::SystemInstant;

use super::receiver_stream::ReceiverStream;
use crate::AttributedPacket;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::stream_info::StreamInfo;

/// Builder for the ReceiverReportInterceptor.
///
/// # Example
///
/// ```
/// use rtci_interceptor::{Slot, Registry, ReceiverReportBuilder};
/// use std::time::Duration;
///
/// // With default interval (1 second)
/// let chain = Registry::new()
///     .with(Slot::ReceiverReport, ReceiverReportBuilder::new().build())
///     .build();
///
/// // With custom interval
/// let chain = Registry::new()
///     .with(Slot::ReceiverReport, ReceiverReportBuilder::new().with_interval(Duration::from_millis(500)).build())
///     .build();
/// ```
pub struct ReceiverReportBuilder {
  /// Interval between receiver reports.
  interval: Duration,
  /// The wall-clock anchor NTP times derive from (`None`: the process-wide one).
  wall_clock: Option<SystemInstant>,
}

impl Default for ReceiverReportBuilder {
  fn default() -> Self {
    Self {
      interval: Duration::from_secs(1),
      wall_clock: None,
    }
  }
}

impl ReceiverReportBuilder {
  /// Create a new builder with default settings.
  ///
  /// Default interval is 1 second.
  pub fn new() -> Self {
    Self::default()
  }

  /// Set a custom interval between receiver reports.
  ///
  /// # Example
  ///
  /// ```
  /// use rtci_interceptor::{ReceiverReportBuilder, Registry, Slot};
  /// use std::time::Duration;
  ///
  /// let registry = Registry::new().with(
  ///     Slot::ReceiverReport,
  ///     ReceiverReportBuilder::new()
  ///         .with_interval(Duration::from_millis(500))
  ///         .build(),
  /// );
  /// ```
  pub fn with_interval(mut self, interval: Duration) -> Self {
    self.interval = interval;
    self
  }

  /// The wall-clock anchor the receiver reference times' NTP timestamps (RFC 3611 section
  /// 4.4) derive from. Default: the process-wide [`SystemInstant::shared`]. Give one per
  /// peer connection for reproducible virtual-time runs: two runs in one process otherwise
  /// map the same instants to NTP times as far apart as the real time between them.
  pub fn with_wall_clock(mut self, anchor: SystemInstant) -> Self {
    self.wall_clock = Some(anchor);
    self
  }

  /// Create a builder function for use with Registry.
  ///
  /// This returns a closure that can be passed to `Registry::with()`.
  ///
  /// # Example
  ///
  /// ```
  /// use rtci_interceptor::{Slot, Registry, ReceiverReportBuilder};
  ///
  /// let registry = Registry::new()
  ///     .with(Slot::ReceiverReport, ReceiverReportBuilder::new().build());
  /// ```
  pub fn build(self) -> ReceiverReportInterceptor {
    let mut interceptor = ReceiverReportInterceptor::new(self.interval);
    interceptor.time_baseline = self.wall_clock;
    interceptor
  }
}

/// The RTCP feedback type (`a=rtcp-fb:<pt> rrtr`) that asks the receiver of a stream to send
/// RTCP XR receiver reference time blocks (RFC 3611 section 4.4), libwebrtc's name for it.
pub const RTCP_FB_RRTR: &str = "rrtr";

/// Interceptor that generates RTCP Receiver Reports.
///
/// This interceptor monitors incoming RTP packets, tracks statistics per stream,
/// and periodically generates RTCP Receiver Reports.
///
/// A stream whose negotiated feedback includes [`RTCP_FB_RRTR`] also gets an RTCP XR packet
/// with a receiver reference time block (RFC 3611 section 4.4) in each report's compound
/// packet, from the report's SSRC: the sender answers it with a DLRR block (section 4.5),
/// which gives the receiver a round trip time.
///
/// # Type Parameters
///
/// - `P`: The inner protocol being wrapped
///
/// # Example
///
/// ```
/// use rtci_interceptor::{Slot, Registry, ReceiverReportBuilder};
///
/// let chain = Registry::new()
///     .with(Slot::ReceiverReport, ReceiverReportBuilder::new().build())
///     .build();
/// ```
pub struct ReceiverReportInterceptor {
  interval: Duration,
  next_timeout: Option<Instant>,

  streams: BTreeMap<u32, ReceiverStream>,
  /// The remote streams that negotiated receiver reference times.
  rrtr_streams: BTreeSet<u32>,
  /// Wall-clock time taken once, for the NTP timestamps of the reference time blocks.
  time_baseline: Option<SystemInstant>,

  read_queue: VecDeque<TaggedPacket>,
  write_queue: VecDeque<TaggedPacket>,
}

impl ReceiverReportInterceptor {
  /// Create a new ReceiverReportInterceptor with default configuration.
  fn new(interval: Duration) -> Self {
    Self {
      interval,
      next_timeout: None,

      streams: BTreeMap::new(),
      rrtr_streams: BTreeSet::new(),
      time_baseline: None,

      read_queue: VecDeque::new(),
      write_queue: VecDeque::new(),
    }
  }

  /// Process an incoming RTP packet for statistics.
  fn process_rtp(&mut self, now: Instant, ssrc: u32, seq: u16, timestamp: u32) {
    // Create stream if it doesn't exist
    let stream = self.streams.entry(ssrc).or_insert_with(|| {
      // Default clock rate, should be configured per stream in real usage
      ReceiverStream::new(ssrc, 90000)
    });

    // Create a minimal RTP packet for processing
    let pkt = rtp::packet::Packet {
      header: rtp::header::Header {
        ssrc,
        sequence_number: seq,
        timestamp,
        ..Default::default()
      },
      ..Default::default()
    };

    stream.process_rtp(now, &pkt);
  }

  /// Process an incoming RTCP Sender Report.
  fn process_sender_report(
    &mut self,
    now: Instant,
    sr: &rtcp::sender_report::SenderReport,
  ) {
    if let Some(stream) = self.streams.get_mut(&sr.ssrc) {
      stream.process_sender_report(now, sr);
    }
  }

  /// Generate receiver reports for all tracked streams.
  fn generate_reports(
    &mut self,
    now: Instant,
  ) -> Vec<rtcp::receiver_report::ReceiverReport> {
    self
      .streams
      .values_mut()
      .map(|stream| stream.generate_report(now))
      .collect()
  }

  /// Register a new stream with its clock rate.
  fn register_stream(&mut self, ssrc: u32, clock_rate: u32) {
    self
      .streams
      .entry(ssrc)
      .or_insert_with(|| ReceiverStream::new(ssrc, clock_rate));
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for ReceiverReportInterceptor {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    if let Packet::Rtcp(rtcp_packets) = &msg.message.packet {
      for rtcp_packet in rtcp_packets {
        if let Some(sr) = rtcp_packet
          .as_any()
          .downcast_ref::<rtcp::sender_report::SenderReport>()
          && let Some(stream) = self.streams.get_mut(&sr.ssrc)
        {
          stream.process_sender_report(msg.now, sr);
        }
      }
    } else if let Packet::Rtp(rtp_packet) = &msg.message.packet
      && let Some(stream) = self.streams.get_mut(&rtp_packet.header.ssrc)
    {
      stream.process_rtp(msg.now, rtp_packet);

      // Arm the report timer from the first packet's instant (see nack::generator).
      if self.next_timeout.is_none() {
        self.next_timeout = Some(msg.now + self.interval);
      }
    }

    crate::enqueue(&mut self.read_queue, msg);

    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    self.read_queue.pop_front()
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    crate::enqueue(&mut self.write_queue, msg);
    Ok(())
  }

  fn poll_write(&mut self) -> Option<TaggedPacket> {
    // First drain generated RTCP reports
    if let Some(pkt) = self.write_queue.pop_front() {
      return Some(pkt);
    }
    None
  }

  fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
    if let Some(next_timeout) = self.next_timeout
      && now >= next_timeout
    {
      self.next_timeout = Some(now + self.interval);

      for (ssrc, stream) in self.streams.iter_mut() {
        let rr = stream.generate_report(now);
        let mut compound: Vec<Box<dyn rtcp::Packet>> = vec![Box::new(rr)];
        if self.rrtr_streams.contains(ssrc) {
          let baseline = *self
            .time_baseline
            .get_or_insert_with(|| SystemInstant::shared(now));
          compound.push(Box::new(rtcp::extended_report::ExtendedReport {
            sender_ssrc: stream.receiver_ssrc(),
            reports: vec![Box::new(
              rtcp::extended_report::ReceiverReferenceTimeReportBlock {
                ntp_timestamp: baseline.ntp(now),
              },
            )],
          }));
        }
        self.write_queue.push_back(TaggedPacket {
          now,
          transport: TransportContext::default(),
          message: AttributedPacket::new(Packet::Rtcp(compound)),
        });
      }
    }
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    self.next_timeout
  }
}

impl Interceptor for ReceiverReportInterceptor {
  /// Its output is queued by the calls into it.
  fn idle_until_called(&self) -> bool {
    true
  }

  fn write_quiescent(&self) -> bool {
    self.write_queue.is_empty()
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    let mut stream = ReceiverStream::new(info.ssrc, info.clock_rate);
    stream.set_payload_clock_rates(&info.payload_clock_rates);
    self.streams.insert(info.ssrc, stream);
    if info.rtcp_feedback.iter().any(|fb| fb.typ == RTCP_FB_RRTR) {
      self.rrtr_streams.insert(info.ssrc);
    } else {
      self.rrtr_streams.remove(&info.ssrc);
    }
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    self.streams.remove(&info.ssrc);
    self.rrtr_streams.remove(&info.ssrc);
  }

  fn bind_local_stream(&mut self, _info: &StreamInfo) {}

  fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
}
