use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use crate::Packet;
use crate::TaggedPacket;
use crate::jitterbuffer::discards::PlayedOut;

/// RTP header extension URI for the playout-delay extension.
/// <http://www.webrtc.org/experiments/rtp-hdrext/playout-delay>
pub(crate) const PLAYOUT_DELAY_URI: &str =
  "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay";

/// Packets one stream may hold at once.
///
/// At the default 500 ms maximum delay this is room for about 4,000 packets a second, well above
/// a high-rate video stream. Without a bound, a stream of strictly decreasing sequence numbers
/// would keep every packet: each sorts first, so the head is always the newest arrival and never
/// ages enough to be released.
pub(crate) const MAX_BUFFERED_PACKETS: usize = 2048;

/// How fast the delay follows a change of the application's target: at most this many seconds
/// of delay per second (W3C webrtc 5.3 `jitterBufferTarget`: "Modifying the jitter buffer
/// target of the underlying system SHOULD affect the internal audio or video buffering
/// gradually", with playout "accelerated or decelerated ..., similarly to how it is done for
/// audio/video synchronization"). The rate is libwebrtc's audio/video synchronization step:
/// at most 80 ms of delay change per synchronization run (`video/stream_synchronization.cc`,
/// `kMaxChangeMs = 80`), which runs once a second (`video/rtp_streams_synchronizer2.cc`,
/// `kSyncInterval = 1000 ms`), at a222406d.
pub(crate) const TARGET_RAMP: f64 = 0.08;

/// Per-SSRC jitter buffer state.
///
/// Buffers incoming RTP packets in sequence order and releases them after
/// an adaptive playout delay computed from the RFC 3550 §A.8 jitter formula.
pub(crate) struct JitterBufferStream {
  /// RTP clock rate (e.g. 90 000 for video, 48 000 for Opus audio).
  clock_rate: u32,
  /// One-byte header-extension ID for playout-delay, if negotiated.
  playout_delay_ext_id: Option<u8>,
  /// Sorted packet buffer: (seq, arrival_time, scheduled_release, packet).
  buffer: VecDeque<(u16, Instant, Instant, TaggedPacket)>,
  /// Last sequence number released to the application (guards against late arrivals).
  last_released: Option<u16>,
  // --- RFC 3550 §A.8 adaptive delay state ---
  last_rtp_ts: u32,
  /// Arrival time of the last packet used for the jitter estimate; `None` until the first.
  last_arrival: Option<Instant>,
  jitter: f64, // running estimate in RTP clock units
  started: bool,
  // --- Configuration ---
  pub(crate) target_delay: Duration,
  min_delay: Duration,
  max_delay: Duration,
  /// The application's target (W3C webrtc 5.3 `jitterBufferTarget`), used instead of the
  /// adaptive one, clamped to `min_delay` ..= `max_delay`; `None` without a preference.
  application_target: Option<Duration>,
  /// The delay the last packet was held for, and when it arrived.
  applied: Option<(Duration, Instant)>,
  /// The application's target changed: the delay moves to the new one at [`TARGET_RAMP`].
  ramping: bool,
  /// The sequence numbers released most recently: a late packet with one of them is a copy.
  played_out: PlayedOut,
  /// The sequence numbers of the packets discarded since [`Self::take_discards`] last
  /// asked, duplicates excluded (RFC 3611 sections 4.7.1 and 4.7.2).
  discards: Vec<u16>,
}

impl JitterBufferStream {
  pub(crate) fn new(
    clock_rate: u32,
    playout_delay_ext_id: Option<u8>,
    initial_delay: Duration,
    min_delay: Duration,
    max_delay: Duration,
  ) -> Self {
    Self {
      clock_rate,
      playout_delay_ext_id,
      buffer: VecDeque::new(),
      last_released: None,
      last_rtp_ts: 0,
      last_arrival: None,
      jitter: 0.0,
      started: false,
      target_delay: initial_delay.max(min_delay).min(max_delay),
      min_delay,
      max_delay,
      application_target: None,
      applied: None,
      ramping: false,
      played_out: PlayedOut::default(),
      discards: Vec::new(),
    }
  }

  /// Sets the application's target (`None`: no preference, the adaptive target applies).
  pub(crate) fn set_application_target(&mut self, target: Option<Duration>) {
    if target != self.application_target {
      self.application_target = target;
      // From the delay in use, gradually (none yet: the target applies at once).
      self.ramping = self.applied.is_some();
    }
  }

  /// The delay a packet arriving at `now` is held for: [`Self::effective_delay`], reached
  /// gradually after a change of the application's target (at most [`TARGET_RAMP`] seconds
  /// of delay per second since the previous packet).
  fn delay_at(&mut self, now: Instant) -> Duration {
    let desired = self.effective_delay();
    let delay = match self.applied {
      Some((previous, at)) if self.ramping => {
        let step = now
          .checked_duration_since(at)
          .unwrap_or_default()
          .mul_f64(TARGET_RAMP);
        let delay = if desired > previous {
          (previous + step).min(desired)
        } else {
          previous.saturating_sub(step).max(desired)
        };
        if delay == desired {
          self.ramping = false;
        }
        delay
      }
      _ => desired,
    };
    self.applied = Some((delay, now));
    delay
  }

  /// The delay a packet is held for: the application's target when it set one, clamped to
  /// the minimum and maximum allowed (W3C webrtc 5.3: "the actual jitter buffer target is
  /// clamped within the minimum allowed target and maximum allowed target"), else the
  /// adaptive target.
  pub(crate) fn effective_delay(&self) -> Duration {
    self.application_target.map_or(self.target_delay, |target| {
      target.max(self.min_delay).min(self.max_delay)
    })
  }

  /// Returns `true` if sequence number `a` is strictly after `b` under u16 wrapping.
  #[inline]
  fn seq_is_after(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
  }

  /// Update the jitter estimate from a new packet and compute its scheduled release time.
  ///
  /// Jitter is only updated for packets that advance the RTP timestamp (i.e. the RTP
  /// timestamp difference is in the forward half of the u32 space, matching the same
  /// wrapping arithmetic used for sequence numbers). Out-of-order or duplicate
  /// timestamps are accepted into the buffer but do not corrupt the jitter estimate.
  fn compute_release(&mut self, now: Instant, rtp_ts: u32) -> Instant {
    if self.started {
      let rtp_diff = rtp_ts.wrapping_sub(self.last_rtp_ts);
      // Only update for forward-advancing RTP timestamps (rtp_diff in (0, 2^31)).
      if rtp_diff > 0
        && rtp_diff < 0x8000_0000
        && self.clock_rate > 0
        && let Some(arrival_diff) = self
          .last_arrival
          .and_then(|last| now.checked_duration_since(last))
      {
        let arrival_diff = arrival_diff.as_secs_f64();
        let d = (arrival_diff * self.clock_rate as f64 - rtp_diff as f64).abs();
        // RFC 3550 §A.8: J(i) = J(i-1) + (|D(i,i-1)| - J(i-1)) / 16
        self.jitter += (d - self.jitter) / 16.0;

        // target = clamp(jitter_seconds × 3, min, max)
        let jitter_secs = self.jitter / self.clock_rate as f64 * 3.0;
        self.target_delay = Duration::from_secs_f64(jitter_secs)
          .max(self.min_delay)
          .min(self.max_delay);

        self.last_rtp_ts = rtp_ts;
        self.last_arrival = Some(now);
      }
    } else {
      self.started = true;
      self.last_rtp_ts = rtp_ts;
      self.last_arrival = Some(now);
    }
    now + self.delay_at(now)
  }

  /// Parse a playout-delay RTP extension (3 bytes, 12-bit min + 12-bit max in 10 ms units).
  fn parse_playout_delay(data: &[u8]) -> Option<(Duration, Duration)> {
    if data.len() < 3 {
      return None;
    }
    let min_raw = ((data[0] as u16) << 4) | ((data[1] as u16) >> 4);
    let max_raw = (((data[1] as u16) & 0x0F) << 8) | (data[2] as u16);
    Some((
      Duration::from_millis(min_raw as u64 * 10),
      Duration::from_millis(max_raw as u64 * 10),
    ))
  }

  /// Insert a packet into the buffer in sequence order.
  ///
  /// Returns `false` if the packet is a late duplicate (already past `last_released`).
  pub(crate) fn insert(&mut self, now: Instant, pkt: TaggedPacket) -> bool {
    let (seq, rtp_ts) = match &pkt.message.packet {
      Packet::Rtp(rtp) => (rtp.header.sequence_number, rtp.header.timestamp),
      _ => return false,
    };

    // Reject packets at or before the last released sequence.
    if let Some(last) = self.last_released
      && !Self::seq_is_after(seq, last)
    {
      // A copy of a packet released is a duplicate; any other packet missed its turn
      // and is discarded (RFC 3611 section 4.7.1, "late ... arrival").
      if !self.played_out.contains(u64::from(seq)) {
        self.discards.push(seq);
      }
      return false;
    }

    // Compute the release time (this also updates target_delay via jitter estimate).
    let release = self.compute_release(now, rtp_ts);

    // Apply playout-delay extension hints from the sender for this packet only.
    // We compute effective bounds without permanently mutating the configured
    // min/max so that subsequent packets with different (or absent) hints are
    // not permanently clamped.
    let release = if let (Packet::Rtp(rtp), Some(ext_id)) =
      (&pkt.message.packet, self.playout_delay_ext_id)
      && let Some(ext_bytes) = rtp.header.get_extension_ref(ext_id)
      && let Some((sender_min, sender_max)) =
        Self::parse_playout_delay(ext_bytes)
    {
      // Sender's min raises our floor; sender's max lowers our ceiling.
      let effective_min = self.min_delay.max(sender_min);
      let effective_max = self.max_delay.min(sender_max.max(effective_min));
      let clamped_delay = release
        .saturating_duration_since(now)
        .max(effective_min)
        .min(effective_max);
      now + clamped_delay
    } else {
      release
    };

    // A full buffer takes nothing more until its head is released.
    if self.buffer.len() >= MAX_BUFFERED_PACKETS {
      // Overflow (RFC 3611 section 4.7.1), unless the packet is a copy of one held.
      if !self.buffer.iter().any(|(s, _, _, _)| *s == seq) {
        self.discards.push(seq);
      }
      return false;
    }

    // Find the sorted position (ascending sequence order) from the back: packets mostly
    // arrive in order, so this is usually the first comparison. The nearest packet not
    // after this one is either a duplicate or its predecessor.
    let pos = match self
      .buffer
      .iter()
      .rposition(|(s, _, _, _)| !Self::seq_is_after(*s, seq))
    {
      Some(index) if self.buffer[index].0 == seq => return false,
      Some(index) => index + 1,
      None => 0,
    };
    self.buffer.insert(pos, (seq, now, release, pkt));
    true
  }

  /// Return the head packet if it is ready for release, or `None` if not yet.
  ///
  /// A packet is ready when `now >= release_time` or it has been held for `>= max_delay`.
  pub(crate) fn pop_ready(&mut self, now: Instant) -> Option<TaggedPacket> {
    if let Some(&(_, arrival, release, _)) = self.buffer.front() {
      let ready =
        now >= release || now.duration_since(arrival) >= self.max_delay;
      if ready {
        let (seq, _, _, pkt) = self.buffer.pop_front().unwrap();
        self.last_released = Some(seq);
        self.played_out.record(u64::from(seq));
        return Some(pkt);
      }
    }
    None
  }

  /// The packets discarded since the last call, a second copy of a packet excluded: those
  /// that arrived after a later one was released and those a full buffer refused (RFC 3611
  /// section 4.7.1, discard rate).
  pub(crate) fn take_discards(&mut self) -> Vec<u16> {
    std::mem::take(&mut self.discards)
  }

  /// Earliest instant at which the driver should wake up to service this stream.
  pub(crate) fn next_wake_time(&self) -> Option<Instant> {
    self.buffer.front().map(|(_, arrival, release, _)| {
      let force_release = *arrival + self.max_delay;
      (*release).min(force_release)
    })
  }
}

#[cfg(test)]
mod tests {
  use shared::TransportContext;
  use shared::TransportMessage;

  use super::*;
  use crate::AttributedPacket;

  fn make_rtp(ssrc: u32, seq: u16, ts: u32) -> TaggedPacket {
    TransportMessage {
      now: Instant::now(),
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtp(rtp::Packet {
        header: rtp::header::Header {
          ssrc,
          sequence_number: seq,
          timestamp: ts,
          ..Default::default()
        },
        ..Default::default()
      })),
    }
  }

  #[test]
  fn test_seq_is_after() {
    assert!(JitterBufferStream::seq_is_after(1, 0));
    assert!(JitterBufferStream::seq_is_after(100, 99));
    assert!(!JitterBufferStream::seq_is_after(0, 1));
    // wraparound: 0 is after 0xffff
    assert!(JitterBufferStream::seq_is_after(0, 0xffff));
    // equal is not "after"
    assert!(!JitterBufferStream::seq_is_after(5, 5));
  }

  #[test]
  fn test_insert_in_order() {
    let delay = Duration::from_millis(50);
    let mut s = JitterBufferStream::new(
      90000,
      None,
      delay,
      delay,
      Duration::from_secs(1),
    );
    let now = Instant::now();
    s.insert(now, make_rtp(1, 1, 0));
    s.insert(now, make_rtp(1, 2, 900));
    s.insert(now, make_rtp(1, 3, 1800));
    assert_eq!(s.buffer.len(), 3);
    assert_eq!(s.buffer[0].0, 1);
    assert_eq!(s.buffer[1].0, 2);
    assert_eq!(s.buffer[2].0, 3);
  }

  #[test]
  fn test_insert_out_of_order() {
    let delay = Duration::from_millis(50);
    let mut s = JitterBufferStream::new(
      90000,
      None,
      delay,
      delay,
      Duration::from_secs(1),
    );
    let now = Instant::now();
    s.insert(now, make_rtp(1, 1, 0));
    s.insert(now, make_rtp(1, 3, 1800));
    s.insert(now, make_rtp(1, 2, 900)); // late, but within window
    assert_eq!(s.buffer.len(), 3);
    assert_eq!(s.buffer[0].0, 1);
    assert_eq!(s.buffer[1].0, 2); // reordered into correct position
    assert_eq!(s.buffer[2].0, 3);
  }

  #[test]
  fn test_pop_ready_not_yet() {
    let delay = Duration::from_millis(50);
    let mut s = JitterBufferStream::new(
      90000,
      None,
      delay,
      delay,
      Duration::from_secs(1),
    );
    let now = Instant::now();
    s.insert(now, make_rtp(1, 1, 0));
    // Just after insertion — release time hasn't passed yet.
    assert!(s.pop_ready(now).is_none());
  }

  #[test]
  fn test_pop_ready_after_delay() {
    let delay = Duration::from_millis(50);
    let mut s = JitterBufferStream::new(
      90000,
      None,
      delay,
      delay,
      Duration::from_secs(1),
    );
    let now = Instant::now();
    s.insert(now, make_rtp(1, 1, 0));
    let later = now + Duration::from_millis(100);
    let pkt = s.pop_ready(later);
    assert!(pkt.is_some());
    assert!(s.buffer.is_empty());
  }

  #[test]
  fn test_force_release_at_max_delay() {
    let delay = Duration::from_millis(50);
    let max = Duration::from_millis(200);
    let mut s = JitterBufferStream::new(90000, None, delay, delay, max);
    let now = Instant::now();
    s.insert(now, make_rtp(1, 1, 0));
    // Simulate a very late pop — past max_delay.
    let very_late = now + max + Duration::from_millis(1);
    assert!(s.pop_ready(very_late).is_some());
  }

  #[test]
  fn test_late_arrival_rejected() {
    let delay = Duration::from_millis(50);
    let mut s = JitterBufferStream::new(
      90000,
      None,
      delay,
      delay,
      Duration::from_secs(1),
    );
    let now = Instant::now();
    s.insert(now, make_rtp(1, 5, 0));
    // Release seq 5.
    s.pop_ready(now + Duration::from_millis(100));
    // seq 4 (before released seq 5) should be rejected.
    let accepted =
      s.insert(now + Duration::from_millis(200), make_rtp(1, 4, 0));
    assert!(!accepted);
  }

  #[test]
  fn test_jitter_adapts_target_delay() {
    let initial = Duration::from_millis(5);
    let min = Duration::from_millis(5);
    let mut s = JitterBufferStream::new(
      90000,
      None,
      initial,
      min,
      Duration::from_secs(2),
    );
    let base = Instant::now();
    let mut elapsed_ms = 0u64;
    // Feed packets with variable but strictly increasing arrival times to grow jitter.
    // RTP timestamps advance at 90 kHz rate while packet spacing alternates between
    // shorter and longer gaps, producing inter-arrival variation without time going
    // backwards.
    for i in 0u32..40 {
      elapsed_ms += if i % 2 == 0 { 50 } else { 15 };
      let arrival = base + Duration::from_millis(elapsed_ms);
      let ts = i * 3000; // 90kHz / 30fps = 3000 units per frame
      s.insert(arrival, make_rtp(1, i as u16 + 1, ts));
    }
    // After significant jitter, target_delay should be above initial 5ms.
    assert!(
      s.target_delay > initial,
      "target_delay {:?} should have grown above {:?}",
      s.target_delay,
      initial
    );
  }

  #[test]
  fn test_initial_delay_clamped_to_bounds() {
    // initial_delay > max_delay should be clamped down.
    let s = JitterBufferStream::new(
      90000,
      None,
      Duration::from_secs(5), // initial_delay (too high)
      Duration::from_millis(10), // min_delay
      Duration::from_millis(200), // max_delay
    );
    assert_eq!(s.target_delay, Duration::from_millis(200));

    // initial_delay < min_delay should be clamped up.
    let s2 = JitterBufferStream::new(
      90000,
      None,
      Duration::from_millis(1), // initial_delay (too low)
      Duration::from_millis(50), // min_delay
      Duration::from_millis(500), // max_delay
    );
    assert_eq!(s2.target_delay, Duration::from_millis(50));

    // initial_delay within bounds stays unchanged.
    let s3 = JitterBufferStream::new(
      90000,
      None,
      Duration::from_millis(100),
      Duration::from_millis(50),
      Duration::from_millis(500),
    );
    assert_eq!(s3.target_delay, Duration::from_millis(100));
  }

  #[test]
  fn test_parse_playout_delay() {
    // 12-bit min + 12-bit max, each in units of 10ms.
    // min = 0x005 (5 * 10 = 50ms), max = 0x014 (20 * 10 = 200ms)
    // byte 0 = min >> 4 = 0x00
    // byte 1 = (min & 0xF) << 4 | max >> 8 = 0x50
    // byte 2 = max & 0xFF = 0x14
    let data = [0x00, 0x50, 0x14];
    let (min, max) = JitterBufferStream::parse_playout_delay(&data).unwrap();
    assert_eq!(min, Duration::from_millis(50));
    assert_eq!(max, Duration::from_millis(200));

    // Too-short data returns None.
    assert!(JitterBufferStream::parse_playout_delay(&[0x00, 0x00]).is_none());
  }

  #[test]
  fn test_playout_delay_applied_after_compute_release() {
    // Verify that compute_release() runs with stream-wide min/max, and
    // the per-packet playout-delay extension only narrows the final release
    // for that specific packet.
    let ext_id = 3u8;
    let min = Duration::from_millis(10);
    let max = Duration::from_secs(2);
    let initial = Duration::from_millis(50);
    let mut s = JitterBufferStream::new(90000, Some(ext_id), initial, min, max);

    let now = Instant::now();

    // Build an RTP packet with a playout-delay extension.
    // Sender requests min=100ms, max=150ms.
    // min_raw=10 (10*10ms=100ms), max_raw=15 (15*10ms=150ms)
    // byte 0 = 10 >> 4 = 0x00
    // byte 1 = (10 & 0xF) << 4 | 15 >> 8 = 0xA0
    // byte 2 = 15 & 0xFF = 0x0F
    let playout_ext_data = bytes::Bytes::from_static(&[0x00, 0xA0, 0x0F]);
    let mut rtp_pkt = rtp::Packet {
      header: rtp::header::Header {
        ssrc: 1,
        sequence_number: 1,
        timestamp: 0,
        extension: true,
        extension_profile: rtp::header::EXTENSION_PROFILE_ONE_BYTE,
        ..Default::default()
      },
      ..Default::default()
    };
    rtp_pkt
      .header
      .set_extension(ext_id, playout_ext_data)
      .unwrap();

    let tagged = TransportMessage {
      now,
      transport: TransportContext::default(),
      message: AttributedPacket::new(Packet::Rtp(rtp_pkt)),
    };
    s.insert(now, tagged);

    // The stream-wide min/max are 10ms and 2s, so compute_release uses
    // target_delay = 50ms (the clamped initial). The per-packet extension
    // requests min=100ms, max=150ms. effective_min = max(10, 100) = 100ms,
    // effective_max = min(2000, max(150, 100)) = 150ms.
    // So the release should be clamped to at least 100ms from `now`.
    let (_, _, release, _) = &s.buffer[0];
    let delay_from_now = release.duration_since(now);
    assert!(
      delay_from_now >= Duration::from_millis(100),
      "expected release >= 100ms, got {:?}",
      delay_from_now
    );
    assert!(
      delay_from_now <= Duration::from_millis(150),
      "expected release <= 150ms, got {:?}",
      delay_from_now
    );

    // Verify stream-wide min/max are unchanged (not permanently tightened).
    assert_eq!(s.min_delay, min);
    assert_eq!(s.max_delay, max);
  }

  #[test]
  fn test_next_wake_time_is_min_of_release_and_force() {
    let delay = Duration::from_millis(50);
    let max = Duration::from_millis(200);
    let mut s = JitterBufferStream::new(90000, None, delay, delay, max);
    let now = Instant::now();
    s.insert(now, make_rtp(1, 1, 0));
    let wake = s.next_wake_time().expect("should have a wake time");
    // Wake time should be <= arrival + max_delay
    assert!(wake <= now + max + Duration::from_millis(1));
  }
}
