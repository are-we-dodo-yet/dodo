//! RTP packets of one received stream to complete frames: a small jitter buffer.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use bytes::BytesMut;
use rtp::codec::av1::Av1Depacketizer;
use rtp::codec::dependency_descriptor::DependencyDescriptor;
use rtp::codec::dependency_descriptor::DependencyDescriptorReader;
use rtp::codec::h264::H264Packet;
use rtp::codec::h265::H265Packet;
use rtp::codec::opus::OpusPacket;
use rtp::codec::vp8::Vp8Packet;
use rtp::codec::vp9::Vp9Packet;
use rtp::packet::Packet;
use rtp::packetizer::Depacketizer;

use super::FrameCodec;
use super::ReceivedFrame;

/// How long the assembler holds packets back for a missing one, and how often it asks for a
/// key frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssemblerConfig {
  /// The most packets held (frames waiting behind a gap, and the gap's own frame). When a
  /// packet would make it more, the oldest gap is given up at once.
  pub max_packets: usize,
  /// How long a gap in the sequence numbers is waited for, from the first packet that showed
  /// it, before it is given up. `None` derives it: for video two round trips plus 20 ms
  /// once a round trip is known ([`FrameAssembler::set_rtt`]: one NACK and its
  /// retransmission, with margin), 200 ms before; for audio 40 ms (reordering only: audio
  /// is not retransmitted by default, and a late audio packet is a gap anyway).
  pub repair_wait: Option<Duration>,
  /// The longest derived wait.
  pub max_repair_wait: Duration,
  /// The shortest time between two key-frame requests while one is outstanding. `None`
  /// derives it: twice the round trip, at least 100 ms and at most 1 s, and 500 ms before a
  /// round trip is known (RFC 4585 section 3.5.4 and RFC 5104 section 4.3.1.2 leave the
  /// repetition to the receiver; RFC 7728 section 8.1's default round trip is 500 ms).
  pub key_frame_request_interval: Option<Duration>,
  /// The negotiated id of the Dependency Descriptor header extension, when it was
  /// negotiated: the descriptor then gives the frame boundaries and layers.
  pub dependency_descriptor_id: Option<u8>,
}

impl Default for AssemblerConfig {
  fn default() -> Self {
    Self {
      max_packets: 1024,
      repair_wait: None,
      max_repair_wait: Duration::from_secs(1),
      key_frame_request_interval: None,
      dependency_descriptor_id: None,
    }
  }
}

impl AssemblerConfig {
  /// The defaults.
  pub fn new() -> Self {
    Self::default()
  }

  /// The Dependency Descriptor's negotiated extension id.
  pub fn with_dependency_descriptor(mut self, id: u8) -> Self {
    self.dependency_descriptor_id = Some(id);
    self
  }

  /// A fixed wait for a gap ([`repair_wait`](Self::repair_wait)).
  pub fn with_repair_wait(mut self, wait: Duration) -> Self {
    self.repair_wait = Some(wait);
    self
  }

  /// The most packets held ([`max_packets`](Self::max_packets)).
  pub fn with_max_packets(mut self, max_packets: usize) -> Self {
    self.max_packets = max_packets;
    self
  }

  /// A fixed key-frame request interval
  /// ([`key_frame_request_interval`](Self::key_frame_request_interval)).
  pub fn with_key_frame_request_interval(mut self, interval: Duration) -> Self {
    self.key_frame_request_interval = Some(interval);
    self
  }
}

/// Why the assembler asks for a key frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFrameReason {
  /// The stream (or the stream after a reset) began with frames that are not key frames.
  NoKeyFrameYet,
  /// Packets were given up: the frames after them may predict from what was lost.
  Loss,
  /// The buffer was full and emptied itself.
  BufferFull,
  /// A Dependency Descriptor referred to a structure that never arrived.
  MissingStructure,
  /// A complete frame's payload did not parse.
  Malformed,
}

/// A key frame is needed on a stream: send a Picture Loss Indication (RFC 4585 section 6.3.1)
/// or, where only that was negotiated, a Full Intra Request (RFC 5104 section 4.3.1) for
/// `ssrc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyFrameRequest {
  /// The media SSRC to ask.
  pub ssrc: u32,
  /// Why.
  pub reason: KeyFrameReason,
}

/// What the assembler counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssemblerStats {
  /// Packets taken (duplicates, late and malformed ones included).
  pub packets_received: u64,
  /// Padding-only packets (no payload), which only fill sequence numbers.
  pub packets_padding: u64,
  /// Copies of a packet held already.
  pub packets_duplicate: u64,
  /// Packets that arrived after their place was delivered or given up.
  pub packets_late: u64,
  /// Packets whose payload descriptor did not parse.
  pub packets_malformed: u64,
  /// Sequence numbers given up (never arrived within the wait), and packets of the frames
  /// broken by them.
  pub packets_given_up: u64,
  /// Frames delivered.
  pub frames_delivered: u64,
  /// Key frames delivered.
  pub key_frames_delivered: u64,
  /// Complete frames dropped because they could not be decoded (waiting for a key frame,
  /// a payload that did not parse).
  pub frames_dropped: u64,
  /// Key-frame requests made.
  pub key_frame_requests: u64,
}

/// Where a packet starts a frame, as far as it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
  Yes,
  No,
  /// The format does not say (H.264, H.265, AV1 without the Dependency Descriptor): a frame
  /// starts after a packet with the marker or another timestamp. `head` is whether the
  /// payload at least begins a unit (not the continuation of a fragment).
  ByTimestamp {
    head: bool,
  },
}

#[derive(Debug, Clone)]
struct Slot {
  sequence_number: u16,
  timestamp: u32,
  marker: bool,
  ssrc: u32,
  payload_type: u8,
  payload: Bytes,
  arrival: Instant,
  start: Start,
  end: bool,
  keyframe: bool,
  padding: bool,
  spatial_id: u8,
  temporal_id: Option<u8>,
  descriptor: Option<Bytes>,
}

/// Assembles the frames of one received RTP stream (one SSRC).
///
/// Give it every RTP packet of the stream ([`push`](Self::push)), call
/// [`handle_timeout`](Self::handle_timeout) when [`poll_timeout`](Self::poll_timeout) says,
/// and take frames ([`poll_frame`](Self::poll_frame)) and key-frame requests
/// ([`poll_key_frame_request`](Self::poll_key_frame_request)) after each.
///
/// * **Order.** Frames come out in sequence-number order (decode order), each complete: from
///   the packet that starts it (payload descriptor, Dependency Descriptor, or for H.264 / H.265
///   the packet after another frame's last) to the packet that ends it (marker, VP9's `E`,
///   the descriptor's `end_of_frame`), every sequence number in between present. Packets may
///   arrive in any order; duplicates are dropped.
/// * **Repair.** A gap is waited for ([`AssemblerConfig::repair_wait`]): the engine's NACK
///   generator asks for the missing packets meanwhile, and a retransmission (folded back into
///   the stream by the engine, RFC 4588) fills it. Past the wait the gap is given up: the
///   frames it broke are dropped and the next frame is delivered with
///   [`ReceivedFrame::follows_loss`].
/// * **Key frames.** Video frames after a loss, and at the start of the stream, are delivered
///   only from a key frame on; until one arrives the assembler asks for one at
///   [`AssemblerConfig::key_frame_request_interval`]. Audio has no key frames: frames after a
///   gap are delivered at once.
///
/// It does not find references between frames (a lost frame of a discardable temporal layer
/// still waits for a key frame); `rtci-video`'s `ReceivePipeline` does, with playout timing.
#[derive(Debug)]
pub struct FrameAssembler {
  codec: FrameCodec,
  config: AssemblerConfig,
  packets: BTreeMap<i64, Slot>,
  highest: Option<i64>,
  /// The extended sequence number the next frame starts at; `None` until a start is known.
  next: Option<i64>,
  /// Packets at or before this one are late.
  floor: Option<i64>,
  /// The packet at `floor`, when it was here: its sequence number, whether it ended a frame
  /// (or was padding) and its timestamp. A frame start after it is known from it.
  tail: Option<(i64, bool, u32)>,
  /// When the gap at the head was first seen.
  gap_since: Option<Instant>,
  /// Video: frames are delivered from the next key frame on.
  need_keyframe: bool,
  /// Something showed a key frame is needed (not just the start of the stream).
  request_due: Option<KeyFrameReason>,
  last_request: Option<Instant>,
  requests: VecDeque<KeyFrameRequest>,
  ready: VecDeque<ReceivedFrame>,
  /// A loss since the last frame delivered.
  lost_since_delivery: bool,
  delivered_any: bool,
  descriptors: DependencyDescriptorReader,
  rtt: Option<Duration>,
  ssrc: u32,
  stats: AssemblerStats,
}

impl FrameAssembler {
  /// An assembler for a stream of `codec`.
  pub fn new(codec: FrameCodec, config: AssemblerConfig) -> Self {
    Self {
      codec,
      config,
      packets: BTreeMap::new(),
      highest: None,
      next: None,
      floor: None,
      tail: None,
      gap_since: None,
      need_keyframe: codec.is_video(),
      request_due: None,
      last_request: None,
      requests: VecDeque::new(),
      ready: VecDeque::new(),
      lost_since_delivery: false,
      delivered_any: false,
      descriptors: DependencyDescriptorReader::new(),
      rtt: None,
      ssrc: 0,
      stats: AssemblerStats::default(),
    }
  }

  /// The codec.
  pub fn codec(&self) -> FrameCodec {
    self.codec
  }

  /// What was counted.
  pub fn stats(&self) -> &AssemblerStats {
    &self.stats
  }

  /// Packets held.
  pub fn len(&self) -> usize {
    self.packets.len()
  }

  /// Whether no packet is held.
  pub fn is_empty(&self) -> bool {
    self.packets.is_empty()
  }

  /// Whether video frames are being dropped until a key frame arrives.
  pub fn waiting_for_key_frame(&self) -> bool {
    self.need_keyframe
  }

  /// The round-trip time, which the derived waits follow.
  pub fn set_rtt(&mut self, rtt: Duration) {
    self.rtt = Some(rtt);
  }

  /// How long a gap is waited for now.
  pub fn repair_wait(&self) -> Duration {
    if let Some(wait) = self.config.repair_wait {
      return wait;
    }
    if !self.codec.is_video() {
      return Duration::from_millis(40);
    }
    match self.rtt {
      Some(rtt) => (rtt
        .saturating_mul(2)
        .saturating_add(Duration::from_millis(20)))
      .clamp(Duration::from_millis(20), self.config.max_repair_wait),
      None => Duration::from_millis(200).min(self.config.max_repair_wait),
    }
  }

  fn request_interval(&self) -> Duration {
    if let Some(interval) = self.config.key_frame_request_interval {
      return interval;
    }
    match self.rtt {
      Some(rtt) => rtt
        .saturating_mul(2)
        .clamp(Duration::from_millis(100), Duration::from_secs(1)),
      None => Duration::from_millis(500),
    }
  }

  fn unwrap_sequence(&mut self, sequence_number: u16) -> i64 {
    let extended = match self.highest {
      None => i64::from(sequence_number),
      Some(highest) => {
        let delta = sequence_number.wrapping_sub(highest as u16) as i16;
        highest + i64::from(delta)
      }
    };
    self.highest = Some(self.highest.map_or(extended, |h| h.max(extended)));
    extended
  }

  /// Takes one RTP packet of the stream, arrived at `now`.
  pub fn push(&mut self, now: Instant, packet: Packet) {
    self.stats.packets_received += 1;
    self.ssrc = packet.header.ssrc;
    let seq = self.unwrap_sequence(packet.header.sequence_number);
    if self.floor.is_some_and(|f| seq <= f)
      || self.next.is_some_and(|n| seq < n)
    {
      self.stats.packets_late += 1;
      return;
    }
    if self.packets.contains_key(&seq) {
      self.stats.packets_duplicate += 1;
      return;
    }
    let Some(slot) = self.read_slot(now, &packet) else {
      self.stats.packets_malformed += 1;
      return;
    };
    if slot.padding {
      self.stats.packets_padding += 1;
    }
    self.packets.insert(seq, slot);
    if self.packets.len() > self.config.max_packets.max(16) {
      // Give the oldest gap up now; with none, start again from the next key frame.
      if !self.give_up(now) {
        let dropped = self.packets.len() as u64;
        self.stats.packets_given_up += dropped;
        self.floor = self.packets.keys().next_back().copied();
        self.packets.clear();
        self.next = None;
        self.lost(KeyFrameReason::BufferFull);
      }
    }
    self.advance(now);
  }

  /// What a packet says about its place in its frame. `None` for a malformed descriptor.
  fn read_slot(&self, now: Instant, packet: &Packet) -> Option<Slot> {
    let h = &packet.header;
    let payload = &packet.payload;
    let descriptor = self
      .config
      .dependency_descriptor_id
      .and_then(|id| h.get_extension(id));
    let mut slot = Slot {
      sequence_number: h.sequence_number,
      timestamp: h.timestamp,
      marker: h.marker,
      ssrc: h.ssrc,
      payload_type: h.payload_type,
      payload: payload.clone(),
      arrival: now,
      start: Start::Yes,
      end: true,
      keyframe: false,
      padding: payload.is_empty(),
      spatial_id: 0,
      temporal_id: None,
      descriptor: None,
    };
    if slot.padding {
      return Some(slot);
    }
    match self.codec {
      FrameCodec::Opus => {}
      FrameCodec::Vp8 => {
        let mut d = Vp8Packet::default();
        d.depacketize(payload).ok()?;
        slot.start = if d.s == 1 && d.pid == 0 {
          Start::Yes
        } else {
          Start::No
        };
        slot.end = h.marker;
        slot.keyframe = d.is_key_frame_start(payload);
        slot.temporal_id = (d.t == 1).then_some(d.tid);
      }
      FrameCodec::Vp9 => {
        let mut d = Vp9Packet::default();
        d.depacketize(payload).ok()?;
        slot.start = if d.b { Start::Yes } else { Start::No };
        slot.end = d.e || h.marker;
        slot.keyframe = d.is_key_frame_start(payload);
        slot.spatial_id = d.sid;
        slot.temporal_id = d.l.then_some(d.tid);
      }
      FrameCodec::Av1 => {
        let d = Av1Depacketizer::default();
        slot.start = Start::ByTimestamp {
          head: d.is_partition_head(payload),
        };
        slot.end = h.marker;
        slot.keyframe = d.is_key_frame_start(payload);
      }
      FrameCodec::H264 => {
        let d = H264Packet::default();
        slot.start = Start::ByTimestamp {
          head: d.is_partition_head(payload),
        };
        slot.end = h.marker;
        slot.keyframe = d.is_key_frame_start(payload);
      }
      FrameCodec::H265 => {
        let d = H265Packet::default();
        slot.start = Start::ByTimestamp {
          head: d.is_partition_head(payload),
        };
        slot.end = h.marker;
        slot.keyframe = d.is_key_frame_start(payload);
      }
    }
    if let Some(bytes) = descriptor {
      // The mandatory fields need no structure: the frame boundaries come from them.
      let (start, end, _, _) =
        DependencyDescriptor::unmarshal_mandatory(&bytes).ok()?;
      slot.start = if start { Start::Yes } else { Start::No };
      slot.end = end;
      slot.descriptor = Some(bytes);
    }
    Some(slot)
  }

  /// Whether the packet at `seq` is known to start a frame.
  fn starts_frame(&self, seq: i64, initial: bool) -> bool {
    let Some(slot) = self.packets.get(&seq) else {
      return false;
    };
    match slot.start {
      Start::Yes => true,
      Start::No => false,
      Start::ByTimestamp { head } => match self.packets.get(&(seq - 1)) {
        Some(previous) => {
          previous.end
            || previous.padding
            || previous.timestamp != slot.timestamp
        }
        None => match self.tail {
          Some((tail, end, timestamp)) if tail == seq - 1 => {
            end || timestamp != slot.timestamp
          }
          // Nothing before it: only the stream's very first packet is taken on
          // trust.
          _ => initial && head,
        },
      },
    }
  }

  /// The packets of the frame starting at `start`, when all are here: its last sequence
  /// number. `Err(hole)` names the first missing one.
  fn complete_frame(&self, start: i64) -> Result<i64, i64> {
    let Some(first) = self.packets.get(&start) else {
      return Err(start);
    };
    if first.padding {
      return Ok(start);
    }
    let mut seq = start;
    loop {
      let slot = self.packets.get(&seq).ok_or(seq)?;
      if slot.end {
        return Ok(seq);
      }
      if let Some(next) = self.packets.get(&(seq + 1))
        && matches!(next.start, Start::ByTimestamp { .. })
        && next.timestamp != first.timestamp
      {
        // A sender that did not mark its frame's last packet: the timestamp moved.
        return Ok(seq);
      }
      seq += 1;
    }
  }

  fn advance(&mut self, now: Instant) {
    loop {
      let Some(next) = self.next else {
        // Find a frame start: the stream's first packet, or after a gap given up.
        let initial = !self.delivered_any && self.floor.is_none();
        let start = self
          .packets
          .keys()
          .copied()
          .find(|&seq| self.starts_frame(seq, initial));
        match start {
          Some(start) => {
            let before: Vec<i64> =
              self.packets.range(..start).map(|(k, _)| *k).collect();
            if !before.is_empty() {
              self.stats.packets_given_up += before.len() as u64;
              for k in before {
                if let Some(slot) = self.packets.remove(&k) {
                  self.set_tail(k, &slot);
                }
              }
              self.floor = Some(start - 1);
            }
            self.next = Some(start);
            continue;
          }
          None => break,
        }
      };
      match self.complete_frame(next) {
        Ok(last) => {
          let slots: Vec<Slot> = (next..=last)
            .filter_map(|seq| self.packets.remove(&seq))
            .collect();
          self.next = Some(last + 1);
          self.floor = Some(last);
          if let Some(slot) = slots.last() {
            self.set_tail(last, slot);
          }
          self.gap_since = None;
          self.deliver(slots);
        }
        Err(hole) => {
          // A later packet shows the hole is a loss (or reordering): wait for it.
          let evidence = self.packets.range(hole + 1..).next().is_some();
          if !evidence {
            self.gap_since = None;
            break;
          }
          let since = *self.gap_since.get_or_insert(now);
          if now >= since + self.repair_wait() {
            self.give_up(now);
            continue;
          }
          break;
        }
      }
    }
    self.maybe_request(now);
  }

  /// Gives up the gap at the head: drops the packets before the first frame start after it.
  /// `false` when there is no gap.
  fn give_up(&mut self, _now: Instant) -> bool {
    let Some(next) = self.next else {
      return false;
    };
    let hole = match self.complete_frame(next) {
      Ok(_) => return false,
      Err(hole) => hole,
    };
    // The packets the gap broke: up to the first known frame start after the hole.
    let start = self
      .packets
      .range(hole + 1..)
      .map(|(k, _)| *k)
      .find(|&seq| self.starts_frame(seq, false));
    let end = start.unwrap_or_else(|| {
      self.packets.keys().next_back().map_or(hole, |k| k + 1)
    });
    let broken: Vec<i64> = self.packets.range(..end).map(|(k, _)| *k).collect();
    // The sequence numbers that never came, and the packets dropped with them.
    let missing = ((end - next) as u64).saturating_sub(broken.len() as u64);
    self.stats.packets_given_up += missing + broken.len() as u64;
    self.tail = None;
    for k in broken {
      if let Some(slot) = self.packets.remove(&k) {
        self.set_tail(k, &slot);
      }
    }
    self.floor = Some(end - 1);
    self.next = start;
    self.gap_since = None;
    self.lost(KeyFrameReason::Loss);
    true
  }

  fn set_tail(&mut self, seq: i64, slot: &Slot) {
    self.tail = Some((seq, slot.end || slot.padding, slot.timestamp));
  }

  fn lost(&mut self, reason: KeyFrameReason) {
    self.lost_since_delivery = true;
    if self.codec.is_video() {
      self.need_keyframe = true;
      self.request_due = Some(reason);
    }
  }

  fn maybe_request(&mut self, now: Instant) {
    if !self.need_keyframe {
      self.request_due = None;
      return;
    }
    let Some(reason) = self.request_due else {
      return;
    };
    if self
      .last_request
      .is_some_and(|last| now < last + self.request_interval())
    {
      return;
    }
    self.last_request = Some(now);
    self.stats.key_frame_requests += 1;
    self.requests.push_back(KeyFrameRequest {
      ssrc: self.ssrc,
      reason,
    });
  }

  fn deliver(&mut self, slots: Vec<Slot>) {
    let Some(first) = slots.first() else {
      return;
    };
    if first.padding {
      return;
    }
    // The Dependency Descriptor, in sequence order with the structure the reader keeps.
    let mut descriptor = None;
    let mut structure_missing = false;
    let mut malformed = false;
    if self.config.dependency_descriptor_id.is_some() {
      for slot in &slots {
        if let Some(bytes) = &slot.descriptor {
          match self.descriptors.read(bytes) {
            Ok(Some(d)) => {
              if descriptor.is_none() {
                descriptor = Some(d);
              }
            }
            Ok(None) => structure_missing = true,
            Err(_) => malformed = true,
          }
        }
      }
    }
    let data = depacketize(self.codec, &slots);
    let keyframe = slots.iter().any(|s| s.keyframe);
    if structure_missing || malformed || data.is_none() {
      self.stats.frames_dropped += 1;
      self.lost(if structure_missing {
        KeyFrameReason::MissingStructure
      } else {
        KeyFrameReason::Malformed
      });
      return;
    }
    if self.need_keyframe {
      if !keyframe {
        self.stats.frames_dropped += 1;
        self
          .request_due
          .get_or_insert(KeyFrameReason::NoKeyFrameYet);
        return;
      }
      self.need_keyframe = false;
      self.request_due = None;
    }
    let last = slots.last().unwrap_or(first);
    let (spatial_id, temporal_id) = match &descriptor {
      Some(d) => (d.spatial_id, d.temporal_id),
      None => (first.spatial_id, first.temporal_id.unwrap_or(0)),
    };
    self.stats.frames_delivered += 1;
    if keyframe {
      self.stats.key_frames_delivered += 1;
    }
    let follows_loss =
      std::mem::take(&mut self.lost_since_delivery) && self.delivered_any;
    self.delivered_any = true;
    self.ready.push_back(ReceivedFrame {
      codec: self.codec,
      data: data.unwrap_or_default(),
      ssrc: first.ssrc,
      payload_type: first.payload_type,
      rtp_timestamp: first.timestamp,
      sequence_numbers: (first.sequence_number, last.sequence_number),
      packets: slots.len(),
      arrival: slots
        .iter()
        .map(|s| s.arrival)
        .max()
        .unwrap_or(first.arrival),
      keyframe,
      spatial_id,
      temporal_id,
      end_of_picture: last.marker,
      dependency_descriptor: descriptor,
      follows_loss,
    });
  }

  /// The next complete frame, in decode order.
  pub fn poll_frame(&mut self) -> Option<ReceivedFrame> {
    self.ready.pop_front()
  }

  /// The next key-frame request to send.
  pub fn poll_key_frame_request(&mut self) -> Option<KeyFrameRequest> {
    self.requests.pop_front()
  }

  /// When [`handle_timeout`](Self::handle_timeout) is next due: the end of a gap's wait, or
  /// the next repetition of a key-frame request.
  pub fn poll_timeout(&self) -> Option<Instant> {
    let gap = self.gap_since.map(|since| since + self.repair_wait());
    let request =
      match (self.need_keyframe, self.request_due, self.last_request) {
        (true, Some(_), Some(last)) => Some(last + self.request_interval()),
        _ => None,
      };
    match (gap, request) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    }
  }

  /// Gives up gaps whose wait is over and repeats a key-frame request that is due.
  pub fn handle_timeout(&mut self, now: Instant) {
    self.advance(now);
  }
}

/// The bitstream of a frame: the depacketized payloads joined. `None` when one does not parse.
fn depacketize(codec: FrameCodec, slots: &[Slot]) -> Option<Bytes> {
  let mut out = BytesMut::new();
  let payloads = slots.iter().filter(|s| !s.padding);
  match codec {
    FrameCodec::Opus => {
      let mut d = OpusPacket;
      for s in payloads {
        out.extend_from_slice(&d.depacketize(&s.payload).ok()?);
      }
    }
    FrameCodec::Vp8 => {
      let mut d = Vp8Packet::default();
      for s in payloads {
        out.extend_from_slice(&d.depacketize(&s.payload).ok()?);
      }
    }
    FrameCodec::Vp9 => {
      let mut d = Vp9Packet::default();
      for s in payloads {
        out.extend_from_slice(&d.depacketize(&s.payload).ok()?);
      }
    }
    FrameCodec::Av1 => {
      let mut d = Av1Depacketizer::default();
      for s in payloads {
        out.extend_from_slice(&d.depacketize(&s.payload).ok()?);
      }
    }
    FrameCodec::H264 => {
      let mut d = H264Packet::default();
      for s in payloads {
        out.extend_from_slice(
          &d.depacketize_with_sequence_number(s.sequence_number, &s.payload)
            .ok()?,
        );
      }
    }
    FrameCodec::H265 => {
      let mut d = H265Packet::default();
      for s in payloads {
        out.extend_from_slice(
          &d.depacketize_with_sequence_number(s.sequence_number, &s.payload)
            .ok()?,
        );
      }
    }
  }
  Some(out.freeze())
}
