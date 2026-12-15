//! Send buffer for storing RTP packets for NACK retransmission.

/// Half of u16 max value, used for sequence number wraparound detection.
const UINT16_SIZE_HALF: u16 = 1 << 15;

/// Buffer for storing sent RTP packets to enable NACK-based retransmission.
///
/// The buffer uses a lazily allocated, power-of-two circular array indexed by
/// sequence number. It starts empty, allocates a small initial ring on first
/// write, and doubles up to `max_size` only when a live (non-expired) packet
/// would otherwise be overwritten. Low-rate tracks therefore keep a compact
/// ring while high-rate tracks grow to the full configured `max_size`.
pub(crate) struct SendBuffer {
  /// Circular buffer of packets (empty until first packet is added).
  packets: Vec<Option<rtp::Packet>>,
  /// Configured maximum size (power of 2, 1..=32768).
  max_size: u16,
  /// Current allocated size (0 until first packet, then power of 2 <= `max_size`).
  size: u16,
  /// `size.saturating_sub(1)`, used to index the circular buffer with `& mask`
  /// instead of `% size`.
  mask: u16,
  /// Highest sequence number added.
  highest_added: u16,
  /// Whether any packet has been added yet.
  started: bool,
}

/// Initial allocated ring size on first packet write (capped at `max_size`).
const INITIAL_SIZE: u16 = 16;

impl SendBuffer {
  /// Create a new send buffer with the specified maximum size.
  ///
  /// Size must be a power of 2 between 1 and 32768 (inclusive).
  /// Returns `None` if the size is invalid.
  pub(crate) fn new(size: u16) -> Option<Self> {
    // Valid sizes: 1, 2, 4, 8, 16, 32, 64, 128, ..., 32768
    let is_valid = (0..=15).any(|i| size == 1 << i);
    if !is_valid {
      return None;
    }

    Some(Self {
      packets: Vec::new(),
      max_size: size,
      size: 0,
      mask: 0,
      highest_added: 0,
      started: false,
    })
  }

  fn ensure_allocated(&mut self) {
    if self.size == 0 {
      let initial = self.max_size.min(INITIAL_SIZE);
      self.packets = vec![None; initial as usize];
      self.size = initial;
      self.mask = initial - 1;
    }
  }

  #[cold]
  #[inline(never)]
  fn grow(&mut self) {
    debug_assert!(self.size > 0 && self.size < self.max_size);
    let new_size = (self.size << 1).min(self.max_size);
    let new_mask = new_size - 1;
    let mut new_packets = Vec::with_capacity(new_size as usize);
    new_packets.resize_with(new_size as usize, || None);
    for packet in self.packets.drain(..).flatten() {
      let idx = (packet.header.sequence_number & new_mask) as usize;
      new_packets[idx] = Some(packet);
    }
    self.packets = new_packets;
    self.size = new_size;
    self.mask = new_mask;
  }

  #[inline]
  fn grow_for_seq(
    &mut self,
    seq: u16,
    diff: u16,
    is_live: &impl Fn(u16) -> bool,
  ) {
    if self.size >= self.max_size {
      return;
    }
    if diff == 1 {
      // Fast path: sequential packet — grow only if the single target slot holds a live packet.
      while self.size < self.max_size
        && self.packets[(seq & self.mask) as usize]
          .as_ref()
          .is_some_and(|p| {
            p.header.sequence_number != seq && is_live(p.header.sequence_number)
          })
      {
        self.grow();
      }
    } else if diff < UINT16_SIZE_HALF {
      while self.size < self.max_size {
        let steps = diff.min(self.size);
        let mut collision = false;
        let mut i = self.highest_added.wrapping_add(1);
        for _ in 0..steps {
          if let Some(p) = self.packets[(i & self.mask) as usize].as_ref()
            && p.header.sequence_number != i
            && seq.wrapping_sub(p.header.sequence_number) < self.max_size
            && is_live(p.header.sequence_number)
          {
            collision = true;
            break;
          }
          i = i.wrapping_add(1);
        }
        if collision {
          self.grow();
        } else {
          break;
        }
      }
    } else {
      let back = self.highest_added.wrapping_sub(seq);
      if back < self.max_size {
        while self.size < self.max_size && back >= self.size {
          self.grow();
        }
      }
    }
  }

  /// Add a copy of `packet` to the buffer, reusing the evicted slot's `csrc` and `extensions`
  /// `Vec` allocations when overwriting an occupied ring slot (0 heap allocations in steady
  /// state). Grows the ring lazily up to `max_size` only if a slot to be overwritten holds a
  /// packet for which `is_live(existing_seq)` returns `true`.
  pub(crate) fn add_cloned_with_live(
    &mut self,
    packet: &rtp::Packet,
    is_live: impl Fn(u16) -> bool,
  ) {
    self.ensure_allocated();
    let seq = packet.header.sequence_number;

    if !self.started {
      self.packets[(seq & self.mask) as usize] = Some(packet.clone());
      self.highest_added = seq;
      self.started = true;
      return;
    }

    let diff = seq.wrapping_sub(self.highest_added);
    if diff == 0 {
      return;
    }
    self.grow_for_seq(seq, diff, &is_live);
    if diff < UINT16_SIZE_HALF {
      let clear_count = diff.saturating_sub(1).min(self.size);
      let mut i = self.highest_added.wrapping_add(1);
      for _ in 0..clear_count {
        let idx = (i & self.mask) as usize;
        self.packets[idx] = None;
        i = i.wrapping_add(1);
      }
      self.highest_added = seq;
    }

    let idx = (seq & self.mask) as usize;
    if let Some(dst) = self.packets[idx].as_mut() {
      dst.header.version = packet.header.version;
      dst.header.padding = packet.header.padding;
      dst.header.extension = packet.header.extension;
      dst.header.marker = packet.header.marker;
      dst.header.payload_type = packet.header.payload_type;
      dst.header.sequence_number = packet.header.sequence_number;
      dst.header.timestamp = packet.header.timestamp;
      dst.header.ssrc = packet.header.ssrc;
      dst.header.extension_profile = packet.header.extension_profile;
      dst.header.extensions_padding = packet.header.extensions_padding;
      dst.header.padding_size = packet.header.padding_size;
      dst.header.csrc.clear();
      dst.header.csrc.extend_from_slice(&packet.header.csrc);
      dst.header.extensions.clone_from(&packet.header.extensions);
      dst.payload = packet.payload.clone();
    } else {
      self.packets[idx] = Some(packet.clone());
    }
  }

  /// Add an RTP packet to the buffer, growing up to `max_size` as needed.
  #[cfg(test)]
  pub(crate) fn add(&mut self, packet: rtp::Packet) {
    self.ensure_allocated();
    let seq = packet.header.sequence_number;

    if !self.started {
      self.packets[(seq & self.mask) as usize] = Some(packet);
      self.highest_added = seq;
      self.started = true;
      return;
    }

    let diff = seq.wrapping_sub(self.highest_added);
    if diff == 0 {
      // Duplicate, ignore
      return;
    }
    self.grow_for_seq(seq, diff, &|_| true);
    if diff < UINT16_SIZE_HALF {
      // Positive diff: seq > highest_added
      // Clear packets between highest_added and seq
      let clear_count = diff.saturating_sub(1).min(self.size);
      let mut i = self.highest_added.wrapping_add(1);
      for _ in 0..clear_count {
        let idx = (i & self.mask) as usize;
        self.packets[idx] = None;
        i = i.wrapping_add(1);
      }
      self.highest_added = seq;
    }
    // For negative diff (out of order), we still store but don't update highest_added

    let idx = (seq & self.mask) as usize;
    self.packets[idx] = Some(packet);
  }

  /// Get a packet by sequence number.
  ///
  /// Returns `None` if the packet is not in the buffer (either too old,
  /// never received, or was cleared).
  pub(crate) fn get(&self, seq: u16) -> Option<&rtp::Packet> {
    if !self.started || self.size == 0 {
      return None;
    }

    let diff = self.highest_added.wrapping_sub(seq);
    if diff >= UINT16_SIZE_HALF {
      // seq is ahead of highest_added (invalid)
      return None;
    }
    if diff >= self.size {
      // Too old, outside buffer range
      return None;
    }

    let idx = (seq & self.mask) as usize;
    let packet = self.packets[idx].as_ref()?;

    // Verify the sequence number matches (handle wraparound collisions)
    if packet.header.sequence_number != seq {
      return None;
    }

    Some(packet)
  }

  /// Takes the packet `seq` out of the buffer, so it can no longer be retransmitted.
  pub(crate) fn remove(&mut self, seq: u16) -> Option<rtp::Packet> {
    self.get(seq)?;
    self.packets[(seq & self.mask) as usize].take()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn make_packet(seq: u16) -> rtp::Packet {
    rtp::Packet {
      header: rtp::header::Header {
        sequence_number: seq,
        ..Default::default()
      },
      payload: vec![seq as u8].into(),
    }
  }

  #[test]
  fn test_send_buffer_invalid_size() {
    assert!(SendBuffer::new(0).is_none());
    assert!(SendBuffer::new(3).is_none());
    assert!(SendBuffer::new(5).is_none());
    assert!(SendBuffer::new(100).is_none());
  }

  #[test]
  fn test_send_buffer_valid_sizes() {
    assert!(SendBuffer::new(1).is_some());
    assert!(SendBuffer::new(2).is_some());
    assert!(SendBuffer::new(8).is_some());
    assert!(SendBuffer::new(1024).is_some());
    assert!(SendBuffer::new(32768).is_some());
  }

  #[test]
  fn test_send_buffer_basic() {
    let mut buf = SendBuffer::new(8).unwrap();

    // Add packet
    buf.add(make_packet(0));
    assert!(buf.get(0).is_some());
    assert_eq!(buf.get(0).unwrap().header.sequence_number, 0);

    // Get non-existent packet
    assert!(buf.get(1).is_none());
  }

  #[test]
  fn test_send_buffer_overwrite() {
    let mut buf = SendBuffer::new(8).unwrap();

    // Fill buffer
    for i in 0..8 {
      buf.add(make_packet(i));
    }

    // All packets should be retrievable
    for i in 0..8 {
      assert!(buf.get(i).is_some());
    }

    // Add packet that wraps (seq 8 overwrites seq 0's slot)
    buf.add(make_packet(8));
    assert!(buf.get(8).is_some());
    assert!(buf.get(0).is_none()); // Should be gone (different seq in same slot)
  }

  #[test]
  fn test_send_buffer_gap_clears_packets() {
    let mut buf = SendBuffer::new(8).unwrap();

    buf.add(make_packet(0));
    buf.add(make_packet(1));
    buf.add(make_packet(2));

    // Jump ahead, packets 3-4 should be cleared
    buf.add(make_packet(5));

    assert!(buf.get(0).is_some());
    assert!(buf.get(1).is_some());
    assert!(buf.get(2).is_some());
    assert!(buf.get(3).is_none()); // Cleared
    assert!(buf.get(4).is_none()); // Cleared
    assert!(buf.get(5).is_some());
  }

  #[test]
  fn test_send_buffer_out_of_range() {
    let mut buf = SendBuffer::new(8).unwrap();

    for i in 0..8 {
      buf.add(make_packet(i));
    }

    // Add more packets to push old ones out of range
    for i in 8..16 {
      buf.add(make_packet(i));
    }

    // Old packets should be out of range
    for i in 0..8 {
      assert!(buf.get(i).is_none());
    }

    // New packets should be available
    for i in 8..16 {
      assert!(buf.get(i).is_some());
    }
  }

  #[test]
  fn test_send_buffer_wraparound() {
    let mut buf = SendBuffer::new(8).unwrap();

    // Start near wraparound
    buf.add(make_packet(65534));
    buf.add(make_packet(65535));
    buf.add(make_packet(0));
    buf.add(make_packet(1));

    assert!(buf.get(65534).is_some());
    assert!(buf.get(65535).is_some());
    assert!(buf.get(0).is_some());
    assert!(buf.get(1).is_some());
  }

  #[test]
  fn test_send_buffer_out_of_order() {
    let mut buf = SendBuffer::new(8).unwrap();

    buf.add(make_packet(0));
    buf.add(make_packet(2)); // Skip 1
    buf.add(make_packet(1)); // Out of order

    assert!(buf.get(0).is_some());
    assert!(buf.get(1).is_some());
    assert!(buf.get(2).is_some());
  }
}
