//! What an interceptor wrote on the first transmission of a packet, for the packet that
//! passes again.
//!
//! Without a retransmission format (RFC 4588) the NACK responder answers a request with the
//! packet again as it was sent: the media SSRC, the same sequence number. Under SRTP that is
//! the packet index of the first transmission, and a packet index protects one packet (RFC
//! 3711 section 3.3.1: a sender must not reuse an index with the same key; RFC 7714 section
//! 8.1 for the AEAD nonce): the SRTP sender protects the same packet again, which yields the
//! same bytes, and refuses a different one. The responder holds the packet as the application
//! wrote it, and sits application-ward of the interceptors that write a header extension per
//! transmission (the transport-wide sequence number, the abs-send-time stamp, the RFC 6051
//! timestamp). Each of them therefore gives a packet that passes again, marked
//! [`Attribute::Retransmission`](crate::Attribute::Retransmission) under an SSRC and sequence
//! number it has seen, what it gave the first transmission, so the packet reaches the SRTP
//! sender byte for byte as it first left. An RTX retransmission never matches: it is a new
//! packet of the retransmission stream, with a sequence number of its own.

use std::collections::BTreeMap;

/// How many recent packets of a stream are remembered: the NACK responder's own send buffer
/// holds 1024 packets by default, and nothing older can be asked for again.
const REMEMBERED: usize = crate::twcc::sender::REMEMBERED;
const RING_MASK: usize = REMEMBERED - 1;

/// Fixed power-of-2 ring of recent packets of one stream, indexed by `sequence_number & RING_MASK`:
/// O(1) lookup and insert with zero steady-state allocations.
#[derive(Debug)]
struct Stream<V> {
  slots: Box<[Option<(u16, V)>]>,
}

impl<V> Stream<V> {
  fn new() -> Self {
    debug_assert!(REMEMBERED.is_power_of_two());
    let mut slots = Vec::with_capacity(REMEMBERED);
    slots.resize_with(REMEMBERED, || None);
    Self {
      slots: slots.into_boxed_slice(),
    }
  }
}

/// What an interceptor wrote on the first transmission of each recent packet, by SSRC and
/// sequence number.
///
/// Keeps the first SSRC inline in `primary` so steady-state single-SSRC media avoids `BTreeMap`
/// lookups on every outbound RTP packet.
#[derive(Debug)]
pub(crate) struct FirstTransmissions<V> {
  primary: Option<(u32, Stream<V>)>,
  streams: BTreeMap<u32, Stream<V>>,
}

impl<V> Default for FirstTransmissions<V> {
  fn default() -> Self {
    Self {
      primary: None,
      streams: BTreeMap::new(),
    }
  }
}

impl<V> FirstTransmissions<V> {
  /// Remembers `value` as what the packet `sequence_number` of `ssrc` was given.
  #[inline]
  pub(crate) fn remember(&mut self, ssrc: u32, sequence_number: u16, value: V) {
    let idx = usize::from(sequence_number) & RING_MASK;
    if let Some((primary_ssrc, stream)) = &mut self.primary {
      if *primary_ssrc == ssrc {
        stream.slots[idx] = Some((sequence_number, value));
        return;
      }
    } else if self.streams.is_empty() {
      let mut stream = Stream::new();
      stream.slots[idx] = Some((sequence_number, value));
      self.primary = Some((ssrc, stream));
      return;
    }
    let stream = self.streams.entry(ssrc).or_insert_with(Stream::new);
    stream.slots[idx] = Some((sequence_number, value));
  }

  /// What the packet `sequence_number` of `ssrc` was given when it first passed, if it is
  /// still remembered.
  #[inline]
  pub(crate) fn of(&self, ssrc: u32, sequence_number: u16) -> Option<&V> {
    let idx = usize::from(sequence_number) & RING_MASK;
    if let Some((primary_ssrc, stream)) = &self.primary
      && *primary_ssrc == ssrc
    {
      return match &stream.slots[idx] {
        Some((seq, value)) if *seq == sequence_number => Some(value),
        _ => None,
      };
    }
    let stream = self.streams.get(&ssrc)?;
    match &stream.slots[idx] {
      Some((seq, value)) if *seq == sequence_number => Some(value),
      _ => None,
    }
  }

  /// Forgets the stream `ssrc`.
  pub(crate) fn forget(&mut self, ssrc: u32) {
    if self
      .primary
      .as_ref()
      .is_some_and(|(primary_ssrc, _)| *primary_ssrc == ssrc)
    {
      self.primary = None;
      if let Some((next_ssrc, next_stream)) = self.streams.pop_first() {
        self.primary = Some((next_ssrc, next_stream));
      }
      return;
    }
    self.streams.remove(&ssrc);
  }

  /// How many packets are remembered, over all streams.
  #[cfg(test)]
  pub(crate) fn len(&self) -> usize {
    let primary_len = self.primary.as_ref().map_or(0, |(_, stream)| {
      stream.slots.iter().filter(|slot| slot.is_some()).count()
    });
    primary_len
      + self
        .streams
        .values()
        .map(|stream| stream.slots.iter().filter(|slot| slot.is_some()).count())
        .sum::<usize>()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A stream remembers its most recent packets only, however many pass.
  #[test]
  fn the_oldest_packets_are_forgotten() {
    let mut first = FirstTransmissions::default();
    for sequence_number in 0..3000u16 {
      first.remember(7, sequence_number, sequence_number);
      // The same packet again changes nothing.
      first.remember(7, sequence_number, sequence_number);
    }
    assert_eq!(REMEMBERED, first.len());
    assert_eq!(None, first.of(7, 0));
    assert_eq!(Some(&2999), first.of(7, 2999));
    assert_eq!(
      Some(&(3000 - REMEMBERED as u16)),
      first.of(7, 3000 - REMEMBERED as u16)
    );
    assert_eq!(None, first.of(8, 2999));
    first.forget(7);
    assert_eq!(0, first.len());
  }
}
