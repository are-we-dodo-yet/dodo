use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
/// Compares byte strings in constant time: `rtci-crypto`'s comparison (`subtle`), unequal
/// when the lengths differ. Used for the State Cookie (RFC 9260 section 5.1.5) and the
/// HEARTBEAT nonce, both values a forger must not learn byte by byte.
pub(crate) use crypto::constant_time_eq;

use crate::shared::AssociationId;

/// Generates association id for incoming associations
pub trait AssociationIdGenerator: Send + Sync {
  /// Generates a new AID
  ///
  /// Association IDs MUST NOT contain any information that can be used by
  /// an external observer (that is, one that does not cooperate with the
  /// issuer) to correlate them with other Association IDs for the same
  /// Association.
  fn generate_aid(&mut self) -> AssociationId;

  /// Returns the lifetime of generated Association IDs
  ///
  /// Association IDs will be retired after the returned `Duration`, if any. Assumed to be constant.
  fn aid_lifetime(&self) -> Option<Duration>;
}

/// Generates nonzero, unpredictable SCTP verification tags.
///
/// SCTP is usable as a standalone crate and does not naturally own an RTC crypto provider. The
/// `rand` convenience API used here draws from its thread-local CSPRNG, preserving that standalone
/// API while satisfying the verification tag's security requirement.
#[derive(Default, Debug, Clone, Copy)]
pub struct RandomAssociationIdGenerator {
  lifetime: Option<Duration>,
}

impl RandomAssociationIdGenerator {
  /// Initialize Random AID generator
  pub fn new() -> Self {
    RandomAssociationIdGenerator::default()
  }

  /// Set the lifetime of CIDs created by this generator
  pub fn set_lifetime(&mut self, d: Duration) -> &mut Self {
    self.lifetime = Some(d);
    self
  }
}

impl AssociationIdGenerator for RandomAssociationIdGenerator {
  fn generate_aid(&mut self) -> AssociationId {
    loop {
      let association_id = shared::random::random::<u32>();
      if association_id != 0 {
        return association_id;
      }
    }
  }

  fn aid_lifetime(&self) -> Option<Duration> {
    self.lifetime
  }
}

/// Where an endpoint and its associations draw their random values from: verification tags,
/// initial TSNs, unauthenticated State Cookies, the Initiate Tag of an INIT ACK for an
/// existing association, HEARTBEAT nonces and the HEARTBEAT timer's jitter.
///
/// By default `rand`'s thread-local CSPRNG (through `shared::random`, which a test's
/// deterministic source can take over), so that `rtci-sctp` stays usable without an RTC
/// crypto provider. With one ([`EndpointConfig::random_source`](crate::EndpointConfig::random_source))
/// every value comes from `RTCCryptoProvider::random()`, as in the other crates of the
/// workspace: a caller that seeds that source gets the same values in every run. Should the
/// provider fail to give randomness, the value comes from `rand` instead: the values need
/// unpredictability, not a particular source.
#[derive(Clone, Default)]
pub(crate) struct RandomSource(Option<Arc<dyn crypto::RTCCryptoProvider>>);

impl RandomSource {
  pub(crate) fn new(
    provider: Option<Arc<dyn crypto::RTCCryptoProvider>>,
  ) -> Self {
    Self(provider)
  }

  pub(crate) fn fill(&self, output: &mut [u8]) {
    let drawn = self
      .0
      .as_ref()
      .is_some_and(|provider| provider.random().fill(output).is_ok());
    if !drawn {
      shared::random::fill(output);
    }
  }

  pub(crate) fn u32(&self) -> u32 {
    let mut bytes = [0u8; 4];
    self.fill(&mut bytes);
    u32::from_be_bytes(bytes)
  }

  pub(crate) fn u64(&self) -> u64 {
    let mut bytes = [0u8; 8];
    self.fill(&mut bytes);
    u64::from_be_bytes(bytes)
  }

  /// A random value other than zero (a verification tag, RFC 9260 3.3.2).
  pub(crate) fn nonzero_u32(&self) -> u32 {
    loop {
      let value = self.u32();
      if value != 0 {
        return value;
      }
    }
  }
}

impl fmt::Debug for RandomSource {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("RandomSource")
      .field(&self.0.as_ref().map(|provider| provider.name()))
      .finish()
  }
}

/// The verification tags of an endpoint whose configuration names a random source.
#[derive(Debug, Clone)]
pub(crate) struct SourcedAssociationIdGenerator(pub(crate) RandomSource);

impl AssociationIdGenerator for SourcedAssociationIdGenerator {
  fn generate_aid(&mut self) -> AssociationId {
    self.0.nonzero_u32()
  }

  fn aid_lifetime(&self) -> Option<Duration> {
    None
  }
}

const PADDING_MULTIPLE: usize = 4;

pub(crate) fn get_padding_size(len: usize) -> usize {
  (PADDING_MULTIPLE - (len % PADDING_MULTIPLE)) % PADDING_MULTIPLE
}

/// Allocate and zero this data once.
/// We need to use it for the checksum and don't want to allocate/clear each time.
pub(crate) static FOUR_ZEROES: Bytes = Bytes::from_static(&[0, 0, 0, 0]);

/// Fastest way to do a crc32 without allocating.
///
/// The `crc32c` crate dispatches to the hardware CRC-32C instruction at
/// runtime (SSE 4.2 on x86_64, ARMv8 CRC on aarch64) and falls back to a
/// software table elsewhere. On ~MTU-sized DataChannel packets this is an
/// order of magnitude faster than the former compile-time slice-by-16 table,
/// which dominated the end-to-end transfer profile (~32% of cycles across
/// marshal + unmarshal). The resulting checksum is bit-identical.
pub(crate) fn generate_packet_checksum(raw: &Bytes) -> u32 {
  let crc = crc32c::crc32c(&raw[0..8]);
  let crc = crc32c::crc32c_append(crc, &FOUR_ZEROES[..]);
  crc32c::crc32c_append(crc, &raw[12..])
}

/// A [`BytesSource`] implementation for `&'a mut [Bytes]`
///
/// The type allows to dequeue [`Bytes`] chunks from an array of chunks, up to
/// a configured limit.
pub struct BytesArray<'a> {
  /// The wrapped slice of `Bytes`
  chunks: &'a mut [Bytes],
  /// The amount of chunks consumed from this source
  consumed: usize,
  length: usize,
}

impl<'a> BytesArray<'a> {
  pub fn from_chunks(chunks: &'a mut [Bytes]) -> Self {
    let mut length = 0;
    for chunk in chunks.iter() {
      length += chunk.len();
    }

    Self {
      chunks,
      consumed: 0,
      length,
    }
  }
}

impl BytesSource for BytesArray<'_> {
  fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize) {
    // The loop exists to skip empty chunks while still marking them as
    // consumed
    let mut chunks_consumed = 0;

    while self.consumed < self.chunks.len() {
      let chunk = &mut self.chunks[self.consumed];

      if chunk.len() <= limit {
        let chunk = std::mem::take(chunk);
        self.consumed += 1;
        chunks_consumed += 1;
        if chunk.is_empty() {
          continue;
        }
        return (chunk, chunks_consumed);
      } else if limit > 0 {
        let chunk = chunk.split_to(limit);
        return (chunk, chunks_consumed);
      } else {
        break;
      }
    }

    (Bytes::new(), chunks_consumed)
  }

  fn has_remaining(&self) -> bool {
    self.consumed < self.length
  }

  fn remaining(&self) -> usize {
    self.length - self.consumed
  }
}

/// A [`BytesSource`] implementation for a single [`Bytes`]
///
/// Chunks are yielded as zero-copy refcounted slices of the original buffer
/// (via `split_to`) instead of freshly allocated copies, eliminating one
/// allocation + full-payload memcpy per fragment on the send path.
pub struct BytesChunk {
  data: Bytes,
}

impl BytesChunk {
  pub fn new(data: &Bytes) -> Self {
    Self { data: data.clone() }
  }
}

impl BytesSource for BytesChunk {
  fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize) {
    let limit = limit.min(self.data.len());
    if limit == 0 {
      return (Bytes::new(), 0);
    }

    let chunk = self.data.split_to(limit);
    let chunks_consumed = if self.data.is_empty() { 1 } else { 0 };
    (chunk, chunks_consumed)
  }

  fn has_remaining(&self) -> bool {
    !self.data.is_empty()
  }

  fn remaining(&self) -> usize {
    self.data.len()
  }
}

/// A [`BytesSource`] implementation for `&[u8]`
///
/// The type allows to dequeue a single [`Bytes`] chunk, which will be lazily
/// created from a reference. This allows to defer the allocation until it is
/// known how much data needs to be copied.
pub struct ByteSlice<'a> {
  /// The wrapped byte slice
  data: &'a [u8],
}

impl<'a> ByteSlice<'a> {
  pub fn from_slice(data: &'a [u8]) -> Self {
    Self { data }
  }
}

impl BytesSource for ByteSlice<'_> {
  fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize) {
    let limit = limit.min(self.data.len());
    if limit == 0 {
      return (Bytes::new(), 0);
    }

    let chunk = Bytes::from(self.data[..limit].to_owned());
    self.data = &self.data[chunk.len()..];

    let chunks_consumed = if self.data.is_empty() { 1 } else { 0 };
    (chunk, chunks_consumed)
  }

  fn has_remaining(&self) -> bool {
    !self.data.is_empty()
  }

  fn remaining(&self) -> usize {
    self.data.len()
  }
}

/// A source of one or more buffers which can be converted into `Bytes` buffers on demand
///
/// The purpose of this data type is to defer conversion as long as possible,
/// so that no heap allocation is required in case no data is writable.
pub trait BytesSource {
  /// Returns the next chunk from the source of owned chunks.
  ///
  /// This method will consume parts of the source.
  /// Calling it will yield `Bytes` elements up to the configured `limit`.
  ///
  /// The method returns a tuple:
  /// - The first item is the yielded `Bytes` element. The element will be
  ///   empty if the limit is zero or no more data is available.
  /// - The second item returns how many complete chunks inside the source had
  ///   had been consumed. This can be less than 1, if a chunk inside the
  ///   source had been truncated in order to adhere to the limit. It can also
  ///   be more than 1, if zero-length chunks had been skipped.
  fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize);

  fn has_remaining(&self) -> bool;

  fn remaining(&self) -> usize;
}

/// Serial Number Arithmetic (RFC 1982)
#[inline]
pub(crate) fn sna32lt(i1: u32, i2: u32) -> bool {
  (i1 < i2 && i2 - i1 < 1 << 31) || (i1 > i2 && i1 - i2 > 1 << 31)
}

#[inline]
pub(crate) fn sna32lte(i1: u32, i2: u32) -> bool {
  i1 == i2 || sna32lt(i1, i2)
}

#[inline]
pub(crate) fn sna32gt(i1: u32, i2: u32) -> bool {
  (i1 < i2 && (i2 - i1) >= 1 << 31) || (i1 > i2 && (i1 - i2) <= 1 << 31)
}

#[inline]
pub(crate) fn sna32gte(i1: u32, i2: u32) -> bool {
  i1 == i2 || sna32gt(i1, i2)
}

#[inline]
pub(crate) fn sna32eq(i1: u32, i2: u32) -> bool {
  i1 == i2
}

#[inline]
pub(crate) fn sna16lt(i1: u16, i2: u16) -> bool {
  (i1 < i2 && (i2 - i1) < 1 << 15) || (i1 > i2 && (i1 - i2) > 1 << 15)
}

#[inline]
pub(crate) fn sna16lte(i1: u16, i2: u16) -> bool {
  i1 == i2 || sna16lt(i1, i2)
}

#[inline]
pub(crate) fn sna16gt(i1: u16, i2: u16) -> bool {
  (i1 < i2 && (i2 - i1) >= 1 << 15) || (i1 > i2 && (i1 - i2) <= 1 << 15)
}

#[inline]
pub(crate) fn sna16gte(i1: u16, i2: u16) -> bool {
  i1 == i2 || sna16gt(i1, i2)
}

#[inline]
pub(crate) fn sna16eq(i1: u16, i2: u16) -> bool {
  i1 == i2
}

#[cfg(test)]
mod test {
  use shared::error::Result;

  use super::*;

  #[test]
  fn constant_time_eq_is_equality_and_unequal_lengths_differ() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(&[7u8; 32], &[7u8; 32]));
    let mut other = [7u8; 32];
    other[31] ^= 1;
    assert!(!constant_time_eq(&[7u8; 32], &other));
    other = [7u8; 32];
    other[0] ^= 0x80;
    assert!(!constant_time_eq(&[7u8; 32], &other));
    // A prefix is not equal: the length is compared first.
    assert!(!constant_time_eq(&[7u8; 32], &[7u8; 31]));
    assert!(!constant_time_eq(&[7u8; 8], &[7u8; 16]));
    assert!(!constant_time_eq(b"", b"\0"));
  }

  #[test]
  fn random_association_ids_are_nonzero() {
    let mut generator = RandomAssociationIdGenerator::new();
    for _ in 0..128 {
      assert_ne!(generator.generate_aid(), 0);
    }
  }

  #[test]
  fn test_bytes_chunk_pops_zero_copy_slices() {
    let data = Bytes::from(vec![0x5au8; 100]);
    let mut source = BytesChunk::new(&data);
    assert!(source.has_remaining());
    assert_eq!(100, source.remaining());

    let (chunk, consumed) = source.pop_chunk(60);
    assert_eq!(60, chunk.len());
    assert_eq!(0, consumed, "chunk is not fully consumed yet");
    // Zero-copy: the yielded chunk aliases the original allocation.
    assert_eq!(data[..60].as_ptr(), chunk.as_ptr());

    let (chunk, consumed) = source.pop_chunk(60);
    assert_eq!(40, chunk.len(), "only the remainder is left");
    assert_eq!(1, consumed, "chunk is fully consumed");
    assert_eq!(data[60..].as_ptr(), chunk.as_ptr());

    assert!(!source.has_remaining());
    assert_eq!(0, source.remaining());
  }

  #[test]
  fn test_bytes_chunk_pop_with_zero_limit() {
    let data = Bytes::from_static(b"abc");
    let mut source = BytesChunk::new(&data);

    let (chunk, consumed) = source.pop_chunk(0);
    assert!(chunk.is_empty());
    assert_eq!(0, consumed);
    assert!(source.has_remaining());
    assert_eq!(3, source.remaining());
  }

  const DIV: isize = 16;

  #[test]
  fn test_serial_number_arithmetic32bit() -> Result<()> {
    const SERIAL_BITS: u32 = 32;
    const INTERVAL: u32 =
      ((1u64 << (SERIAL_BITS as u64)) / (DIV as u64)) as u32;
    const MAX_FORWARD_DISTANCE: u32 = 1 << ((SERIAL_BITS - 1) - 1);
    const MAX_BACKWARD_DISTANCE: u32 = 1 << (SERIAL_BITS - 1);

    for i in 0..DIV as u32 {
      let s1 = i * INTERVAL;
      let s2f = s1.checked_add(MAX_FORWARD_DISTANCE);
      let s2b = s1.checked_add(MAX_BACKWARD_DISTANCE);

      if let (Some(s2f), Some(s2b)) = (s2f, s2b) {
        assert!(
          sna32lt(s1, s2f),
          "s1 < s2 should be true: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          !sna32lt(s1, s2b),
          "s1 < s2 should be false: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          !sna32gt(s1, s2f),
          "s1 > s2 should be false: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          sna32gt(s1, s2b),
          "s1 > s2 should be true: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          sna32lte(s1, s2f),
          "s1 <= s2 should be true: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          !sna32lte(s1, s2b),
          "s1 <= s2 should be false: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          !sna32gte(s1, s2f),
          "s1 >= s2 should be fales: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          sna32gte(s1, s2b),
          "s1 >= s2 should be true: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          sna32eq(s2b, s2b),
          "s2 == s2 should be true: s2={} s2={}",
          s2b,
          s2b
        );
        assert!(
          sna32lte(s2b, s2b),
          "s2 == s2 should be true: s2={} s2={}",
          s2b,
          s2b
        );
        assert!(
          sna32gte(s2b, s2b),
          "s2 == s2 should be true: s2={} s2={}",
          s2b,
          s2b
        );
      }

      if let Some(s1add1) = s1.checked_add(1) {
        assert!(
          !sna32eq(s1, s1add1),
          "s1 == s1+1 should be false: s1={} s1+1={}",
          s1,
          s1add1
        );
      }

      if let Some(s1sub1) = s1.checked_sub(1) {
        assert!(
          !sna32eq(s1, s1sub1),
          "s1 == s1-1 hould be false: s1={} s1-1={}",
          s1,
          s1sub1
        );
      }

      assert!(
        sna32eq(s1, s1),
        "s1 == s1 should be true: s1={} s2={}",
        s1,
        s1
      );
      assert!(
        sna32lte(s1, s1),
        "s1 == s1 should be true: s1={} s2={}",
        s1,
        s1
      );

      assert!(
        sna32gte(s1, s1),
        "s1 == s1 should be true: s1={} s2={}",
        s1,
        s1
      );
    }

    Ok(())
  }

  #[test]
  fn test_serial_number_arithmetic16bit() -> Result<()> {
    const SERIAL_BITS: u16 = 16;
    const INTERVAL: u16 =
      ((1u64 << (SERIAL_BITS as u64)) / (DIV as u64)) as u16;
    const MAX_FORWARD_DISTANCE: u16 = 1 << ((SERIAL_BITS - 1) - 1);
    const MAX_BACKWARD_DISTANCE: u16 = 1 << (SERIAL_BITS - 1);

    for i in 0..DIV as u16 {
      let s1 = i * INTERVAL;
      let s2f = s1.checked_add(MAX_FORWARD_DISTANCE);
      let s2b = s1.checked_add(MAX_BACKWARD_DISTANCE);

      if let (Some(s2f), Some(s2b)) = (s2f, s2b) {
        assert!(
          sna16lt(s1, s2f),
          "s1 < s2 should be true: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          !sna16lt(s1, s2b),
          "s1 < s2 should be false: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          !sna16gt(s1, s2f),
          "s1 > s2 should be fales: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          sna16gt(s1, s2b),
          "s1 > s2 should be true: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          sna16lte(s1, s2f),
          "s1 <= s2 should be true: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          !sna16lte(s1, s2b),
          "s1 <= s2 should be false: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          !sna16gte(s1, s2f),
          "s1 >= s2 should be fales: s1={} s2={}",
          s1,
          s2f
        );
        assert!(
          sna16gte(s1, s2b),
          "s1 >= s2 should be true: s1={} s2={}",
          s1,
          s2b
        );

        assert!(
          sna16eq(s2b, s2b),
          "s2 == s2 should be true: s2={} s2={}",
          s2b,
          s2b
        );
        assert!(
          sna16lte(s2b, s2b),
          "s2 == s2 should be true: s2={} s2={}",
          s2b,
          s2b
        );
        assert!(
          sna16gte(s2b, s2b),
          "s2 == s2 should be true: s2={} s2={}",
          s2b,
          s2b
        );
      }

      assert!(
        sna16eq(s1, s1),
        "s1 == s1 should be true: s1={} s2={}",
        s1,
        s1
      );

      if let Some(s1add1) = s1.checked_add(1) {
        assert!(
          !sna16eq(s1, s1add1),
          "s1 == s1+1 should be false: s1={} s1+1={}",
          s1,
          s1add1
        );
      }
      if let Some(s1sub1) = s1.checked_sub(1) {
        assert!(
          !sna16eq(s1, s1sub1),
          "s1 == s1-1 hould be false: s1={} s1-1={}",
          s1,
          s1sub1
        );
      }

      assert!(
        sna16lte(s1, s1),
        "s1 == s1 should be true: s1={} s2={}",
        s1,
        s1
      );
      assert!(
        sna16gte(s1, s1),
        "s1 == s1 should be true: s1={} s2={}",
        s1,
        s1
      );
    }

    Ok(())
  }
}
