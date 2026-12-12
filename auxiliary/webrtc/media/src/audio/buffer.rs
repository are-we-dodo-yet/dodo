//! Multi-channel audio buffers.
//!
//! A buffer is a flat slice of samples plus a [`BufferInfo`](crate::audio::buffer::BufferInfo) recording how many channels and
//! frames it holds. The layout is a type parameter: [`Interleaved`](crate::audio::buffer::layout::Interleaved) stores
//! one sample per channel per frame (what most audio APIs use), while
//! [`Deinterleaved`](crate::audio::buffer::layout::Deinterleaved) stores each channel contiguously.
//!
//! Encoding a layout in the type rather than a runtime flag means indexing is resolved at compile
//! time and the two cannot be mixed up. [`FromBytes`](crate::audio::buffer::FromBytes) and [`ToByteBufferRef`](crate::audio::buffer::ToByteBufferRef) convert to and from
//! raw bytes in a caller-chosen endianness.
/// Channel and frame counts for a buffer.
pub mod info;
/// The interleaved and deinterleaved buffer layouts.
pub mod layout;

use std::ops::Range;

use byteorder::ByteOrder;
pub use info::BufferInfo;
pub use layout::BufferLayout;
use layout::Deinterleaved;
use layout::Interleaved;
use thiserror::Error;

/// Decodes a buffer from raw little- or big-endian bytes.
///
/// `L` is the [`BufferLayout`] the decoded samples are arranged in.
pub trait FromBytes<L>: Sized {
  /// The error type produced by a failed conversion.
  type Error;

  /// Decodes `channels` channels of samples from `bytes`, reading in byte order `B`.
  ///
  /// # Errors
  ///
  /// Fails if `bytes` is too short for a whole number of frames.
  fn from_bytes<B: ByteOrder>(
    bytes: &[u8],
    channels: usize,
  ) -> Result<Self, Self::Error>;
}

/// Encodes a buffer into raw bytes in a caller-chosen endianness.
pub trait ToByteBufferRef<L>: Sized {
  /// The error type produced by a failed conversion.
  type Error;

  /// The number of bytes [`Self::to_bytes`] will write.
  fn bytes_len(&self);
  /// Encodes the buffer into `bytes` in byte order `B`, returning the bytes written.
  ///
  /// # Errors
  ///
  /// Fails if `bytes` is too short.
  fn to_bytes<B: ByteOrder>(
    &self,
    bytes: &mut [u8],
    channels: usize,
  ) -> Result<usize, Self::Error>;
}

#[derive(Debug, Error, PartialEq, Eq)]
/// Errors from converting between buffers and raw bytes.
#[non_exhaustive]
pub enum Error {
  #[error("Unexpected end of buffer: (expected: {expected}, actual: {actual})")]
  /// The byte slice was too short to hold the expected number of samples.
  UnexpectedEndOfBuffer {
    /// Bytes required.
    expected: usize,
    /// Bytes available.
    actual: usize,
  },
}

#[derive(Eq, PartialEq, Clone, Debug)]
/// A borrowed view of multi-channel audio: samples of type `T` in layout `L`.
pub struct BufferRef<'a, T, L> {
  samples: &'a [T],
  info: BufferInfo<L>,
}

impl<'a, T, L> BufferRef<'a, T, L> {
  /// Wraps `samples` as `channels` interleaved or deinterleaved channels.
  ///
  /// The frame count is derived from the slice length, which must divide evenly by `channels`.
  pub fn new(samples: &'a [T], channels: usize) -> Self {
    debug_assert_eq!(samples.len() % channels, 0);
    let info = {
      let frames = samples.len() / channels;
      BufferInfo::new(channels, frames)
    };
    Self { samples, info }
  }
}

/// Buffer multi-channel interlaced Audio.
#[derive(Eq, PartialEq, Clone, Debug)]
pub struct Buffer<T, L> {
  samples: Vec<T>,
  info: BufferInfo<L>,
}

impl<T, L> Buffer<T, L> {
  /// Takes ownership of `samples` as `channels` channels.
  ///
  /// The frame count is derived from the length, which must divide evenly by `channels`.
  pub fn new(samples: Vec<T>, channels: usize) -> Self {
    debug_assert_eq!(samples.len() % channels, 0);
    let info = {
      let frames = samples.len() / channels;
      BufferInfo::new(channels, frames)
    };
    Self { samples, info }
  }

  /// Borrows the whole buffer as a [`BufferRef`].
  pub fn as_ref(&'_ self) -> BufferRef<'_, T, L> {
    BufferRef {
      samples: &self.samples[..],
      info: self.info,
    }
  }

  /// Borrows a sample range of the buffer as a [`BufferRef`].
  pub fn sub_range(&'_ self, range: Range<usize>) -> BufferRef<'_, T, L> {
    let samples_len = range.len();
    let samples = &self.samples[range];
    let info = {
      let channels = self.info.channels();
      assert_eq!(samples_len % channels, 0);
      let frames = samples_len / channels;
      BufferInfo::new(channels, frames)
    };
    BufferRef { samples, info }
  }
}

impl<T> From<Buffer<T, Deinterleaved>> for Buffer<T, Interleaved>
where
  T: Default + Copy,
{
  fn from(buffer: Buffer<T, Deinterleaved>) -> Self {
    Self::from(buffer.as_ref())
  }
}

impl<'a, T> From<BufferRef<'a, T, Deinterleaved>> for Buffer<T, Interleaved>
where
  T: Default + Copy,
{
  fn from(buffer: BufferRef<'a, T, Deinterleaved>) -> Self {
    let samples = layout::interleaved_by(
      buffer.samples,
      buffer.info.channels(),
      |sample| *sample,
    );

    let info = buffer.info.into();
    Self { samples, info }
  }
}

impl<T> From<Buffer<T, Interleaved>> for Buffer<T, Deinterleaved>
where
  T: Default + Copy,
{
  fn from(buffer: Buffer<T, Interleaved>) -> Self {
    Self::from(buffer.as_ref())
  }
}

impl<'a, T> From<BufferRef<'a, T, Interleaved>> for Buffer<T, Deinterleaved>
where
  T: Default + Copy,
{
  fn from(buffer: BufferRef<'a, T, Interleaved>) -> Self {
    let samples = layout::deinterleaved_by(
      buffer.samples,
      buffer.info.channels(),
      |sample| *sample,
    );

    let info = buffer.info.into();
    Self { samples, info }
  }
}

/// The 16-bit samples of `bytes`, undecoded, in the order they are stored.
///
/// `Err` when `channels` is zero or `bytes` does not hold a whole number of frames of `channels`
/// samples (it used to panic).
fn i16_chunks(bytes: &[u8], channels: usize) -> Result<&[[u8; 2]], ()> {
  const STRIDE: usize = std::mem::size_of::<i16>();
  if channels == 0 || !bytes.len().is_multiple_of(STRIDE * channels) {
    return Err(());
  }
  Ok(bytes.as_chunks::<STRIDE>().0)
}

/// The 16-bit samples of `bytes` in byte order `B`, in the order they are stored
/// ([`i16_chunks`]'s errors).
fn i16_samples<B: ByteOrder>(
  bytes: &[u8],
  channels: usize,
) -> Result<Vec<i16>, ()> {
  Ok(
    i16_chunks(bytes, channels)?
      .iter()
      .map(|chunk| B::read_i16(chunk))
      .collect(),
  )
}

impl FromBytes<Interleaved> for Buffer<i16, Interleaved> {
  type Error = ();

  fn from_bytes<B: ByteOrder>(
    bytes: &[u8],
    channels: usize,
  ) -> Result<Self, Self::Error> {
    let samples = i16_samples::<B>(bytes, channels)?;

    let info = {
      let frames = samples.len() / channels;
      BufferInfo::new(channels, frames)
    };
    Ok(Self { samples, info })
  }
}

impl FromBytes<Deinterleaved> for Buffer<i16, Interleaved> {
  type Error = ();

  fn from_bytes<B: ByteOrder>(
    bytes: &[u8],
    channels: usize,
  ) -> Result<Self, Self::Error> {
    let samples =
      layout::interleaved_by(i16_chunks(bytes, channels)?, channels, |chunk| {
        B::read_i16(chunk)
      });

    let info = {
      let frames = samples.len() / channels;
      BufferInfo::new(channels, frames)
    };
    Ok(Self { samples, info })
  }
}

impl FromBytes<Deinterleaved> for Buffer<i16, Deinterleaved> {
  type Error = ();

  fn from_bytes<B: ByteOrder>(
    bytes: &[u8],
    channels: usize,
  ) -> Result<Self, Self::Error> {
    let samples = i16_samples::<B>(bytes, channels)?;

    let info = {
      let frames = samples.len() / channels;
      BufferInfo::new(channels, frames)
    };
    Ok(Self { samples, info })
  }
}

impl FromBytes<Interleaved> for Buffer<i16, Deinterleaved> {
  type Error = ();

  fn from_bytes<B: ByteOrder>(
    bytes: &[u8],
    channels: usize,
  ) -> Result<Self, Self::Error> {
    let samples = layout::deinterleaved_by(
      i16_chunks(bytes, channels)?,
      channels,
      |chunk| B::read_i16(chunk),
    );

    let info = {
      let frames = samples.len() / channels;
      BufferInfo::new(channels, frames)
    };
    Ok(Self { samples, info })
  }
}

#[cfg(test)]
mod tests {
  use byteorder::NativeEndian;

  use super::*;

  #[test]
  fn deinterleaved_from_interleaved() {
    let channels = 3;

    let input_samples: Vec<i32> =
      vec![0, 5, 10, 1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 14];
    let input: Buffer<i32, Interleaved> = Buffer::new(input_samples, channels);

    let output = Buffer::<i32, Deinterleaved>::from(input);

    let actual = output.samples;
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn interleaved_from_deinterleaved() {
    let channels = 3;

    let input_samples: Vec<i32> =
      vec![0, 3, 6, 9, 12, 1, 4, 7, 10, 13, 2, 5, 8, 11, 14];
    let input: Buffer<i32, Deinterleaved> =
      Buffer::new(input_samples, channels);

    let output = Buffer::<i32, Interleaved>::from(input);

    let actual = output.samples;
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn deinterleaved_from_deinterleaved_bytes() {
    let channels = 3;

    let input_samples: Vec<i16> =
      vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    let input_bytes: Vec<u8> =
      input_samples.iter().flat_map(|s| s.to_ne_bytes()).collect();
    let input_bytes = &input_bytes[..];

    let output: Buffer<i16, Deinterleaved> =
      FromBytes::<Deinterleaved>::from_bytes::<NativeEndian>(
        input_bytes,
        channels,
      )
      .unwrap();

    let actual = output.samples;
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn deinterleaved_from_interleaved_bytes() {
    let channels = 3;

    let input_samples: Vec<i16> =
      vec![0, 5, 10, 1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 14];
    let input_bytes: Vec<u8> =
      input_samples.iter().flat_map(|s| s.to_ne_bytes()).collect();
    let input_bytes = &input_bytes[..];

    let output: Buffer<i16, Deinterleaved> =
      FromBytes::<Interleaved>::from_bytes::<NativeEndian>(
        input_bytes,
        channels,
      )
      .unwrap();

    let actual = output.samples;
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn interleaved_from_interleaved_bytes() {
    let channels = 3;

    let input_samples: Vec<i16> =
      vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    let input_bytes: Vec<u8> =
      input_samples.iter().flat_map(|s| s.to_ne_bytes()).collect();
    let input_bytes = &input_bytes[..];

    let output: Buffer<i16, Interleaved> =
      FromBytes::<Interleaved>::from_bytes::<NativeEndian>(
        input_bytes,
        channels,
      )
      .unwrap();

    let actual = output.samples;
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn interleaved_from_deinterleaved_bytes() {
    let channels = 3;

    let input_samples: Vec<i16> =
      vec![0, 3, 6, 9, 12, 1, 4, 7, 10, 13, 2, 5, 8, 11, 14];
    let input_bytes: Vec<u8> =
      input_samples.iter().flat_map(|s| s.to_ne_bytes()).collect();
    let input_bytes = &input_bytes[..];

    let output: Buffer<i16, Interleaved> =
      FromBytes::<Deinterleaved>::from_bytes::<NativeEndian>(
        input_bytes,
        channels,
      )
      .unwrap();

    let actual = output.samples;
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn from_bytes_refuses_partial_frames_and_zero_channels() {
    // Three bytes: not a whole sample. Four bytes, three channels: not a whole frame.
    for (bytes, channels) in
      [(&[0u8; 3][..], 1), (&[0u8; 4][..], 3), (&[0u8; 4][..], 0)]
    {
      assert!(
        <Buffer<i16, Interleaved> as FromBytes<Interleaved>>::from_bytes::<
          NativeEndian,
        >(bytes, channels)
        .is_err()
      );
      assert!(
        <Buffer<i16, Interleaved> as FromBytes<Deinterleaved>>::from_bytes::<
          NativeEndian,
        >(bytes, channels)
        .is_err()
      );
      assert!(
        <Buffer<i16, Deinterleaved> as FromBytes<Deinterleaved>>::from_bytes::<
          NativeEndian,
        >(bytes, channels)
        .is_err()
      );
      assert!(
        <Buffer<i16, Deinterleaved> as FromBytes<Interleaved>>::from_bytes::<
          NativeEndian,
        >(bytes, channels)
        .is_err()
      );
    }
  }
}
