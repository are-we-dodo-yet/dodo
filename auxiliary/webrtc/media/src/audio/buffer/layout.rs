use crate::audio::buffer::BufferInfo;
use crate::audio::sealed::Sealed;

/// How multi-channel samples are arranged in a flat buffer.
///
/// Sealed: the only layouts are [`Interleaved`] and [`Deinterleaved`].
pub trait BufferLayout: Sized + Sealed {
  /// The flat index of `frame` on `channel`, for a buffer described by `info`.
  fn index_of(info: &BufferInfo<Self>, channel: usize, frame: usize) -> usize;
}

#[derive(Eq, PartialEq, Copy, Clone, Debug)]
/// Channels stored one after another: all of channel 0, then all of channel 1.
///
/// A marker type — it has no values.
pub enum Deinterleaved {}

impl Sealed for Deinterleaved {}

impl BufferLayout for Deinterleaved {
  #[inline]
  fn index_of(info: &BufferInfo<Self>, channel: usize, frame: usize) -> usize {
    (channel * info.frames()) + frame
  }
}

#[derive(Eq, PartialEq, Copy, Clone, Debug)]
/// Frames stored one after another, each holding one sample per channel.
///
/// The layout most audio APIs use, and a marker type with no values.
pub enum Interleaved {}

impl Sealed for Interleaved {}

impl BufferLayout for Interleaved {
  #[inline]
  fn index_of(info: &BufferInfo<Self>, channel: usize, frame: usize) -> usize {
    (frame * info.channels()) + channel
  }
}

#[cfg(test)]
#[inline(always)]
pub(crate) fn deinterleaved<T>(input: &[T], channels: usize) -> Vec<T>
where
  T: Copy,
{
  deinterleaved_by(input, channels, |sample| *sample)
}

// The conversions write their output in order, into a vector of the right capacity extended by
// iterators of trusted length: no pass that initializes it first and no capacity check per
// sample (the unsafe `MaybeUninit` buffer they used to fill was for the first). The strided side
// is the reads.

/// De-interleaves an interleaved slice: `f` of each sample, channel after channel.
pub(crate) fn deinterleaved_by<T, U, F>(
  input: &[T],
  channels: usize,
  f: F,
) -> Vec<U>
where
  F: Fn(&T) -> U,
{
  assert_eq!(input.len() % channels, 0);

  let mut output = Vec::with_capacity(input.len());
  for channel in 0..channels {
    output.extend(input.chunks_exact(channels).map(|frame| f(&frame[channel])));
  }
  output
}

#[cfg(test)]
#[inline(always)]
pub(crate) fn interleaved<T>(input: &[T], channels: usize) -> Vec<T>
where
  T: Copy,
{
  interleaved_by(input, channels, |sample| *sample)
}

/// Interleaves a de-interleaved slice: `f` of each sample, frame after frame.
pub(crate) fn interleaved_by<T, U, F>(
  input: &[T],
  channels: usize,
  f: F,
) -> Vec<U>
where
  F: Fn(&T) -> U,
{
  assert_eq!(input.len() % channels, 0);

  // A frame is a few samples: with their count known at compile time the loop over frames
  // is straight-line code per frame; other counts take the general loop.
  match channels {
    1 => input.iter().map(f).collect(),
    2 => interleaved_n::<T, U, F, 2>(input, f),
    3 => interleaved_n::<T, U, F, 3>(input, f),
    4 => interleaved_n::<T, U, F, 4>(input, f),
    5 => interleaved_n::<T, U, F, 5>(input, f),
    6 => interleaved_n::<T, U, F, 6>(input, f),
    7 => interleaved_n::<T, U, F, 7>(input, f),
    8 => interleaved_n::<T, U, F, 8>(input, f),
    _ => {
      let frames = input.len() / channels;
      let mut output = Vec::with_capacity(input.len());
      for frame in 0..frames {
        output.extend(
          (0..channels).map(|channel| f(&input[channel * frames + frame])),
        );
      }
      output
    }
  }
}

/// [`interleaved_by`] for `C` channels.
fn interleaved_n<T, U, F, const C: usize>(input: &[T], f: F) -> Vec<U>
where
  F: Fn(&T) -> U,
{
  let frames = input.len() / C;
  let channels: [&[T]; C] =
    std::array::from_fn(|channel| &input[channel * frames..][..frames]);
  let mut output = Vec::with_capacity(input.len());
  output.extend(
    (0..frames).flat_map(|frame| channels.map(|channel| f(&channel[frame]))),
  );
  output
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn interleaved_1_channel() {
    let input: Vec<_> =
      vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let channels = 1;

    let actual = interleaved(&input[..], channels);
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    assert_eq!(actual, expected);
  }

  #[test]
  fn deinterleaved_1_channel() {
    let input: Vec<_> =
      vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let channels = 1;

    let actual = deinterleaved(&input[..], channels);
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    assert_eq!(actual, expected);
  }

  #[test]
  fn interleaved_2_channel() {
    let input: Vec<_> =
      vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let channels = 2;

    let actual = interleaved(&input[..], channels);
    let expected = vec![0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15];

    assert_eq!(actual, expected);
  }

  #[test]
  fn deinterleaved_2_channel() {
    let input: Vec<_> =
      vec![0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15];
    let channels = 2;

    let actual = deinterleaved(&input[..], channels);
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    assert_eq!(actual, expected);
  }

  #[test]
  fn interleaved_3_channel() {
    let input: Vec<_> = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    let channels = 3;

    let actual = interleaved(&input[..], channels);
    let expected = vec![0, 5, 10, 1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 14];

    assert_eq!(actual, expected);
  }

  #[test]
  fn deinterleaved_3_channel() {
    let input: Vec<_> = vec![0, 5, 10, 1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 14];
    let channels = 3;

    let actual = deinterleaved(&input[..], channels);
    let expected = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    assert_eq!(actual, expected);
  }

  /// Every channel count (the ones with a loop of their own and the general one), for no
  /// frames, one and several: sample `frame * channels + channel` of the interleaved buffer is
  /// sample `channel * frames + frame` of the de-interleaved one.
  #[test]
  fn interleaving_any_channel_count() {
    for channels in 1..=11usize {
      for frames in [0usize, 1, 7] {
        let len = channels * frames;
        let planar: Vec<usize> = (0..len).collect();
        let packed: Vec<usize> = (0..len)
          .map(|i| (i % channels) * frames + i / channels)
          .collect();
        assert_eq!(
          interleaved(&planar, channels),
          packed,
          "{channels} x {frames}"
        );
        assert_eq!(
          deinterleaved(&packed, channels),
          planar,
          "{channels} x {frames}"
        );
      }
    }
  }
}
