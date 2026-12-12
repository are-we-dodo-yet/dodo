//! Where the engine's random numbers come from, and the deterministic source a test can put in
//! their place.
//!
//! Every random value the engine draws outside an application-supplied source goes through
//! this module: identifiers and starting values (SSRCs, sequence numbers, RTP timestamps,
//! STUN transaction IDs, SCTP tags, the RTCP session's timing), and, through `rtci-crypto`,
//! the default crypto provider's `random()` and the randomness of its key generation, key
//! exchanges and signatures. By default each draw comes from `rand`'s thread-local generator,
//! a CSPRNG seeded from the operating system, as the engine has always drawn.
//!
//! # Deterministic runs (feature `deterministic`)
//!
//! With the `deterministic` feature (off by default; `rtci-stream-driver` turns it on with its
//! `runtime-mock` feature) a `Deterministic` source can be made active on a thread. While
//! one is, every draw on that thread comes from its seeded generator instead, and the
//! wall clock the engine reads ([`SystemInstant::now`](crate::time::SystemInstant::now),
//! [`SystemInstant::shared`](crate::time::SystemInstant::shared),
//! [`wall_clock_now`](crate::time::wall_clock_now)) is its fixed anchor plus the virtual time
//! elapsed since it. Under a virtual clock and a single-threaded executor (the stream driver's
//! `MockRuntime::deterministic`) a whole run, both ends of a call included, then repeats
//! datagram for datagram, in one process and across processes.
//!
//! **Never for a real connection**: under a deterministic source the keys are predictable. No
//! source is active unless a test makes one so, and without the feature the type does not
//! exist; a shipped default build draws from the operating system only.

/// A value that can be drawn at random: the integer types, `bool`, and byte arrays.
pub trait Random: Sized {
  /// A value drawn from the active source ([`random`]).
  fn random() -> Self;
}

macro_rules! random_int {
    ($($t:ty),*) => {$(
        impl Random for $t {
            fn random() -> Self {
                #[cfg(feature = "deterministic")]
                if let Some(source) = scope::current() {
                    let mut bytes = [0u8; std::mem::size_of::<$t>()];
                    source.fill(&mut bytes);
                    return <$t>::from_le_bytes(bytes);
                }
                rand::random()
            }
        }
    )*};
}

random_int!(u8, u16, u32, u64, u128, i8, i16, i32, i64);

impl Random for bool {
  fn random() -> Self {
    u8::random() & 1 == 1
  }
}

impl<const N: usize> Random for [u8; N] {
  fn random() -> Self {
    let mut bytes = [0u8; N];
    fill(&mut bytes);
    bytes
  }
}

macro_rules! random_array {
    ($($t:ty),*) => {$(
        impl<const N: usize> Random for [$t; N] {
            fn random() -> Self {
                std::array::from_fn(|_| <$t>::random())
            }
        }
    )*};
}

random_array!(u16, u32, u64, u128);

/// A random value: from the thread's active `Deterministic` source when there is one
/// (feature `deterministic`), from `rand`'s thread-local CSPRNG otherwise. A drop-in for
/// `rand::random`.
pub fn random<T: Random>() -> T {
  T::random()
}

/// Fills `output` with random bytes, from the same source as [`random`].
pub fn fill(output: &mut [u8]) {
  #[cfg(feature = "deterministic")]
  if let Some(source) = scope::current() {
    source.fill(output);
    return;
  }
  rand::fill(output);
}

/// A number uniformly drawn from `0..bound` (`0` when `bound` is `0`), from the same source as
/// [`random`]. Rejection sampling: no modulo bias.
pub fn below(bound: u64) -> u64 {
  if bound == 0 {
    return 0;
  }
  let zone = u64::MAX - (u64::MAX % bound);
  loop {
    let value = u64::random();
    if value < zone {
      return value % bound;
    }
  }
}

/// Whether a `Deterministic` source is active on this thread: the draws of [`random`] and
/// [`fill`] are then seeded, and so is what a crypto provider draws through them. Always
/// `false` without the `deterministic` feature.
pub fn is_deterministic() -> bool {
  #[cfg(feature = "deterministic")]
  {
    scope::current().is_some()
  }
  #[cfg(not(feature = "deterministic"))]
  {
    false
  }
}

/// The wall-clock anchor of the thread's active `Deterministic` source, if any.
pub(crate) fn deterministic_wall_clock() -> Option<crate::time::SystemInstant> {
  #[cfg(feature = "deterministic")]
  {
    scope::current().map(|source| source.wall_clock())
  }
  #[cfg(not(feature = "deterministic"))]
  {
    None
  }
}

#[cfg(feature = "deterministic")]
pub use scope::Deterministic;
#[cfg(feature = "deterministic")]
pub use scope::DeterministicGuard;

#[cfg(feature = "deterministic")]
mod scope {
  use std::cell::RefCell;
  use std::marker::PhantomData;
  use std::sync::Arc;
  use std::sync::Mutex;
  use std::sync::Weak;
  use std::time::Duration;
  use std::time::Instant;

  use crate::time::SystemInstant;

  thread_local! {
      /// The sources made active on this thread, the last live one in force.
      static ACTIVE: RefCell<Vec<Weak<Deterministic>>> = const { RefCell::new(Vec::new()) };
  }

  /// The thread's source in force: the most recently activated one that still lives.
  pub(super) fn current() -> Option<Arc<Deterministic>> {
    ACTIVE
      .try_with(|active| {
        let mut active = active.borrow_mut();
        while let Some(last) = active.last() {
          if let Some(source) = last.upgrade() {
            return Some(source);
          }
          active.pop();
        }
        None
      })
      .ok()
      .flatten()
  }

  /// splitmix64: small, seedable, the same on every platform. Not a cryptographic generator,
  /// which is the point here.
  #[derive(Debug)]
  struct SplitMix64(u64);

  impl SplitMix64 {
    fn new(seed: u64) -> Self {
      let mut mix = Self(seed);
      // The first output is close to the seed for small seeds: leave it.
      mix.next_u64();
      mix
    }

    fn next_u64(&mut self) -> u64 {
      self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
      let mut z = self.0;
      z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
      z ^ (z >> 31)
    }
  }

  /// A seeded random source and a fixed wall clock for a run that repeats exactly (feature
  /// `deterministic`; see the [module documentation](super)).
  ///
  /// Active on a thread through [`enter`](Self::enter) (for the guard's lifetime) or
  /// [`attach`](Self::attach) (for the source's). While it is, every draw of the engine on
  /// that thread comes from one splitmix64 stream seeded with [`seed`](Self::seed), in the
  /// order the draws are made, and the engine's wall clock reads
  /// [`wall_clock_epoch`](Self::wall_clock_epoch) at [`base`](Self::base) and moves with the
  /// (virtual) instants the engine is given. Both ends of a call on one virtual-time
  /// executor share the one stream: the order of their draws is the executor's, the same
  /// every run.
  ///
  /// **Never for a real connection**: every key drawn under it is predictable.
  #[derive(Debug)]
  pub struct Deterministic {
    seed: u64,
    base: Instant,
    wall_clock_epoch: Duration,
    stream: Mutex<SplitMix64>,
  }

  impl Deterministic {
    /// The wall-clock time a deterministic run starts at unless told otherwise:
    /// 2026-01-01 00:00:00 UTC, as a duration since the Unix epoch.
    pub const DEFAULT_WALL_CLOCK_EPOCH: Duration =
      Duration::from_secs(1_767_225_600);

    /// A source seeded with `seed` whose wall clock reads `wall_clock_epoch` (since the
    /// Unix epoch) at the instant `base` (a virtual clock's start).
    pub fn new(
      seed: u64,
      base: Instant,
      wall_clock_epoch: Duration,
    ) -> Arc<Self> {
      Arc::new(Self {
        seed,
        base,
        wall_clock_epoch,
        stream: Mutex::new(SplitMix64::new(seed)),
      })
    }

    /// The seed.
    pub fn seed(&self) -> u64 {
      self.seed
    }

    /// The instant the wall clock is anchored at.
    pub fn base(&self) -> Instant {
      self.base
    }

    /// The wall-clock time at [`base`](Self::base), since the Unix epoch.
    pub fn wall_clock_epoch(&self) -> Duration {
      self.wall_clock_epoch
    }

    /// The wall-clock anchor: [`wall_clock_epoch`](Self::wall_clock_epoch) at
    /// [`base`](Self::base).
    pub fn wall_clock(&self) -> SystemInstant {
      SystemInstant::at(self.base, self.wall_clock_epoch)
    }

    /// Fills `output` from the seeded stream (little-endian 64-bit words).
    pub fn fill(&self, output: &mut [u8]) {
      let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
      for chunk in output.chunks_mut(8) {
        let word = stream.next_u64().to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
      }
    }

    /// Makes this source the active one on the calling thread until the guard is dropped
    /// (on the same thread).
    #[must_use = "the source is active only while the guard lives"]
    pub fn enter(self: &Arc<Self>) -> DeterministicGuard {
      let weak = Arc::downgrade(self);
      let _ = ACTIVE.try_with(|active| active.borrow_mut().push(weak.clone()));
      DeterministicGuard {
        source: weak,
        _not_send: PhantomData,
      }
    }

    /// Makes this source the active one on the calling thread for as long as it lives
    /// (anything [`enter`](Self::enter)ed later takes precedence while it is active).
    pub fn attach(self: &Arc<Self>) {
      let weak = Arc::downgrade(self);
      let _ = ACTIVE.try_with(|active| active.borrow_mut().push(weak));
    }
  }

  /// Keeps a [`Deterministic`] source active on its thread ([`Deterministic::enter`]).
  #[derive(Debug)]
  pub struct DeterministicGuard {
    source: Weak<Deterministic>,
    _not_send: PhantomData<*const ()>,
  }

  impl Drop for DeterministicGuard {
    fn drop(&mut self) {
      let _ = ACTIVE.try_with(|active| {
        let mut active = active.borrow_mut();
        if let Some(at) = active
          .iter()
          .rposition(|entry| Weak::ptr_eq(entry, &self.source))
        {
          active.remove(at);
        }
      });
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn without_a_source_draws_differ() {
    let a: [u8; 16] = random();
    let b: [u8; 16] = random();
    assert_ne!(a, b);
  }

  #[test]
  fn below_stays_below() {
    for bound in [1u64, 2, 3, 7, 1000] {
      for _ in 0..100 {
        assert!(below(bound) < bound);
      }
    }
    assert_eq!(below(0), 0);
  }

  #[cfg(feature = "deterministic")]
  #[test]
  fn a_seed_repeats_and_another_differs() {
    use std::time::Instant;
    let draws = |seed| {
      let source = Deterministic::new(
        seed,
        Instant::now(),
        Deterministic::DEFAULT_WALL_CLOCK_EPOCH,
      );
      let _guard = source.enter();
      assert!(is_deterministic());
      (
        random::<u32>(),
        random::<u64>(),
        random::<[u8; 5]>(),
        below(10),
      )
    };
    assert_eq!(draws(7), draws(7));
    assert_ne!(draws(7), draws(8));
    assert!(!is_deterministic());
  }

  #[cfg(feature = "deterministic")]
  #[test]
  fn the_wall_clock_follows_the_anchor() {
    use std::time::Duration;
    use std::time::Instant;

    use crate::time::SystemInstant;
    let base = Instant::now();
    let source =
      Deterministic::new(1, base, Deterministic::DEFAULT_WALL_CLOCK_EPOCH);
    let _guard = source.enter();
    let later = base + Duration::from_secs(5);
    assert_eq!(
      SystemInstant::now(later).duration_since_unix_epoch(),
      Deterministic::DEFAULT_WALL_CLOCK_EPOCH + Duration::from_secs(5)
    );
    assert_eq!(SystemInstant::shared(later), source.wall_clock());
  }
}
