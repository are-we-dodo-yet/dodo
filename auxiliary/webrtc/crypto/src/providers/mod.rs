//! The crypto providers this crate ships: `ring` (feature `crypto-ring`) and `aws-lc-rs` (feature
//! `crypto-aws-lc-rs`), each with its hashing/AEAD/signature implementation, its random source
//! and its provider object for the DTLS, SRTP and TURN layers.

#[cfg(feature = "crypto-aws-lc-rs")]
mod aws_lc_rs;
#[cfg(feature = "crypto-ring")]
mod ring;

#[cfg(feature = "crypto-aws-lc-rs")]
pub use aws_lc_rs::AwsLcRsCrypto;
#[cfg(feature = "crypto-aws-lc-rs")]
pub use aws_lc_rs::AwsLcRsProvider;
#[cfg(feature = "crypto-aws-lc-rs")]
pub use aws_lc_rs::AwsLcRsRandom;
#[cfg(feature = "crypto-ring")]
pub use ring::RingCrypto;
#[cfg(feature = "crypto-ring")]
pub use ring::RingProvider;
#[cfg(feature = "crypto-ring")]
pub use ring::RingRandom;
#[cfg(all(feature = "crypto-ring", feature = "test-support"))]
#[doc(hidden)]
pub use ring::ring_key_exchange_respond_with_seed;
#[cfg(all(feature = "crypto-ring", feature = "test-support"))]
#[doc(hidden)]
pub use ring::ring_key_exchange_with_seed;
