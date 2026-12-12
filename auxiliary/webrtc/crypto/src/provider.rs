use std::sync::Arc;
use std::sync::OnceLock;

use crate::CryptoError;
use crate::RTCCryptoProvider;

/// Constructs the built-in default provider.
///
/// Ring remains the default whenever its feature is enabled. AWS-LC-RS is selected only when it is
/// the sole built-in. With no built-in features this returns [`CryptoError::NoDefaultProvider`].
pub fn default_provider() -> Result<Arc<dyn RTCCryptoProvider>, CryptoError> {
  #[cfg(feature = "crypto-ring")]
  {
    static PROVIDER: OnceLock<Arc<dyn RTCCryptoProvider>> = OnceLock::new();
    Ok(Arc::clone(PROVIDER.get_or_init(|| {
      Arc::new(crate::providers::RingProvider::new())
    })))
  }

  #[cfg(all(not(feature = "crypto-ring"), feature = "crypto-aws-lc-rs"))]
  {
    static PROVIDER: OnceLock<Arc<dyn RTCCryptoProvider>> = OnceLock::new();
    Ok(Arc::clone(PROVIDER.get_or_init(|| {
      Arc::new(crate::providers::AwsLcRsProvider::new())
    })))
  }

  #[cfg(not(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
  {
    Err(CryptoError::NoDefaultProvider)
  }
}
