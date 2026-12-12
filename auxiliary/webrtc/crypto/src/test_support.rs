//! An ECDSA signing key for tests, on RustCrypto's `p256` / `p384`: it signs P-256 or P-384 with
//! SHA-256 or SHA-384, whichever scheme it is told it may (`claims`), with the scheme's hash. TLS
//! 1.2 lets an ECDSA key sign with any hash (RFC 5246 section 7.4.1.4.1, RFC 8422 section 5.10);
//! the built-in providers' keys sign their curve's hash only, so the DTLS 1.2 tests of the cross
//! pairs need this. A key that claims a scheme of the other curve signs with its own curve:
//! a peer that names a DTLS 1.3 scheme its key does not match.

use std::sync::Arc;

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::pkcs8::DecodePrivateKey;

use crate::CryptoAlgorithm;
use crate::CryptoError;
use crate::HashAlgorithm;
use crate::PublicKey;
use crate::PublicKeyEncoding;
use crate::RTCCryptoProvider;
use crate::SignatureScheme;
use crate::SigningKey;

enum Key {
  P256(p256::ecdsa::SigningKey),
  P384(p384::ecdsa::SigningKey),
}

/// See the module documentation.
pub struct EcdsaTestSigner {
  key: Key,
  claims: Vec<SignatureScheme>,
  public: Vec<u8>,
  hasher: Arc<dyn RTCCryptoProvider>,
}

impl EcdsaTestSigner {
  /// The P-256 or P-384 key in `pkcs8`, signing the schemes in `claims`; the message is hashed
  /// by `hasher`.
  pub fn from_pkcs8(
    pkcs8: &[u8],
    claims: Vec<SignatureScheme>,
    hasher: Arc<dyn RTCCryptoProvider>,
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    let (key, public) = if let Ok(key) =
      p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8)
    {
      let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
      (Key::P256(key), public)
    } else {
      let key = p384::ecdsa::SigningKey::from_pkcs8_der(pkcs8)
        .map_err(|_| CryptoError::InvalidPrivateKey)?;
      let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
      (Key::P384(key), public)
    };
    Ok(Arc::new(Self {
      key,
      claims,
      public,
      hasher,
    }))
  }
}

impl SigningKey for EcdsaTestSigner {
  fn supports(&self, scheme: SignatureScheme) -> bool {
    self.claims.contains(&scheme)
  }

  fn public_key(&self) -> PublicKey<'_> {
    PublicKey {
      encoding: PublicKeyEncoding::EcUncompressedPoint,
      bytes: &self.public,
    }
  }

  fn sign(
    &self,
    scheme: SignatureScheme,
    message: &[u8],
  ) -> Result<Vec<u8>, CryptoError> {
    let hash = match scheme {
      SignatureScheme::EcdsaP256Sha256 | SignatureScheme::EcdsaP384Sha256 => {
        HashAlgorithm::Sha256
      }
      SignatureScheme::EcdsaP256Sha384 | SignatureScheme::EcdsaP384Sha384 => {
        HashAlgorithm::Sha384
      }
      _ => {
        return Err(CryptoError::UnsupportedAlgorithm(
          CryptoAlgorithm::Signature(scheme),
        ));
      }
    };
    if !self.supports(scheme) {
      return Err(CryptoError::UnsupportedAlgorithm(
        CryptoAlgorithm::Signature(scheme),
      ));
    }
    let digest = self.hasher.crypto().hash(hash, message)?;
    let failed = |_| CryptoError::Provider("test signature failed".into());
    Ok(match &self.key {
      Key::P256(key) => {
        let signature: p256::ecdsa::DerSignature =
          key.sign_prehash(&digest).map_err(failed)?;
        signature.as_bytes().to_vec()
      }
      Key::P384(key) => {
        let signature: p384::ecdsa::DerSignature =
          key.sign_prehash(&digest).map_err(failed)?;
        signature.as_bytes().to_vec()
      }
    })
  }
}
