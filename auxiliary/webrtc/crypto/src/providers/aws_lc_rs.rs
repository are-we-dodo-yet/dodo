use std::sync::Arc;

use aws_lc_rs::aead;
use aws_lc_rs::agreement;
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::signature::{self};

use crate::ActiveKeyExchange;
use crate::AeadAlgorithm;
use crate::AeadCipher;
use crate::BlockCipherAlgorithm;
use crate::CbcAlgorithm;
use crate::CbcCipher;
use crate::CryptoAlgorithm;
use crate::CryptoError;
use crate::HEADER_MASK_LEN;
use crate::HEADER_MASK_SAMPLE_LEN;
use crate::HashAlgorithm;
use crate::HeaderMask;
use crate::HeaderMaskAlgorithm;
use crate::HmacAlgorithm;
use crate::KeyExchangeAlgorithm;
use crate::Mac;
use crate::PublicKey;
use crate::PublicKeyEncoding;
use crate::RTCCrypto;
use crate::RTCCryptoProvider;
use crate::RTCRandom;
use crate::SecretVec;
use crate::SignatureScheme;
use crate::SigningKey;
use crate::StreamCipher;
use crate::StreamCipherAlgorithm;
use crate::common;
use crate::constant_time_eq;

/// The built-in AWS-LC-RS provider bundle.
#[derive(Default)]
pub struct AwsLcRsProvider {
  crypto: AwsLcRsCrypto,
  random: AwsLcRsRandom,
}

impl AwsLcRsProvider {
  /// Creates an AWS-LC-RS provider.
  #[must_use]
  pub const fn new() -> Self {
    Self {
      crypto: AwsLcRsCrypto,
      random: AwsLcRsRandom,
    }
  }
}

impl RTCCryptoProvider for AwsLcRsProvider {
  fn name(&self) -> &'static str {
    "aws-lc-rs"
  }

  fn crypto(&self) -> &dyn RTCCrypto {
    &self.crypto
  }

  fn random(&self) -> &dyn RTCRandom {
    &self.random
  }
}

/// AWS-LC-RS-backed operations, with RustCrypto fallbacks for primitives that are not exposed by
/// its stable high-level API: MD5, AES block/CTR/CBC, and AES-CCM.
#[derive(Default)]
pub struct AwsLcRsCrypto;

/// AWS-LC-RS's operating-system-backed secure random source.
#[derive(Default)]
pub struct AwsLcRsRandom;

impl RTCRandom for AwsLcRsRandom {
  fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
    common::fill_random(output)
  }

  fn fill_secret(&self, output: &mut [u8]) -> Result<(), CryptoError> {
    use aws_lc_rs::rand::SecureRandom;
    #[cfg(feature = "deterministic")]
    if shared::random::is_deterministic() {
      return common::fill_random(output);
    }
    SystemRandom::new()
      .fill(output)
      .map_err(|_| CryptoError::RandomnessFailed)
  }
}

impl RTCCrypto for AwsLcRsCrypto {
  fn verified_hybrid_key_exchange(
    &self,
    algorithm: KeyExchangeAlgorithm,
  ) -> bool {
    self.supports(CryptoAlgorithm::KeyExchange(algorithm))
  }

  fn supports(&self, algorithm: CryptoAlgorithm) -> bool {
    matches!(
      algorithm,
      CryptoAlgorithm::Hash(
        HashAlgorithm::Md5
          | HashAlgorithm::Sha256
          | HashAlgorithm::Sha1
          | HashAlgorithm::Sha224
          | HashAlgorithm::Sha384
          | HashAlgorithm::Sha512
      ) | CryptoAlgorithm::Hmac(
        HmacAlgorithm::Sha1
          | HmacAlgorithm::Sha256
          | HmacAlgorithm::Sha384
          | HmacAlgorithm::Sha512
      ) | CryptoAlgorithm::HeaderMask(
        HeaderMaskAlgorithm::Aes128
          | HeaderMaskAlgorithm::Aes256
          | HeaderMaskAlgorithm::ChaCha20
      ) | CryptoAlgorithm::Aead(
        AeadAlgorithm::Aes128Gcm
          | AeadAlgorithm::Aes256Gcm
          | AeadAlgorithm::Aes128Ccm
          | AeadAlgorithm::Aes128Ccm8
          | AeadAlgorithm::ChaCha20Poly1305,
      ) | CryptoAlgorithm::StreamCipher(
        StreamCipherAlgorithm::Aes128Ctr
          | StreamCipherAlgorithm::Aes256Ctr
          | StreamCipherAlgorithm::Aes192Ctr,
      ) | CryptoAlgorithm::BlockCipher(
        BlockCipherAlgorithm::Aes128
          | BlockCipherAlgorithm::Aes256
          | BlockCipherAlgorithm::Aes192,
      ) | CryptoAlgorithm::Cbc(CbcAlgorithm::Aes256Cbc)
        | CryptoAlgorithm::KeyExchange(
          KeyExchangeAlgorithm::P256
            | KeyExchangeAlgorithm::P384
            | KeyExchangeAlgorithm::X25519
            | KeyExchangeAlgorithm::X25519MlKem768
            | KeyExchangeAlgorithm::SecP384r1MlKem1024,
        )
        | CryptoAlgorithm::Signature(
          SignatureScheme::Ed25519
            | SignatureScheme::EcdsaP256Sha256
            | SignatureScheme::EcdsaP256Sha384
            | SignatureScheme::EcdsaP384Sha256
            | SignatureScheme::EcdsaP384Sha384
            | SignatureScheme::RsaPkcs1Sha1
            | SignatureScheme::RsaPkcs1Sha256
            | SignatureScheme::RsaPkcs1Sha384
            | SignatureScheme::RsaPkcs1Sha512
            | SignatureScheme::RsaPssSha256
            | SignatureScheme::RsaPssSha384
            | SignatureScheme::RsaPssSha512,
        )
        | CryptoAlgorithm::SigningKeyGeneration(
          SignatureScheme::Ed25519
            | SignatureScheme::EcdsaP256Sha256
            | SignatureScheme::RsaPkcs1Sha256,
        )
        | CryptoAlgorithm::SigningKeyImport(
          SignatureScheme::Ed25519
            | SignatureScheme::EcdsaP256Sha256
            | SignatureScheme::EcdsaP384Sha384
            | SignatureScheme::RsaPkcs1Sha256,
        )
    )
  }

  fn hash(
    &self,
    algorithm: HashAlgorithm,
    data: &[u8],
  ) -> Result<Vec<u8>, CryptoError> {
    match algorithm {
      HashAlgorithm::Md5 => Ok(common::md5(data)),
      HashAlgorithm::Sha256 => {
        Ok(digest::digest(&digest::SHA256, data).as_ref().to_vec())
      }
      HashAlgorithm::Sha1 => Ok(
        digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data)
          .as_ref()
          .to_vec(),
      ),
      HashAlgorithm::Sha224 => {
        Ok(digest::digest(&digest::SHA224, data).as_ref().to_vec())
      }
      HashAlgorithm::Sha384 => {
        Ok(digest::digest(&digest::SHA384, data).as_ref().to_vec())
      }
      HashAlgorithm::Sha512 => {
        Ok(digest::digest(&digest::SHA512, data).as_ref().to_vec())
      }
    }
  }

  fn new_hmac(
    &self,
    algorithm: HmacAlgorithm,
    key: &[u8],
  ) -> Result<Box<dyn Mac>, CryptoError> {
    if algorithm == HmacAlgorithm::Sha1 && rustcrypto_hmac_sha1() {
      return Ok(Box::new(common::RustCryptoHmacSha1::new(key)));
    }
    Ok(Box::new(AwsLcRsHmac {
      key: hmac::Key::new(hmac_algorithm(algorithm), key),
      output_len: algorithm.output_len(),
    }))
  }

  fn block_encrypt(
    &self,
    algorithm: BlockCipherAlgorithm,
    key: &[u8],
    block: &mut [u8],
  ) -> Result<(), CryptoError> {
    common::block_encrypt(algorithm, key, block)
  }

  fn new_stream_cipher(
    &self,
    algorithm: StreamCipherAlgorithm,
    key: &[u8],
  ) -> Result<Box<dyn StreamCipher>, CryptoError> {
    common::new_stream_cipher(algorithm, key)
  }

  fn new_aead(
    &self,
    algorithm: AeadAlgorithm,
    key: &[u8],
  ) -> Result<Box<dyn AeadCipher>, CryptoError> {
    match algorithm {
      AeadAlgorithm::Aes128Ccm | AeadAlgorithm::Aes128Ccm8 => {
        common::new_ccm(algorithm, key)
      }
      AeadAlgorithm::Aes128Gcm => AwsLcRsAead::create(&aead::AES_128_GCM, key),
      AeadAlgorithm::Aes256Gcm => AwsLcRsAead::create(&aead::AES_256_GCM, key),
      AeadAlgorithm::ChaCha20Poly1305 => {
        AwsLcRsAead::create(&aead::CHACHA20_POLY1305, key)
      }
    }
  }

  fn new_header_mask(
    &self,
    algorithm: HeaderMaskAlgorithm,
    key: &[u8],
  ) -> Result<Box<dyn HeaderMask>, CryptoError> {
    common::check_key_len(algorithm.key_len(), key.len())?;
    let backend_algorithm = match algorithm {
      HeaderMaskAlgorithm::Aes128 => &aead::quic::AES_128,
      HeaderMaskAlgorithm::Aes256 => &aead::quic::AES_256,
      HeaderMaskAlgorithm::ChaCha20 => &aead::quic::CHACHA20,
    };
    let key = aead::quic::HeaderProtectionKey::new(backend_algorithm, key)
      .map_err(|_| CryptoError::InvalidPrivateKey)?;
    Ok(Box::new(AwsLcRsHeaderMask {
      key,
      overwrite: algorithm == HeaderMaskAlgorithm::ChaCha20
        || !aws_lc_aes_hardware(),
    }))
  }

  fn new_cbc(
    &self,
    algorithm: CbcAlgorithm,
    key: &[u8],
  ) -> Result<Box<dyn CbcCipher>, CryptoError> {
    common::new_cbc(algorithm, key)
  }

  fn start_key_exchange(
    &self,
    algorithm: KeyExchangeAlgorithm,
  ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
      return HybridKeyExchange::start();
    }
    if algorithm == KeyExchangeAlgorithm::SecP384r1MlKem1024 {
      return P384MlKem1024KeyExchange::start();
    }
    AwsLcRsKeyExchange::start(algorithm)
  }

  fn key_exchange_respond(
    &self,
    algorithm: KeyExchangeAlgorithm,
    peer_share: &[u8],
  ) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
      return HybridKeyExchange::respond(peer_share);
    }
    if algorithm == KeyExchangeAlgorithm::SecP384r1MlKem1024 {
      return P384MlKem1024KeyExchange::respond(peer_share);
    }
    let exchange = self.start_key_exchange(algorithm)?;
    let share = exchange.public_key().to_vec();
    let secret = exchange.complete(peer_share)?;
    Ok((share, secret))
  }

  fn generate_signing_key(
    &self,
    scheme: SignatureScheme,
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    AwsLcRsSigningKey::generate(scheme)
  }

  fn import_signing_key(
    &self,
    scheme: SignatureScheme,
    pkcs8_der: &[u8],
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    AwsLcRsSigningKey::import(scheme, pkcs8_der)
  }

  fn verify_signature(
    &self,
    scheme: SignatureScheme,
    public_key: PublicKey<'_>,
    message: &[u8],
    signature: &[u8],
  ) -> Result<(), CryptoError> {
    verify_public_key_encoding(scheme, public_key.encoding)?;
    signature::UnparsedPublicKey::new(
      verification_algorithm(scheme),
      public_key.bytes,
    )
    .verify(message, signature)
    .map_err(|_| CryptoError::InvalidSignature)
  }
}

/// Whether this provider's HMAC-SHA1 is RustCrypto's (`common::RustCryptoHmacSha1`) rather than
/// AWS-LC's: where RustCrypto's `sha1` uses SHA instructions (SHA-NI, the AArch64 SHA
/// extension) and AWS-LC is not in FIPS mode.
///
/// Why. AWS-LC computes each MAC on a copy of its keyed `HMAC_CTX` in its own stack frames, so
/// every SRTP / SRTCP packet of the AES-CM and NULL profiles and every DTLS AES-CBC record
/// leaves both padded-key states of the key in dead frames, and runs under an 8 KiB overwrite
/// after the MAC (`record_depth::AWS_LC_HMAC`; RFC 7714 section 13.1). RustCrypto's HMAC-SHA1
/// computes in the keyed object, in place, and leaves nothing in dead frames on SHA hardware
/// (the ring provider's HMAC-SHA1 since 0.2; `rtci-srtp/tests/key_residue.rs`): no overwrite.
///
/// Where not. Without SHA instructions RustCrypto's `sha1` is portable Rust, AWS-LC's is its
/// SSSE3 / AVX2 assembly (`crypto/fipsmodule/sha/asm/sha1-x86_64.pl`), and both need an overwrite
/// after the MAC (RustCrypto's of 4 KiB): AWS-LC's HMAC stays, as it was. In FIPS mode (a
/// dependent that turns on aws-lc-rs's `fips` feature, which Cargo then applies to this crate's
/// aws-lc-rs as well; this crate has no FIPS feature of its own) the MAC must come from the
/// validated module: AWS-LC's HMAC stays, with its overwrite. Decided once per key, when it is
/// made.
fn rustcrypto_hmac_sha1() -> bool {
  crate::secret::rustcrypto_sha1_hardware()
    && aws_lc_rs::try_fips_mode().is_err()
}

/// A keyed HMAC holding an `aws_lc_rs::hmac::Key`: HMAC-SHA-256 / -384 / -512, and HMAC-SHA1
/// where [`rustcrypto_hmac_sha1`] says no.
///
/// `Key::new` performs the ipad/opad derivation; `Context::with_key` only clones the resulting
/// state. Keeping the key here is what moves that derivation off the per-packet path.
struct AwsLcRsHmac {
  key: hmac::Key,
  output_len: usize,
}

impl Mac for AwsLcRsHmac {
  fn output_len(&self) -> usize {
    self.output_len
  }

  fn sign(
    &mut self,
    input: &[&[u8]],
    output: &mut [u8],
  ) -> Result<(), CryptoError> {
    common::check_tag_len(self.output_len, output.len())?;
    // AWS-LC computes the MAC on a copy of the keyed context (both padded-key states) in its
    // own stack frames: overwritten after the call (`set_record_stack_erasure`). Per packet
    // only for HMAC-SHA1 without SHA instructions or in FIPS mode (`rustcrypto_hmac_sha1`);
    // the SHA-2 HMACs key the DTLS PRF, HKDF and cookies, and SFrame's HMAC suites.
    crate::secret::erased_record_call::<
      { crate::secret::record_depth::AWS_LC_HMAC },
      _,
    >(|| {
      let mut context = hmac::Context::with_key(&self.key);
      for part in input {
        context.update(part);
      }
      output.copy_from_slice(context.sign().as_ref());
    });
    Ok(())
  }

  fn verify(
    &mut self,
    input: &[&[u8]],
    expected: &[u8],
  ) -> Result<(), CryptoError> {
    common::check_tag_len(self.output_len, expected.len())?;
    let mut actual = vec![0; self.output_len];
    self.sign(input, &mut actual)?;
    if constant_time_eq(&actual, expected) {
      Ok(())
    } else {
      Err(CryptoError::AuthenticationFailed)
    }
  }
}

fn hmac_algorithm(algorithm: HmacAlgorithm) -> hmac::Algorithm {
  match algorithm {
    HmacAlgorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
    HmacAlgorithm::Sha256 => hmac::HMAC_SHA256,
    HmacAlgorithm::Sha512 => hmac::HMAC_SHA512,
    HmacAlgorithm::Sha384 => hmac::HMAC_SHA384,
  }
}

/// A record-number mask generator on the backend's QUIC header-protection key, which is the
/// computation RFC 9147 section 4.2.3 defines (AES-ECB of the sample, or the ChaCha20 block
/// function keyed by it).
///
/// What one mask leaves on the stack, from AWS-LC's source (aws-lc-sys 0.47.0):
///
/// * AES (`AES_ecb_encrypt` -> `AES_encrypt`, `crypto/fipsmodule/aes/aes.c:17`): on AES hardware
///   (`hwaes_capable()`: AES-NI on x86-64, the ARMv8 AES extension on AArch64,
///   `aes/internal.h:34, 50`) `aes_hw_encrypt` reads the round keys from the key object through a
///   pointer; no C frame holds a copy. Without it, `vpaes_encrypt` / `aes_nohw_encrypt` keep
///   schedule-dependent state in their frames. So the overwrite runs only off the hardware path.
/// * ChaCha20 (`CRYPTO_chacha_20`, `crypto/chacha/chacha.c:113`): copies the key into
///   `key_u32[8]` on its frame when the key is not 4-byte aligned (non-x86, `:127`), and into
///   `input[16]` in a build without assembly (`:196`), neither cleansed: always overwritten.
struct AwsLcRsHeaderMask {
  key: aead::quic::HeaderProtectionKey,
  /// Whether each mask runs under the record overwrite: decided once, when the key is made.
  overwrite: bool,
}

/// Whether AWS-LC's AES takes its hardware path here (`hwaes_capable()`), asked conservatively:
/// AES-NI on x86 / x86-64 or the AES extension on AArch64 by the CPU's own report, and neither
/// `OPENSSL_ia32cap` nor `OPENSSL_armcap` set (AWS-LC reads them to mask capabilities, and no
/// API reports the result: with one set this answers no, and at worst a mask is overwritten
/// that did not need it).
fn aws_lc_aes_hardware() -> bool {
  #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
  {
    std::arch::is_x86_feature_detected!("aes")
      && std::env::var_os("OPENSSL_ia32cap").is_none()
  }
  #[cfg(target_arch = "aarch64")]
  {
    std::arch::is_aarch64_feature_detected!("aes")
      && std::env::var_os("OPENSSL_armcap").is_none()
  }
  #[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64"
  )))]
  {
    false
  }
}

impl HeaderMask for AwsLcRsHeaderMask {
  fn mask(
    &mut self,
    sample: &[u8; HEADER_MASK_SAMPLE_LEN],
  ) -> Result<[u8; HEADER_MASK_LEN], CryptoError> {
    // The DTLS 1.3 record-number mask, once per record: a ChaCha20 block, or AES-ECB off
    // AWS-LC's AES hardware path, keyed by the record-number key in AWS-LC's own frames,
    // overwritten after the call (`set_record_stack_erasure`); AES on hardware leaves no
    // copy (above) and runs directly.
    let key = &self.key;
    let mask = || {
      key.new_mask(sample).map_err(|_| {
        CryptoError::Provider("header mask generation failed".into())
      })
    };
    if self.overwrite {
      crate::secret::erased_record_call::<
        { crate::secret::record_depth::AWS_LC_HEADER_MASK },
        _,
      >(mask)
    } else {
      mask()
    }
  }
}

struct AwsLcRsAead {
  key: aead::LessSafeKey,
}

impl AwsLcRsAead {
  fn create(
    algorithm: &'static aead::Algorithm,
    key: &[u8],
  ) -> Result<Box<dyn AeadCipher>, CryptoError> {
    common::check_key_len(algorithm.key_len(), key.len())?;
    let key = aead::UnboundKey::new(algorithm, key)
      .map(aead::LessSafeKey::new)
      .map_err(|_| CryptoError::InvalidPrivateKey)?;
    Ok(Box::new(Self { key }))
  }
}

impl AeadCipher for AwsLcRsAead {
  fn tag_len(&self) -> usize {
    16
  }

  fn seal_in_place(
    &mut self,
    nonce: &[u8],
    aad: &[u8],
    plaintext_and_ciphertext: &mut [u8],
    tag_out: &mut [u8],
  ) -> Result<(), CryptoError> {
    common::check_nonce_len(12, nonce.len())?;
    common::check_tag_len(self.tag_len(), tag_out.len())?;
    let nonce =
      aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| {
        CryptoError::InvalidNonceLength {
          expected: 12,
          actual: nonce.len(),
        }
      })?;
    // AWS-LC's AES-GCM leaves the GHASH key table in its own stack frame: the EVP_AEAD
    // seal and open (`aead_aes_gcm_seal_scatter_impl` / `aead_aes_gcm_open_gather_impl`,
    // `crypto/fipsmodule/cipher/e_aes.c:1108-1110, 1179-1181` in aws-lc-sys 0.47.0) build a
    // `GCM128_CONTEXT` on the stack, copy the whole `GCM128_KEY` (`Htable`) into it and
    // return without cleansing it. aws-lc-rs reaches AES-GCM only through that EVP_AEAD.
    // Overwritten after the call (`set_record_stack_erasure`).
    let key = &self.key;
    crate::secret::erased_record_call::<
      { crate::secret::record_depth::AWS_LC_AEAD },
      _,
    >(|| {
      let tag = key
        .seal_in_place_separate_tag(
          nonce,
          aead::Aad::from(aad),
          plaintext_and_ciphertext,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
      tag_out.copy_from_slice(tag.as_ref());
      Ok(())
    })
  }

  fn open_in_place(
    &mut self,
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_plaintext: &mut [u8],
    tag: &[u8],
  ) -> Result<(), CryptoError> {
    common::check_nonce_len(12, nonce.len())?;
    common::check_tag_len(self.tag_len(), tag.len())?;
    let nonce =
      aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| {
        CryptoError::InvalidNonceLength {
          expected: 12,
          actual: nonce.len(),
        }
      })?;
    let key = &self.key;
    crate::secret::erased_record_call::<
      { crate::secret::record_depth::AWS_LC_AEAD },
      _,
    >(|| {
      key
        .open_in_place_separate_tag(
          nonce,
          aead::Aad::from(aad),
          tag,
          ciphertext_and_plaintext,
        )
        .map(|_| ())
        .map_err(|_| CryptoError::AuthenticationFailed)
    })
  }
}

/// The lengths of X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem section 4.2).
const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;
const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
/// The ML-KEM-768 secret followed by the X25519 one.
const X25519MLKEM768_SECRET_LEN: usize = 32 + X25519_LEN;

/// The initiator's half of X25519MLKEM768: an ML-KEM-768 decapsulation key and an X25519
/// private key. Its share is the encapsulation key followed by the X25519 public key.
struct HybridKeyExchange {
  decapsulation_key: aws_lc_rs::kem::DecapsulationKey,
  x25519: agreement::PrivateKey,
  share: Vec<u8>,
}

impl HybridKeyExchange {
  fn failure(what: &'static str) -> CryptoError {
    CryptoError::Provider(what.into())
  }

  fn start() -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let decapsulation_key =
      aws_lc_rs::kem::DecapsulationKey::generate(&aws_lc_rs::kem::ML_KEM_768)
        .map_err(|_| CryptoError::RandomnessFailed)?;
    let encapsulation_key = decapsulation_key
      .encapsulation_key()
      .and_then(|key| key.key_bytes())
      .map_err(|_| Self::failure("ML-KEM key generation failed"))?;
    let x25519 = agreement::PrivateKey::generate(&agreement::X25519)
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let x25519_public = x25519.compute_public_key().map_err(|_| {
      Self::failure("key exchange public-key generation failed")
    })?;
    let mut share = encapsulation_key.as_ref().to_vec();
    share.extend_from_slice(x25519_public.as_ref());
    Ok(Box::new(Self {
      decapsulation_key,
      x25519,
      share,
    }))
  }

  /// The responder's half: encapsulates to the initiator's ML-KEM key and agrees with its
  /// X25519 key. The share is the ciphertext followed by an X25519 public key, the secret
  /// the ML-KEM shared secret followed by the X25519 one.
  fn respond(peer_share: &[u8]) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    if peer_share.len() != ML_KEM_768_ENCAPSULATION_KEY_LEN + X25519_LEN {
      return Err(CryptoError::InvalidPublicKey);
    }
    let (encapsulation_key, peer_x25519) =
      peer_share.split_at(ML_KEM_768_ENCAPSULATION_KEY_LEN);
    let encapsulation_key = aws_lc_rs::kem::EncapsulationKey::new(
      &aws_lc_rs::kem::ML_KEM_768,
      encapsulation_key,
    )
    .map_err(|_| CryptoError::InvalidPublicKey)?;
    let (ciphertext, kem_secret) = encapsulation_key
      .encapsulate()
      .map_err(|_| CryptoError::InvalidPublicKey)?;
    let x25519 = agreement::PrivateKey::generate(&agreement::X25519)
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let x25519_public = x25519.compute_public_key().map_err(|_| {
      Self::failure("key exchange public-key generation failed")
    })?;
    // Allocated at its full length: growing it would move the ML-KEM secret and leave it in
    // the freed block (`aws_lc_rs_hybrid_secret_erasure.rs`).
    let mut secret =
      zeroize::Zeroizing::new(Vec::with_capacity(X25519MLKEM768_SECRET_LEN));
    secret.extend_from_slice(kem_secret.as_ref());
    agreement::agree(
      &x25519,
      agreement::UnparsedPublicKey::new(&agreement::X25519, peer_x25519),
      CryptoError::InvalidPublicKey,
      |x25519_secret| {
        secret.extend_from_slice(x25519_secret);
        Ok(())
      },
    )?;
    let mut share = ciphertext.as_ref().to_vec();
    share.extend_from_slice(x25519_public.as_ref());
    Ok((share, SecretVec::new(std::mem::take(&mut *secret))))
  }
}

impl ActiveKeyExchange for HybridKeyExchange {
  fn algorithm(&self) -> KeyExchangeAlgorithm {
    KeyExchangeAlgorithm::X25519MlKem768
  }

  fn public_key(&self) -> &[u8] {
    &self.share
  }

  fn complete(
    self: Box<Self>,
    peer_share: &[u8],
  ) -> Result<SecretVec, CryptoError> {
    if peer_share.len() != ML_KEM_768_CIPHERTEXT_LEN + X25519_LEN {
      return Err(CryptoError::InvalidPublicKey);
    }
    let (ciphertext, peer_x25519) =
      peer_share.split_at(ML_KEM_768_CIPHERTEXT_LEN);
    let kem_secret = self
      .decapsulation_key
      .decapsulate(ciphertext.into())
      // The ciphertext's length was checked above (an illegal_parameter); a failure here
      // is another (RFC 10024 section 4.2: an internal_error).
      .map_err(|_| {
        CryptoError::Provider("ML-KEM decapsulation failed".into())
      })?;
    // Allocated at its full length, as in `respond`.
    let mut secret =
      zeroize::Zeroizing::new(Vec::with_capacity(X25519MLKEM768_SECRET_LEN));
    secret.extend_from_slice(kem_secret.as_ref());
    agreement::agree(
      &self.x25519,
      agreement::UnparsedPublicKey::new(&agreement::X25519, peer_x25519),
      CryptoError::InvalidPublicKey,
      |x25519_secret| {
        secret.extend_from_slice(x25519_secret);
        Ok(())
      },
    )?;
    Ok(SecretVec::new(std::mem::take(&mut *secret)))
  }
}

/// The lengths of SecP384r1MLKEM1024 (RFC 10024 sections 4.1 to 4.3).
const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1568;
const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
/// An uncompressed P-384 point.
const P384_POINT_LEN: usize = 97;
/// The P-384 secret (the x-coordinate) followed by the ML-KEM shared secret.
const P384_MLKEM1024_SECRET_LEN: usize = 48 + 32;

/// The initiator's half of SecP384r1MLKEM1024 (RFC 10024): a P-384 private key and an
/// ML-KEM-1024 decapsulation key, both AWS-LC's (aws-lc-rs exposes ML-KEM-1024 and ECDH P-384
/// but no hybrid of the two, so the hybrid is composed here). Its share is the uncompressed
/// P-384 point followed by the encapsulation key; the secret the P-384 secret followed by the
/// ML-KEM one (the ECDH part first, unlike X25519MLKEM768).
struct P384MlKem1024KeyExchange {
  p384: agreement::PrivateKey,
  decapsulation_key: aws_lc_rs::kem::DecapsulationKey,
  share: Vec<u8>,
}

impl P384MlKem1024KeyExchange {
  fn start() -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let p384 = agreement::PrivateKey::generate(&agreement::ECDH_P384)
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let p384_public = p384.compute_public_key().map_err(|_| {
      HybridKeyExchange::failure("key exchange public-key generation failed")
    })?;
    let decapsulation_key =
      aws_lc_rs::kem::DecapsulationKey::generate(&aws_lc_rs::kem::ML_KEM_1024)
        .map_err(|_| CryptoError::RandomnessFailed)?;
    let encapsulation_key = decapsulation_key
      .encapsulation_key()
      .and_then(|key| key.key_bytes())
      .map_err(|_| {
        HybridKeyExchange::failure("ML-KEM key generation failed")
      })?;
    let mut share =
      Vec::with_capacity(P384_POINT_LEN + ML_KEM_1024_ENCAPSULATION_KEY_LEN);
    share.extend_from_slice(p384_public.as_ref());
    share.extend_from_slice(encapsulation_key.as_ref());
    Ok(Box::new(Self {
      p384,
      decapsulation_key,
      share,
    }))
  }

  /// The responder's half: agrees with the initiator's P-384 key and encapsulates to its
  /// ML-KEM key (AWS-LC checks the key, FIPS 203 section 7.2). The share is a P-384 point
  /// followed by the ciphertext, the secret the P-384 secret followed by the ML-KEM one.
  fn respond(peer_share: &[u8]) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    if peer_share.len() != P384_POINT_LEN + ML_KEM_1024_ENCAPSULATION_KEY_LEN {
      return Err(CryptoError::InvalidPublicKey);
    }
    let (peer_p384, encapsulation_key) = peer_share.split_at(P384_POINT_LEN);
    check_wire_share(KeyExchangeAlgorithm::P384, peer_p384)?;
    let encapsulation_key = aws_lc_rs::kem::EncapsulationKey::new(
      &aws_lc_rs::kem::ML_KEM_1024,
      encapsulation_key,
    )
    .map_err(|_| CryptoError::InvalidPublicKey)?;
    let p384 = agreement::PrivateKey::generate(&agreement::ECDH_P384)
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let p384_public = p384.compute_public_key().map_err(|_| {
      HybridKeyExchange::failure("key exchange public-key generation failed")
    })?;
    let mut secret =
      zeroize::Zeroizing::new(Vec::with_capacity(P384_MLKEM1024_SECRET_LEN));
    agreement::agree(
      &p384,
      agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, peer_p384),
      CryptoError::InvalidPublicKey,
      |p384_secret| {
        secret.extend_from_slice(p384_secret);
        Ok(())
      },
    )?;
    let (ciphertext, kem_secret) = encapsulation_key
      .encapsulate()
      .map_err(|_| CryptoError::InvalidPublicKey)?;
    secret.extend_from_slice(kem_secret.as_ref());
    let mut share =
      Vec::with_capacity(P384_POINT_LEN + ML_KEM_1024_CIPHERTEXT_LEN);
    share.extend_from_slice(p384_public.as_ref());
    share.extend_from_slice(ciphertext.as_ref());
    Ok((share, SecretVec::new(std::mem::take(&mut *secret))))
  }
}

impl ActiveKeyExchange for P384MlKem1024KeyExchange {
  fn algorithm(&self) -> KeyExchangeAlgorithm {
    KeyExchangeAlgorithm::SecP384r1MlKem1024
  }

  fn public_key(&self) -> &[u8] {
    &self.share
  }

  fn complete(
    self: Box<Self>,
    peer_share: &[u8],
  ) -> Result<SecretVec, CryptoError> {
    // RFC 10024 section 4.2: the length of the answer is checked first.
    if peer_share.len() != P384_POINT_LEN + ML_KEM_1024_CIPHERTEXT_LEN {
      return Err(CryptoError::InvalidPublicKey);
    }
    let (peer_p384, ciphertext) = peer_share.split_at(P384_POINT_LEN);
    check_wire_share(KeyExchangeAlgorithm::P384, peer_p384)?;
    let mut secret =
      zeroize::Zeroizing::new(Vec::with_capacity(P384_MLKEM1024_SECRET_LEN));
    agreement::agree(
      &self.p384,
      agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, peer_p384),
      CryptoError::InvalidPublicKey,
      |p384_secret| {
        secret.extend_from_slice(p384_secret);
        Ok(())
      },
    )?;
    let kem_secret = self
      .decapsulation_key
      .decapsulate(ciphertext.into())
      // The ciphertext's length was checked above (an illegal_parameter); a failure here
      // is another (RFC 10024 section 4.2: an internal_error).
      .map_err(|_| {
        CryptoError::Provider("ML-KEM decapsulation failed".into())
      })?;
    secret.extend_from_slice(kem_secret.as_ref());
    Ok(SecretVec::new(std::mem::take(&mut *secret)))
  }
}

struct AwsLcRsKeyExchange {
  algorithm: KeyExchangeAlgorithm,
  backend_algorithm: &'static agreement::Algorithm,
  private_key: agreement::PrivateKey,
  public_key: Vec<u8>,
}

impl AwsLcRsKeyExchange {
  fn start(
    algorithm: KeyExchangeAlgorithm,
  ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let backend_algorithm = agreement_algorithm(algorithm);
    let private_key = agreement::PrivateKey::generate(backend_algorithm)
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let public_key = private_key
      .compute_public_key()
      .map_err(|_| {
        CryptoError::Provider(
          "key exchange public-key generation failed".into(),
        )
      })?
      .as_ref()
      .to_vec();
    Ok(Box::new(Self {
      algorithm,
      backend_algorithm,
      private_key,
      public_key,
    }))
  }
}

impl ActiveKeyExchange for AwsLcRsKeyExchange {
  fn algorithm(&self) -> KeyExchangeAlgorithm {
    self.algorithm
  }

  fn public_key(&self) -> &[u8] {
    &self.public_key
  }

  fn complete(
    self: Box<Self>,
    peer_public_key: &[u8],
  ) -> Result<SecretVec, CryptoError> {
    check_wire_share(self.algorithm, peer_public_key)?;
    let peer = agreement::UnparsedPublicKey::new(
      self.backend_algorithm,
      peer_public_key,
    );
    agreement::agree(
      &self.private_key,
      peer,
      CryptoError::InvalidPublicKey,
      |secret| Ok(SecretVec::new(secret.to_vec())),
    )
  }
}

/// Takes only the wire form of a key share: the uncompressed point for P-256 and P-384 (RFC
/// 8446 section 4.2.8.2, `legacy_form = 4`; RFC 8422 section 5.4.1) and the 32-byte
/// u-coordinate for X25519, which is all ring takes. aws-lc-rs also parses a
/// SubjectPublicKeyInfo and a compressed or hybrid point, so a peer could send those
/// (Wycheproof `ecdh_secp256r1_ecpoint_test.json` tcId 2).
fn check_wire_share(
  algorithm: KeyExchangeAlgorithm,
  share: &[u8],
) -> Result<(), CryptoError> {
  let wire = match algorithm {
    KeyExchangeAlgorithm::P256 => share.len() == 65 && share[0] == 0x04,
    KeyExchangeAlgorithm::P384 => share.len() == 97 && share[0] == 0x04,
    KeyExchangeAlgorithm::X25519 => share.len() == 32,
    // Their own types (`HybridKeyExchange`, `P384MlKem1024KeyExchange`) split the share
    // at fixed lengths and check the P-384 part here.
    KeyExchangeAlgorithm::X25519MlKem768
    | KeyExchangeAlgorithm::SecP384r1MlKem1024 => true,
  };
  if wire {
    Ok(())
  } else {
    Err(CryptoError::InvalidPublicKey)
  }
}

enum AwsLcRsSigningKeyKind {
  Ed25519(signature::Ed25519KeyPair),
  /// ECDSA P-256 with SHA-256 or P-384 with SHA-384: the scheme fixes the curve.
  Ecdsa(signature::EcdsaKeyPair),
  Rsa(signature::RsaKeyPair),
}

struct AwsLcRsSigningKey {
  scheme: SignatureScheme,
  kind: AwsLcRsSigningKeyKind,
  public_key: Vec<u8>,
  public_key_encoding: PublicKeyEncoding,
  pkcs8_der: SecretVec,
}

impl AwsLcRsSigningKey {
  fn generate(
    scheme: SignatureScheme,
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    let rng = SystemRandom::new();
    let pkcs8 = match scheme {
      SignatureScheme::Ed25519 => {
        signature::Ed25519KeyPair::generate_pkcs8(&rng)
      }
      SignatureScheme::EcdsaP256Sha256 => {
        signature::EcdsaKeyPair::generate_pkcs8(
          &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
          &rng,
        )
      }
      // W3C webrtc-pc 4.9 generateCertificate: RSASSA-PKCS1-v1_5 with a 2048-bit
      // modulus, public exponent 65537 (AWS-LC's key generation default), SHA-256.
      SignatureScheme::RsaPkcs1Sha256 => {
        use aws_lc_rs::encoding::AsDer;
        let key =
          aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
            .map_err(|_| CryptoError::RandomnessFailed)?;
        let pkcs8 = key.as_der().map_err(|_| CryptoError::RandomnessFailed)?;
        return Self::import(scheme, pkcs8.as_ref());
      }
      _ => {
        return Err(CryptoError::UnsupportedAlgorithm(
          CryptoAlgorithm::SigningKeyGeneration(scheme),
        ));
      }
    }
    .map_err(|_| CryptoError::RandomnessFailed)?;
    Self::import(scheme, pkcs8.as_ref())
  }

  fn import(
    scheme: SignatureScheme,
    pkcs8_der: &[u8],
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    let (kind, public_key, public_key_encoding) = match scheme {
      SignatureScheme::Ed25519 => {
        let key =
          signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let public = key.public_key().as_ref().to_vec();
        (
          AwsLcRsSigningKeyKind::Ed25519(key),
          public,
          PublicKeyEncoding::Ed25519Raw,
        )
      }
      SignatureScheme::EcdsaP256Sha256 | SignatureScheme::EcdsaP384Sha384 => {
        let algorithm = if scheme == SignatureScheme::EcdsaP256Sha256 {
          &signature::ECDSA_P256_SHA256_ASN1_SIGNING
        } else {
          &signature::ECDSA_P384_SHA384_ASN1_SIGNING
        };
        let key = signature::EcdsaKeyPair::from_pkcs8(algorithm, pkcs8_der)
          .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let public = key.public_key().as_ref().to_vec();
        (
          AwsLcRsSigningKeyKind::Ecdsa(key),
          public,
          PublicKeyEncoding::EcUncompressedPoint,
        )
      }
      SignatureScheme::RsaPkcs1Sha256 => {
        let key = signature::RsaKeyPair::from_pkcs8(pkcs8_der)
          .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let public = key.public_key().as_ref().to_vec();
        (
          AwsLcRsSigningKeyKind::Rsa(key),
          public,
          PublicKeyEncoding::RsaPkcs1Der,
        )
      }
      _ => {
        return Err(CryptoError::UnsupportedAlgorithm(
          CryptoAlgorithm::SigningKeyImport(scheme),
        ));
      }
    };
    Ok(Arc::new(Self {
      scheme,
      kind,
      public_key,
      public_key_encoding,
      pkcs8_der: SecretVec::new(pkcs8_der.to_vec()),
    }))
  }
}

impl SigningKey for AwsLcRsSigningKey {
  fn supports(&self, scheme: SignatureScheme) -> bool {
    // An RSA key with the rsaEncryption OID signs PKCS#1 v1.5 and RSASSA-PSS alike
    // (RFC 8446 section 4.2.3, the rsa_pss_rsae schemes).
    self.scheme == scheme
      || (matches!(self.kind, AwsLcRsSigningKeyKind::Rsa(_))
        && matches!(
          scheme,
          SignatureScheme::RsaPssSha256
            | SignatureScheme::RsaPssSha384
            | SignatureScheme::RsaPssSha512
        ))
  }

  fn public_key(&self) -> PublicKey<'_> {
    PublicKey {
      encoding: self.public_key_encoding,
      bytes: &self.public_key,
    }
  }

  fn sign(
    &self,
    scheme: SignatureScheme,
    message: &[u8],
  ) -> Result<Vec<u8>, CryptoError> {
    if !self.supports(scheme) {
      return Err(CryptoError::UnsupportedAlgorithm(
        CryptoAlgorithm::Signature(scheme),
      ));
    }
    match &self.kind {
      AwsLcRsSigningKeyKind::Ed25519(key) => {
        Ok(key.sign(message).as_ref().to_vec())
      }
      AwsLcRsSigningKeyKind::Ecdsa(key) => key
        .sign(&SystemRandom::new(), message)
        .map(|signature| signature.as_ref().to_vec())
        .map_err(|_| {
          CryptoError::Provider("signature generation failed".into())
        }),
      AwsLcRsSigningKeyKind::Rsa(key) => {
        let encoding: &'static dyn signature::RsaEncoding = match scheme {
          SignatureScheme::RsaPssSha256 => &signature::RSA_PSS_SHA256,
          SignatureScheme::RsaPssSha384 => &signature::RSA_PSS_SHA384,
          SignatureScheme::RsaPssSha512 => &signature::RSA_PSS_SHA512,
          _ => &signature::RSA_PKCS1_SHA256,
        };
        let mut signature = vec![0; key.public_modulus_len()];
        key
          .sign(encoding, &SystemRandom::new(), message, &mut signature)
          .map_err(|_| {
            CryptoError::Provider("signature generation failed".into())
          })?;
        Ok(signature)
      }
    }
  }

  fn to_pkcs8_der(&self) -> Result<Option<SecretVec>, CryptoError> {
    Ok(Some(self.pkcs8_der.clone()))
  }
}

fn agreement_algorithm(
  algorithm: KeyExchangeAlgorithm,
) -> &'static agreement::Algorithm {
  match algorithm {
    KeyExchangeAlgorithm::P256 => &agreement::ECDH_P256,
    // SecP384r1MLKEM1024 has its own type (`P384MlKem1024KeyExchange`); its
    // Diffie-Hellman half is P-384.
    KeyExchangeAlgorithm::P384 | KeyExchangeAlgorithm::SecP384r1MlKem1024 => {
      &agreement::ECDH_P384
    }
    // The hybrid has its own type (`HybridKeyExchange`); its Diffie-Hellman half is
    // X25519.
    KeyExchangeAlgorithm::X25519 | KeyExchangeAlgorithm::X25519MlKem768 => {
      &agreement::X25519
    }
  }
}

fn verification_algorithm(
  scheme: SignatureScheme,
) -> &'static dyn signature::VerificationAlgorithm {
  match scheme {
    SignatureScheme::Ed25519 => &signature::ED25519,
    SignatureScheme::EcdsaP256Sha256 => &signature::ECDSA_P256_SHA256_ASN1,
    SignatureScheme::EcdsaP256Sha384 => &signature::ECDSA_P256_SHA384_ASN1,
    SignatureScheme::EcdsaP384Sha256 => &signature::ECDSA_P384_SHA256_ASN1,
    SignatureScheme::EcdsaP384Sha384 => &signature::ECDSA_P384_SHA384_ASN1,
    SignatureScheme::RsaPkcs1Sha1 => {
      &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
    }
    SignatureScheme::RsaPkcs1Sha256 => {
      &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY
    }
    SignatureScheme::RsaPkcs1Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
    SignatureScheme::RsaPkcs1Sha512 => {
      &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY
    }
    SignatureScheme::RsaPssSha256 => &signature::RSA_PSS_2048_8192_SHA256,
    SignatureScheme::RsaPssSha384 => &signature::RSA_PSS_2048_8192_SHA384,
    SignatureScheme::RsaPssSha512 => &signature::RSA_PSS_2048_8192_SHA512,
  }
}

fn verify_public_key_encoding(
  scheme: SignatureScheme,
  encoding: PublicKeyEncoding,
) -> Result<(), CryptoError> {
  let valid = matches!(
    (scheme, encoding),
    (SignatureScheme::Ed25519, PublicKeyEncoding::Ed25519Raw)
      | (
        SignatureScheme::EcdsaP256Sha256
          | SignatureScheme::EcdsaP256Sha384
          | SignatureScheme::EcdsaP384Sha256
          | SignatureScheme::EcdsaP384Sha384,
        PublicKeyEncoding::EcUncompressedPoint
      )
      | (
        SignatureScheme::RsaPkcs1Sha1
          | SignatureScheme::RsaPkcs1Sha256
          | SignatureScheme::RsaPkcs1Sha384
          | SignatureScheme::RsaPkcs1Sha512
          | SignatureScheme::RsaPssSha256
          | SignatureScheme::RsaPssSha384
          | SignatureScheme::RsaPssSha512,
        PublicKeyEncoding::RsaPkcs1Der
      )
  );
  if valid {
    Ok(())
  } else {
    Err(CryptoError::InvalidPublicKey)
  }
}
