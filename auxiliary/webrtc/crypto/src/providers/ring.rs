use std::mem::MaybeUninit;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::atomic::compiler_fence;

use ml_kem::Decapsulate;
use ml_kem::KeyExport;
use ml_kem::MlKem768;
use ml_kem::MlKem1024;
use ring::aead;
use ring::agreement;
use ring::digest;
use ring::hmac;
use ring::rand::SecureRandom;
use ring::rand::SystemRandom;
use ring::signature::KeyPair;
use ring::signature::{self};
use zeroize::Zeroize;
use zeroize::Zeroizing;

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

/// The built-in Ring provider bundle.
#[derive(Default)]
pub struct RingProvider {
  crypto: RingCrypto,
  random: RingRandom,
}

impl RingProvider {
  /// Creates a Ring provider.
  #[must_use]
  pub const fn new() -> Self {
    Self {
      crypto: RingCrypto,
      random: RingRandom,
    }
  }
}

impl RTCCryptoProvider for RingProvider {
  fn name(&self) -> &'static str {
    "ring"
  }

  fn crypto(&self) -> &dyn RTCCrypto {
    &self.crypto
  }

  fn random(&self) -> &dyn RTCRandom {
    &self.random
  }
}

/// Ring-backed cryptographic operations, with documented RustCrypto fallbacks for primitives Ring
/// does not expose (MD5, AES block/CTR/CBC, AES-CCM, and the ML-KEM halves of the
/// X25519MLKEM768 and SecP384r1MLKEM1024 key exchanges, which are RustCrypto's `ml-kem`).
#[derive(Default)]
pub struct RingCrypto;

/// Ring's operating-system-backed secure random source.
#[derive(Default)]
pub struct RingRandom;

impl RTCRandom for RingRandom {
  fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
    common::fill_random(output)
  }

  fn fill_secret(&self, output: &mut [u8]) -> Result<(), CryptoError> {
    use ring::rand::SecureRandom;
    #[cfg(feature = "deterministic")]
    if shared::random::is_deterministic() {
      return common::fill_random(output);
    }
    SystemRandom::new()
      .fill(output)
      .map_err(|_| CryptoError::RandomnessFailed)
  }
}

impl RTCCrypto for RingCrypto {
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
          SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256,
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
      // ring has no SHA-224.
      HashAlgorithm::Sha224 => Ok(common::sha224(data)),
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
    match algorithm {
      // ring's SHA-1 is a software implementation and measures 3.3x slower than
      // RustCrypto's; see `common::RustCryptoHmacSha1`. SHA-256 stays on ring, which uses
      // the hardware instructions.
      HmacAlgorithm::Sha1 => Ok(Box::new(common::RustCryptoHmacSha1::new(key))),
      HmacAlgorithm::Sha256 | HmacAlgorithm::Sha384 | HmacAlgorithm::Sha512 => {
        Ok(Box::new(RingHmac {
          key: ErasedOnDrop::new(hmac::Key::new(
            hmac_algorithm(algorithm),
            key,
          )),
          output_len: algorithm.output_len(),
        }))
      }
    }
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
      AeadAlgorithm::Aes128Gcm => RingAead::create(&aead::AES_128_GCM, key),
      AeadAlgorithm::Aes256Gcm => RingAead::create(&aead::AES_256_GCM, key),
      AeadAlgorithm::ChaCha20Poly1305 => {
        RingAead::create(&aead::CHACHA20_POLY1305, key)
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
    Ok(Box::new(RingHeaderMask {
      key: ErasedOnDrop::new(key),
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
    RingKeyExchange::start(algorithm)
  }

  fn key_exchange_respond(
    &self,
    algorithm: KeyExchangeAlgorithm,
    peer_share: &[u8],
  ) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
      return RingHybridKeyExchange::respond_with(peer_share, ring_rng().get());
    }
    if algorithm == KeyExchangeAlgorithm::SecP384r1MlKem1024 {
      return RingP384MlKem1024KeyExchange::respond_with(
        peer_share,
        ring_rng().get(),
      );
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
    RingSigningKey::generate(scheme)
  }

  fn import_signing_key(
    &self,
    scheme: SignatureScheme,
    pkcs8_der: &[u8],
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    RingSigningKey::import(scheme, pkcs8_der)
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

/// A ring key object kept in an allocation of this crate's own, overwritten with zeros when
/// it is dropped (RFC 7714 section 13.1, RFC 8446 section 7.1).
///
/// ring keeps a key schedule inline in each key object (`aead::LessSafeKey`: the AES round
/// keys and the GHASH table, or the ChaCha20 key; `aead::quic::HeaderProtectionKey`: the AES
/// round keys or the ChaCha20 key; `hmac::Key`: the two SHA-2 states after `key XOR ipad` and
/// `key XOR opad`) and does not overwrite it when the object is dropped (ring issue #15
/// settled against destructor-based erasure). So the object is moved, once, into a
/// `Box<MaybeUninit<T>>` that this type owns, is only ever lent out as `&T`, and when this is
/// dropped the value is dropped in place and THEN the `size_of::<T>()` bytes of the slot are
/// overwritten with volatile writes, before the box frees the allocation.
///
/// Soundness. After `assume_init_drop` the slot holds no live value: its bytes are the memory
/// of a `MaybeUninit<T>` that this type owns, which may hold any bytes at all. Writing zeros
/// there is a write to our own allocation through a raw byte pointer, so it is defined
/// behaviour whatever ring's layout is (it does not depend on ring's fields, and an all-zero
/// `T` is never read: `MaybeUninit` has no drop glue and the box is freed next). The volatile
/// writes and the fence keep the compiler from removing them as stores to memory about to be
/// freed.
///
/// What this type cannot reach, and so does not erase: a copy moved out of it (which is why
/// it never hands the value out by move, only `&T`), and the copies that building the value
/// left in the stack frames of the functions that built it. The engine's callers build a key
/// object from a frame of their own and call [`crate::scrub_stack`] right after it. Bytes a
/// provider type keeps outside the object (a heap allocation of its own, a global cache) are
/// out of reach too; ring 0.17's AEAD, header-protection and HMAC keys keep none.
struct ErasedOnDrop<T> {
  slot: Box<MaybeUninit<T>>,
}

impl<T> ErasedOnDrop<T> {
  fn new(value: T) -> Self {
    let mut slot = Box::<T>::new_uninit();
    MaybeUninit::write(&mut *slot, value);
    Self { slot }
  }

  fn get(&self) -> &T {
    // SAFETY: `new` initialized the slot, and the value is dropped only in `drop`.
    unsafe { self.slot.assume_init_ref() }
  }

  /// Hands the value to an API that consumes it by value (ring's `agree_ephemeral` takes the
  /// ECDHE private key so), overwriting the slot it leaves. The value returned is a copy in
  /// the caller's frame, which this type cannot reach: the caller scrubs the stack after
  /// the consuming call. Only for such APIs; everything else borrows with [`Self::get`].
  fn into_inner(mut self) -> T {
    // SAFETY: `new` initialized the slot; the value is read out once, the slot is then
    // overwritten and freed without being dropped (`forget` below skips `Drop`).
    let value = unsafe { self.slot.assume_init_read() };
    self.overwrite();
    // SAFETY: `self.slot` is read out once and `self` is forgotten, so the box is freed
    // exactly once (as a `Box<MaybeUninit<T>>`, which drops no value).
    let slot = unsafe { std::ptr::read(&self.slot) };
    std::mem::forget(self);
    drop(slot);
    value
  }

  /// Overwrites the slot with zeros. Only once it holds no value.
  fn overwrite(&mut self) {
    let bytes = self.slot.as_mut_ptr().cast::<u8>();
    for offset in 0..size_of::<T>() {
      // SAFETY: `offset` is inside the slot, which this type owns and which holds no
      // value any more; a `u8` has no validity requirement.
      unsafe { std::ptr::write_volatile(bytes.add(offset), 0) };
    }
    compiler_fence(Ordering::SeqCst);
  }
}

impl<T> Drop for ErasedOnDrop<T> {
  fn drop(&mut self) {
    // SAFETY: `new` initialized the slot; the value is dropped here, once, and never used
    // again.
    unsafe { self.slot.assume_init_drop() };
    self.overwrite();
  }
}

/// A keyed HMAC holding a `ring::hmac::Key`.
///
/// `Key::new` performs the ipad/opad derivation; `Context::with_key` only clones the resulting
/// state. Keeping the key here is what moves that derivation off the per-packet path.
struct RingHmac {
  key: ErasedOnDrop<hmac::Key>,
  output_len: usize,
}

impl Mac for RingHmac {
  fn output_len(&self) -> usize {
    self.output_len
  }

  fn sign(
    &mut self,
    input: &[&[u8]],
    output: &mut [u8],
  ) -> Result<(), CryptoError> {
    common::check_tag_len(self.output_len, output.len())?;
    let mut context = hmac::Context::with_key(self.key.get());
    for part in input {
      context.update(part);
    }
    output.copy_from_slice(context.sign().as_ref());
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
struct RingHeaderMask {
  key: ErasedOnDrop<aead::quic::HeaderProtectionKey>,
}

impl HeaderMask for RingHeaderMask {
  fn mask(
    &mut self,
    sample: &[u8; HEADER_MASK_SAMPLE_LEN],
  ) -> Result<[u8; HEADER_MASK_LEN], CryptoError> {
    self.key.get().new_mask(sample).map_err(|_| {
      CryptoError::Provider("header mask generation failed".into())
    })
  }
}

struct RingAead {
  key: ErasedOnDrop<aead::LessSafeKey>,
}

impl RingAead {
  fn create(
    algorithm: &'static aead::Algorithm,
    key: &[u8],
  ) -> Result<Box<dyn AeadCipher>, CryptoError> {
    common::check_key_len(algorithm.key_len(), key.len())?;
    let key = aead::UnboundKey::new(algorithm, key)
      .map(aead::LessSafeKey::new)
      .map_err(|_| CryptoError::InvalidPrivateKey)?;
    Ok(Box::new(Self {
      key: ErasedOnDrop::new(key),
    }))
  }
}

impl AeadCipher for RingAead {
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
    let key = self.key.get();
    record_call(key, || {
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
    let tag =
      aead::Tag::try_from(tag).map_err(|_| CryptoError::InvalidTagLength {
        expected: self.tag_len(),
        actual: tag.len(),
      })?;
    let key = self.key.get();
    record_call(key, || {
      key
        .open_in_place_separate_tag(
          nonce,
          aead::Aad::from(aad),
          tag,
          ciphertext_and_plaintext,
          0..,
        )
        .map(|_| ())
        .map_err(|_| CryptoError::AuthenticationFailed)
    })
  }
}

/// One record of a ring AEAD. ring's ChaCha20-Poly1305 copies the key to the stack for every
/// record (measured: DTLS key-block bytes of the write keys in dead stack frames after the
/// records, `rtci-dtls/tests/key_residue.rs`), so it runs under the stack overwrite of
/// `set_record_stack_erasure`. ring's AES-GCM leaves nothing on its hardware path; on its
/// portable path (vpaes or no-hardware AES with the fallback GHASH: a CPU without AES-NI and
/// CLMUL) it leaves the GHASH key `H*x`, as the fallback key keeps it, in dead stack frames
/// after the last record (the portable pass of `rtci-srtp/tests/key_residue.rs`: the SRTCP
/// encryption key of the AES-GCM profiles, runs 46346020725 / 46346025637), so there it runs
/// under the overwrite too.
#[inline(always)]
fn record_call<R>(key: &aead::LessSafeKey, work: impl FnOnce() -> R) -> R {
  if key.algorithm() == &aead::CHACHA20_POLY1305 {
    crate::secret::erased_record_call::<
      { crate::secret::record_depth::RING_CHACHA20 },
      _,
    >(work)
  } else if !ring_aes_gcm_hardware() {
    crate::secret::erased_record_call::<
      { crate::secret::record_depth::RING_AES_GCM_PORTABLE },
      _,
    >(work)
  } else {
    work()
  }
}

/// Whether ring's AES-GCM takes a hardware path on this CPU: ring 0.17.14 (`src/aead/aes_gcm.rs`
/// `DynKey::new`) needs AES and carry-less multiplication (x86 / x86-64: AES-NI, PCLMULQDQ and
/// SSSE3; AArch64: AES and PMULL); otherwise it uses vpaes or its no-hardware AES with the
/// fallback GHASH. Asked conservatively: a CPU this calls portable at worst gets an overwrite
/// it did not need.
fn ring_aes_gcm_hardware() -> bool {
  #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
  {
    std::arch::is_x86_feature_detected!("aes")
      && std::arch::is_x86_feature_detected!("pclmulqdq")
      && std::arch::is_x86_feature_detected!("ssse3")
  }
  #[cfg(target_arch = "aarch64")]
  {
    std::arch::is_aarch64_feature_detected!("aes")
      && std::arch::is_aarch64_feature_detected!("pmull")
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

struct RingKeyExchange {
  algorithm: KeyExchangeAlgorithm,
  backend_algorithm: &'static agreement::Algorithm,
  /// ring's ephemeral private key keeps the scalar inline and does not erase it; it is
  /// consumed by value by `agree_ephemeral`, so it leaves its slot through `into_inner`.
  private_key: ErasedOnDrop<agreement::EphemeralPrivateKey>,
  public_key: Vec<u8>,
}

impl RingKeyExchange {
  fn start(
    algorithm: KeyExchangeAlgorithm,
  ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    Self::start_with(algorithm, ring_rng().get())
  }

  fn start_with(
    algorithm: KeyExchangeAlgorithm,
    rng: &dyn SecureRandom,
  ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let backend_algorithm = match algorithm {
      KeyExchangeAlgorithm::P256 => &agreement::ECDH_P256,
      KeyExchangeAlgorithm::P384 => &agreement::ECDH_P384,
      KeyExchangeAlgorithm::X25519 => &agreement::X25519,
      // Not a Diffie-Hellman exchange: its own type.
      KeyExchangeAlgorithm::X25519MlKem768 => {
        return RingHybridKeyExchange::start_with(rng);
      }
      KeyExchangeAlgorithm::SecP384r1MlKem1024 => {
        return RingP384MlKem1024KeyExchange::start_with(rng);
      }
    };
    let private_key =
      agreement::EphemeralPrivateKey::generate(backend_algorithm, rng)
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
      private_key: ErasedOnDrop::new(private_key),
      public_key,
    }))
  }
}

impl ActiveKeyExchange for RingKeyExchange {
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
    let this = *self;
    let peer = agreement::UnparsedPublicKey::new(
      this.backend_algorithm,
      peer_public_key,
    );
    agreement::agree_ephemeral(this.private_key.into_inner(), &peer, |secret| {
      SecretVec::new(secret.to_vec())
    })
    .map_err(|_| CryptoError::InvalidPublicKey)
  }
}

/// The lengths of X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem section 4.2; FIPS 203 table 3).
const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;
const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// The seed of an ML-KEM key pair, `d || z` (FIPS 203 algorithm 19).
const ML_KEM_768_SEED_LEN: usize = 64;
/// The randomness `m` of one encapsulation (FIPS 203 algorithm 20).
const ML_KEM_768_ENCAPSULATION_RANDOMNESS_LEN: usize = 32;
const X25519_LEN: usize = 32;

/// The initiator's half of X25519MLKEM768 on ring and RustCrypto's `ml-kem` (ring has no
/// ML-KEM): an ML-KEM-768 decapsulation key and an X25519 private key. The share is the
/// encapsulation key followed by the X25519 public key (1216 bytes), the peer's the ML-KEM
/// ciphertext followed by an X25519 public key (1120), the secret the ML-KEM shared secret
/// followed by the X25519 one (64): the layout of draft-ietf-tls-ecdhe-mlkem section 3.1.
///
/// Randomness: everything is drawn from ring's `SystemRandom`, the provider's one source
/// (`RTCRandom::fill_secret`): the 64-byte seed `d || z` the key pair is expanded from (FIPS 203
/// algorithm 19, `ML-KEM.KeyGen`) and the 32 bytes `m` of each encapsulation (algorithm 20,
/// `ML-KEM.Encaps`: `m` random, then `ML-KEM.Encaps_internal(ek, m)`, which is
/// `encapsulate_deterministic`). The test-support seams feed the same calls from a fixed
/// slice, so a test knows the key and the randomness (`ring_key_exchange_with_seed`,
/// `ring_key_exchange_respond_with_seed`: the known-answer test of
/// `tests/ring_hybrid_kat.rs`, the erasure test of `tests/ring_key_object_erasure.rs`).
///
/// Erasure: `ml-kem` (feature `zeroize`) keeps the decapsulation key's secret parts (`dk_PKE`,
/// `d`, `z`) in heap allocations of its own and overwrites them when the key is dropped
/// (`ml-kem-0.3.4/src/decapsulation_key.rs` `impl<P> Drop for DecapsulationKey<P>`;
/// `module-lattice-0.2.4/src/algebra.rs` `impl Zeroize for Vector`); the shared secret and the
/// seed and `m` buffers of this type are `Zeroizing`; the X25519 key is in an `ErasedOnDrop`
/// as for the plain exchange. Copies the two libraries leave in their own stack frames are the
/// caller's to scrub, as for every key the provider builds (docs/key-erasure.md).
struct RingHybridKeyExchange {
  decapsulation_key: ml_kem::DecapsulationKey<MlKem768>,
  /// ring's ephemeral private key keeps the scalar inline and does not erase it; it is
  /// consumed by value by `agree_ephemeral`, so it leaves its slot through `into_inner`.
  x25519: ErasedOnDrop<agreement::EphemeralPrivateKey>,
  share: Vec<u8>,
}

impl RingHybridKeyExchange {
  fn start_with(
    rng: &dyn SecureRandom,
  ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let mut seed = Zeroizing::new(ml_kem::Seed::default());
    debug_assert_eq!(seed.len(), ML_KEM_768_SEED_LEN);
    rng
      .fill(seed.as_mut_slice())
      .map_err(|_| CryptoError::RandomnessFailed)?;
    // `from_seed` takes the seed by value (a copy of the `Zeroizing` buffer, in the frames
    // the caller scrubs); the key keeps `d` and `z` in boxes it erases on drop.
    let decapsulation_key =
      ml_kem::DecapsulationKey::<MlKem768>::from_seed(*seed);
    let encapsulation_key = decapsulation_key.encapsulation_key().to_bytes();
    let x25519 =
      agreement::EphemeralPrivateKey::generate(&agreement::X25519, rng)
        .map_err(|_| CryptoError::RandomnessFailed)?;
    let x25519_public = x25519.compute_public_key().map_err(|_| {
      CryptoError::Provider("key exchange public-key generation failed".into())
    })?;
    let mut share =
      Vec::with_capacity(ML_KEM_768_ENCAPSULATION_KEY_LEN + X25519_LEN);
    share.extend_from_slice(encapsulation_key.as_slice());
    share.extend_from_slice(x25519_public.as_ref());
    Ok(Box::new(Self {
      decapsulation_key,
      x25519: ErasedOnDrop::new(x25519),
      share,
    }))
  }

  /// The responder's half: encapsulates to the initiator's ML-KEM key with 32 random bytes
  /// `m` and agrees with its X25519 key. The share is the ciphertext followed by an X25519
  /// public key, the secret the ML-KEM shared secret followed by the X25519 one.
  fn respond_with(
    peer_share: &[u8],
    rng: &dyn SecureRandom,
  ) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    if peer_share.len() != ML_KEM_768_ENCAPSULATION_KEY_LEN + X25519_LEN {
      return Err(CryptoError::InvalidPublicKey);
    }
    let (encapsulation_key, peer_x25519) =
      peer_share.split_at(ML_KEM_768_ENCAPSULATION_KEY_LEN);
    // `EncapsulationKey::new` checks the encoding (FIPS 203 section 7.2, the modulus check
    // of each coefficient).
    let encapsulation_key: &ml_kem::Key<ml_kem::EncapsulationKey<MlKem768>> =
      encapsulation_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let encapsulation_key =
      ml_kem::EncapsulationKey::<MlKem768>::new(encapsulation_key)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let mut m = Zeroizing::new(ml_kem::B32::default());
    debug_assert_eq!(m.len(), ML_KEM_768_ENCAPSULATION_RANDOMNESS_LEN);
    rng
      .fill(m.as_mut_slice())
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let (ciphertext, mut kem_secret) =
      encapsulation_key.encapsulate_deterministic(&m);
    let mut secret =
      Zeroizing::new(Vec::with_capacity(kem_secret.len() + X25519_LEN));
    secret.extend_from_slice(kem_secret.as_slice());
    kem_secret.as_mut_slice().zeroize();
    let x25519 =
      agreement::EphemeralPrivateKey::generate(&agreement::X25519, rng)
        .map_err(|_| CryptoError::RandomnessFailed)?;
    let x25519_public = x25519.compute_public_key().map_err(|_| {
      CryptoError::Provider("key exchange public-key generation failed".into())
    })?;
    let peer =
      agreement::UnparsedPublicKey::new(&agreement::X25519, peer_x25519);
    agreement::agree_ephemeral(x25519, &peer, |x25519_secret| {
      secret.extend_from_slice(x25519_secret);
    })
    .map_err(|_| CryptoError::InvalidPublicKey)?;
    let mut share = Vec::with_capacity(ML_KEM_768_CIPHERTEXT_LEN + X25519_LEN);
    share.extend_from_slice(ciphertext.as_slice());
    share.extend_from_slice(x25519_public.as_ref());
    Ok((share, SecretVec::new(std::mem::take(&mut *secret))))
  }
}

impl ActiveKeyExchange for RingHybridKeyExchange {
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
    let this = *self;
    let (ciphertext, peer_x25519) =
      peer_share.split_at(ML_KEM_768_CIPHERTEXT_LEN);
    let ciphertext: &ml_kem::Ciphertext<MlKem768> = ciphertext
      .try_into()
      .map_err(|_| CryptoError::InvalidPublicKey)?;
    // Implicit rejection (FIPS 203 algorithm 18): a ciphertext that was not made for this
    // key gives another secret, never an error.
    let mut kem_secret = this.decapsulation_key.decapsulate(ciphertext);
    let mut secret =
      Zeroizing::new(Vec::with_capacity(kem_secret.len() + X25519_LEN));
    secret.extend_from_slice(kem_secret.as_slice());
    kem_secret.as_mut_slice().zeroize();
    let peer =
      agreement::UnparsedPublicKey::new(&agreement::X25519, peer_x25519);
    agreement::agree_ephemeral(
      this.x25519.into_inner(),
      &peer,
      |x25519_secret| {
        secret.extend_from_slice(x25519_secret);
      },
    )
    .map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok(SecretVec::new(std::mem::take(&mut *secret)))
  }

  /// The X25519 half: its public key is the last 32 bytes of the share
  /// (draft-ietf-tls-ecdhe-mlkem section 3.1), and the same key answers a peer that chose
  /// X25519 alone (draft-ietf-tls-hybrid-design section 3.2).
  fn classical_component(&self) -> Option<(KeyExchangeAlgorithm, &[u8])> {
    Some((
      KeyExchangeAlgorithm::X25519,
      &self.share[ML_KEM_768_ENCAPSULATION_KEY_LEN..],
    ))
  }

  /// X25519 with the peer's X25519 public key; the ML-KEM decapsulation key is dropped
  /// unused, which erases it.
  fn complete_classical_component(
    self: Box<Self>,
    peer_x25519: &[u8],
  ) -> Result<SecretVec, CryptoError> {
    let this = *self;
    let peer =
      agreement::UnparsedPublicKey::new(&agreement::X25519, peer_x25519);
    agreement::agree_ephemeral(
      this.x25519.into_inner(),
      &peer,
      |x25519_secret| SecretVec::new(x25519_secret.to_vec()),
    )
    .map_err(|_| CryptoError::InvalidPublicKey)
  }
}

/// The lengths of SecP384r1MLKEM1024 (RFC 10024 sections 4.1 to 4.3; FIPS 203 table 3).
const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1568;
const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
/// An uncompressed P-384 point, `0x04 || x || y` (RFC 8446 section 4.2.8.2).
const P384_POINT_LEN: usize = 97;
/// The random bytes ring draws for a P-384 private scalar.
#[cfg(feature = "test-support")]
const P384_SEED_LEN: usize = 48;

/// The initiator's half of SecP384r1MLKEM1024 on ring and RustCrypto's `ml-kem` (ring has no
/// ML-KEM): a P-384 private key and an ML-KEM-1024 decapsulation key. The share is the
/// uncompressed P-384 point followed by the encapsulation key (97 + 1568 = 1665 bytes), the
/// peer's a P-384 point followed by the ML-KEM ciphertext (97 + 1568), the secret the P-384
/// secret (the x-coordinate, 48 bytes) followed by the ML-KEM shared secret (32): 80 bytes. The
/// ECDH part comes first in all three, unlike X25519MLKEM768 (RFC 10024 sections 4.1, 4.2 and
/// 4.3, and section 5 for why).
///
/// Randomness, erasure and the test-support seams as for [`RingHybridKeyExchange`]: the P-384
/// scalar is drawn first, then the 64-byte ML-KEM seed `d || z`; a responder draws its P-384
/// scalar, then the 32 bytes `m` of the encapsulation.
struct RingP384MlKem1024KeyExchange {
  /// ring's ephemeral private key keeps the scalar inline and does not erase it; it is
  /// consumed by value by `agree_ephemeral`, so it leaves its slot through `into_inner`.
  p384: ErasedOnDrop<agreement::EphemeralPrivateKey>,
  decapsulation_key: ml_kem::DecapsulationKey<MlKem1024>,
  share: Vec<u8>,
}

impl RingP384MlKem1024KeyExchange {
  fn start_with(
    rng: &dyn SecureRandom,
  ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let p384 =
      agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P384, rng)
        .map_err(|_| CryptoError::RandomnessFailed)?;
    let p384_public = p384.compute_public_key().map_err(|_| {
      CryptoError::Provider("key exchange public-key generation failed".into())
    })?;
    let mut seed = Zeroizing::new(ml_kem::Seed::default());
    debug_assert_eq!(seed.len(), ML_KEM_768_SEED_LEN);
    rng
      .fill(seed.as_mut_slice())
      .map_err(|_| CryptoError::RandomnessFailed)?;
    // `from_seed` takes the seed by value (a copy of the `Zeroizing` buffer, in the frames
    // the caller scrubs); the key keeps `d` and `z` in boxes it erases on drop.
    let decapsulation_key =
      ml_kem::DecapsulationKey::<MlKem1024>::from_seed(*seed);
    let encapsulation_key = decapsulation_key.encapsulation_key().to_bytes();
    let mut share =
      Vec::with_capacity(P384_POINT_LEN + ML_KEM_1024_ENCAPSULATION_KEY_LEN);
    share.extend_from_slice(p384_public.as_ref());
    share.extend_from_slice(encapsulation_key.as_slice());
    Ok(Box::new(Self {
      p384: ErasedOnDrop::new(p384),
      decapsulation_key,
      share,
    }))
  }

  /// The responder's half: agrees with the initiator's P-384 key and encapsulates to its
  /// ML-KEM key with 32 random bytes `m`. The share is a P-384 point followed by the
  /// ciphertext, the secret the P-384 secret followed by the ML-KEM shared secret.
  fn respond_with(
    peer_share: &[u8],
    rng: &dyn SecureRandom,
  ) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    if peer_share.len() != P384_POINT_LEN + ML_KEM_1024_ENCAPSULATION_KEY_LEN {
      return Err(CryptoError::InvalidPublicKey);
    }
    let (peer_p384, encapsulation_key) = peer_share.split_at(P384_POINT_LEN);
    // `EncapsulationKey::new` checks the encoding (FIPS 203 section 7.2, the modulus check
    // of each coefficient; RFC 10024 section 4.2).
    let encapsulation_key: &ml_kem::Key<ml_kem::EncapsulationKey<MlKem1024>> =
      encapsulation_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let encapsulation_key =
      ml_kem::EncapsulationKey::<MlKem1024>::new(encapsulation_key)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let p384 =
      agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P384, rng)
        .map_err(|_| CryptoError::RandomnessFailed)?;
    let p384_public = p384.compute_public_key().map_err(|_| {
      CryptoError::Provider("key exchange public-key generation failed".into())
    })?;
    let mut secret = Zeroizing::new(Vec::with_capacity(48 + 32));
    // ring checks the peer's point (uncompressed, on the curve; RFC 8446 section 4.2.8.2).
    let peer =
      agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, peer_p384);
    agreement::agree_ephemeral(p384, &peer, |p384_secret| {
      secret.extend_from_slice(p384_secret);
    })
    .map_err(|_| CryptoError::InvalidPublicKey)?;
    let mut m = Zeroizing::new(ml_kem::B32::default());
    debug_assert_eq!(m.len(), ML_KEM_768_ENCAPSULATION_RANDOMNESS_LEN);
    rng
      .fill(m.as_mut_slice())
      .map_err(|_| CryptoError::RandomnessFailed)?;
    let (ciphertext, mut kem_secret) =
      encapsulation_key.encapsulate_deterministic(&m);
    secret.extend_from_slice(kem_secret.as_slice());
    kem_secret.as_mut_slice().zeroize();
    let mut share =
      Vec::with_capacity(P384_POINT_LEN + ML_KEM_1024_CIPHERTEXT_LEN);
    share.extend_from_slice(p384_public.as_ref());
    share.extend_from_slice(ciphertext.as_slice());
    Ok((share, SecretVec::new(std::mem::take(&mut *secret))))
  }
}

impl ActiveKeyExchange for RingP384MlKem1024KeyExchange {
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
    let this = *self;
    let (peer_p384, ciphertext) = peer_share.split_at(P384_POINT_LEN);
    let ciphertext: &ml_kem::Ciphertext<MlKem1024> = ciphertext
      .try_into()
      .map_err(|_| CryptoError::InvalidPublicKey)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(48 + 32));
    let peer =
      agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, peer_p384);
    agreement::agree_ephemeral(this.p384.into_inner(), &peer, |p384_secret| {
      secret.extend_from_slice(p384_secret);
    })
    .map_err(|_| CryptoError::InvalidPublicKey)?;
    // Implicit rejection (FIPS 203 algorithm 18): a ciphertext that was not made for this
    // key gives another secret, never an error.
    let mut kem_secret = this.decapsulation_key.decapsulate(ciphertext);
    secret.extend_from_slice(kem_secret.as_slice());
    kem_secret.as_mut_slice().zeroize();
    Ok(SecretVec::new(std::mem::take(&mut *secret)))
  }

  /// The P-384 half: its public key is the first 97 bytes of the share (RFC 10024 section
  /// 4.1), and the same key answers a peer that chose secp384r1 alone
  /// (draft-ietf-tls-hybrid-design section 3.2).
  fn classical_component(&self) -> Option<(KeyExchangeAlgorithm, &[u8])> {
    Some((KeyExchangeAlgorithm::P384, &self.share[..P384_POINT_LEN]))
  }

  /// P-384 with the peer's P-384 public key; the ML-KEM decapsulation key is dropped
  /// unused, which erases it.
  fn complete_classical_component(
    self: Box<Self>,
    peer_p384: &[u8],
  ) -> Result<SecretVec, CryptoError> {
    let this = *self;
    let peer =
      agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, peer_p384);
    agreement::agree_ephemeral(this.p384.into_inner(), &peer, |p384_secret| {
      SecretVec::new(p384_secret.to_vec())
    })
    .map_err(|_| CryptoError::InvalidPublicKey)
  }
}

enum RingSigningKeyKind {
  Ed25519(signature::Ed25519KeyPair),
  /// ECDSA P-256 with SHA-256 or P-384 with SHA-384: the scheme fixes the curve.
  Ecdsa(signature::EcdsaKeyPair),
  Rsa(signature::RsaKeyPair),
}

/// The random source of ring's key generation, key exchanges and signatures: its
/// operating-system `SystemRandom`, or, while a deterministic source is active on the thread
/// (feature `deterministic`, `shared::random::Deterministic`, a test's virtual-time run), one
/// byte drawn from that source repeated over every request. ring's `SecureRandom` is sealed,
/// so its fixed-byte test source is the seam: a test key, the same for the same seed, never
/// a real one.
enum RingRng {
  System(SystemRandom),
  #[cfg(feature = "deterministic")]
  #[allow(deprecated)]
  Fixed(ring::test::rand::FixedByteRandom),
}

impl RingRng {
  fn get(&self) -> &dyn SecureRandom {
    match self {
      RingRng::System(rng) => rng,
      #[cfg(feature = "deterministic")]
      RingRng::Fixed(rng) => rng,
    }
  }
}

fn ring_rng() -> RingRng {
  #[cfg(feature = "deterministic")]
  if shared::random::is_deterministic() {
    // 0x01 to 0xFE: a scalar of one repeated byte is then in range for P-256 and P-384
    // (neither zero nor at least the group order), so key generation never retries.
    let byte = 1 + shared::random::below(254) as u8;
    #[allow(deprecated)]
    return RingRng::Fixed(ring::test::rand::FixedByteRandom { byte });
  }
  RingRng::System(SystemRandom::new())
}

struct RingSigningKey {
  scheme: SignatureScheme,
  /// ring's key pairs keep the private key inline (an RSA key also in limb buffers of its
  /// own) and do not erase it.
  kind: ErasedOnDrop<RingSigningKeyKind>,
  public_key: Vec<u8>,
  public_key_encoding: PublicKeyEncoding,
  pkcs8_der: SecretVec,
}

impl RingSigningKey {
  fn generate(
    scheme: SignatureScheme,
  ) -> Result<Arc<dyn SigningKey>, CryptoError> {
    let rng = ring_rng();
    let pkcs8 = match scheme {
      SignatureScheme::Ed25519 => {
        signature::Ed25519KeyPair::generate_pkcs8(rng.get())
      }
      SignatureScheme::EcdsaP256Sha256 => {
        signature::EcdsaKeyPair::generate_pkcs8(
          &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
          rng.get(),
        )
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
    let rng = ring_rng();
    let (kind, public_key, public_key_encoding) = match scheme {
      SignatureScheme::Ed25519 => {
        let key =
          signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let public = key.public_key().as_ref().to_vec();
        (
          RingSigningKeyKind::Ed25519(key),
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
        let key =
          signature::EcdsaKeyPair::from_pkcs8(algorithm, pkcs8_der, rng.get())
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let public = key.public_key().as_ref().to_vec();
        (
          RingSigningKeyKind::Ecdsa(key),
          public,
          PublicKeyEncoding::EcUncompressedPoint,
        )
      }
      SignatureScheme::RsaPkcs1Sha256 => {
        let key = signature::RsaKeyPair::from_pkcs8(pkcs8_der)
          .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let public = key.public().as_ref().to_vec();
        (
          RingSigningKeyKind::Rsa(key),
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
      kind: ErasedOnDrop::new(kind),
      public_key,
      public_key_encoding,
      pkcs8_der: SecretVec::new(pkcs8_der.to_vec()),
    }))
  }
}

impl SigningKey for RingSigningKey {
  fn supports(&self, scheme: SignatureScheme) -> bool {
    // An RSA key with the rsaEncryption OID signs PKCS#1 v1.5 and RSASSA-PSS alike
    // (RFC 8446 section 4.2.3, the rsa_pss_rsae schemes).
    self.scheme == scheme
      || (matches!(self.kind.get(), RingSigningKeyKind::Rsa(_))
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
    match self.kind.get() {
      RingSigningKeyKind::Ed25519(key) => {
        Ok(key.sign(message).as_ref().to_vec())
      }
      RingSigningKeyKind::Ecdsa(key) => key
        .sign(ring_rng().get(), message)
        .map(|signature| signature.as_ref().to_vec())
        .map_err(|_| {
          CryptoError::Provider("signature generation failed".into())
        }),
      RingSigningKeyKind::Rsa(key) => {
        let encoding: &'static dyn signature::RsaEncoding = match scheme {
          SignatureScheme::RsaPssSha256 => &signature::RSA_PSS_SHA256,
          SignatureScheme::RsaPssSha384 => &signature::RSA_PSS_SHA384,
          SignatureScheme::RsaPssSha512 => &signature::RSA_PSS_SHA512,
          _ => &signature::RSA_PKCS1_SHA256,
        };
        let mut signature = vec![0; key.public().modulus_len()];
        key
          .sign(encoding, ring_rng().get(), message, &mut signature)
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

/// Test support: the ring provider's key exchange with its private key drawn from `seed`
/// (exactly the seed length of the curve; for X25519MLKEM768 the 64-byte ML-KEM seed
/// `d || z` followed by the 32-byte X25519 seed; for SecP384r1MLKEM1024 the 48-byte P-384
/// scalar followed by the 64-byte ML-KEM seed `d || z`), so that a test knows the private key.
/// Not part of the supported API.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn ring_key_exchange_with_seed(
  algorithm: KeyExchangeAlgorithm,
  seed: &[u8],
) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
  if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
    if seed.len() != ML_KEM_768_SEED_LEN + X25519_LEN {
      return Err(CryptoError::InvalidPrivateKey);
    }
    let (ml_kem, x25519) = seed.split_at(ML_KEM_768_SEED_LEN);
    return RingHybridKeyExchange::start_with(&fixed_sequence(&[
      ml_kem, x25519,
    ]));
  }
  if algorithm == KeyExchangeAlgorithm::SecP384r1MlKem1024 {
    if seed.len() != P384_SEED_LEN + ML_KEM_768_SEED_LEN {
      return Err(CryptoError::InvalidPrivateKey);
    }
    let (p384, ml_kem) = seed.split_at(P384_SEED_LEN);
    return RingP384MlKem1024KeyExchange::start_with(&fixed_sequence(&[
      p384, ml_kem,
    ]));
  }
  RingKeyExchange::start_with(algorithm, &fixed_slice(seed))
}

/// Test support: the ring provider's answer to a key exchange with its randomness drawn from
/// `seed` (the seed length of the curve; for X25519MLKEM768 the 32 bytes `m` of the
/// encapsulation followed by the 32-byte X25519 seed; for SecP384r1MLKEM1024 the 48-byte P-384
/// scalar followed by the 32 bytes `m`), so that a test knows the share and the secret it will
/// give (a known-answer test). Not part of the supported API.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn ring_key_exchange_respond_with_seed(
  algorithm: KeyExchangeAlgorithm,
  peer_share: &[u8],
  seed: &[u8],
) -> Result<(Vec<u8>, SecretVec), CryptoError> {
  if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
    if seed.len() != ML_KEM_768_ENCAPSULATION_RANDOMNESS_LEN + X25519_LEN {
      return Err(CryptoError::InvalidPrivateKey);
    }
    let (m, x25519) = seed.split_at(ML_KEM_768_ENCAPSULATION_RANDOMNESS_LEN);
    return RingHybridKeyExchange::respond_with(
      peer_share,
      &fixed_sequence(&[m, x25519]),
    );
  }
  if algorithm == KeyExchangeAlgorithm::SecP384r1MlKem1024 {
    if seed.len() != P384_SEED_LEN + ML_KEM_768_ENCAPSULATION_RANDOMNESS_LEN {
      return Err(CryptoError::InvalidPrivateKey);
    }
    let (p384, m) = seed.split_at(P384_SEED_LEN);
    return RingP384MlKem1024KeyExchange::respond_with(
      peer_share,
      &fixed_sequence(&[p384, m]),
    );
  }
  let exchange = RingKeyExchange::start_with(algorithm, &fixed_slice(seed))?;
  let share = exchange.public_key().to_vec();
  let secret = exchange.complete(peer_share)?;
  Ok((share, secret))
}

/// A random source that answers every request with `bytes` (ring's test helper; a request of
/// another length panics).
#[cfg(feature = "test-support")]
#[allow(deprecated)]
fn fixed_slice(bytes: &[u8]) -> ring::test::rand::FixedSliceRandom<'_> {
  ring::test::rand::FixedSliceRandom { bytes }
}

/// A random source that answers successive requests with `slices`, each of exactly the
/// requested length, and checks on drop that every one was used (ring's test helper).
#[cfg(feature = "test-support")]
#[allow(deprecated)]
fn fixed_sequence<'a>(
  slices: &'a [&'a [u8]],
) -> ring::test::rand::FixedSliceSequenceRandom<'a> {
  ring::test::rand::FixedSliceSequenceRandom {
    bytes: slices,
    current: core::cell::UnsafeCell::new(0),
  }
}
