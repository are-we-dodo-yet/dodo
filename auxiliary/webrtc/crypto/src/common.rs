use std::mem::ManuallyDrop;
use std::sync::atomic::Ordering;
use std::sync::atomic::compiler_fence;

use aes::Aes128;
use aes::Aes192;
use aes::Aes256;
use ccm::Ccm;
use ccm::consts::U8;
use ccm::consts::U12;
use ccm::consts::U16;
use md5::Digest;
use md5::Md5;
use rc::BlockDec;
use rc::BlockEnc;
use rc::CcmInPlace;
use rc::CtrBlock;
use rc::KeyInit;
use sha1::Sha1;

use crate::AeadAlgorithm;
use crate::AeadCipher;
use crate::BlockCipherAlgorithm;
use crate::CbcAlgorithm;
use crate::CbcCipher;
use crate::CryptoError;
use crate::StreamCipher;
use crate::StreamCipherAlgorithm;

const AES_BLOCK_LEN: usize = 16;
const CCM_NONCE_LEN: usize = 12;

type Aes128Ccm = Ccm<Aes128, U16, U12>;
type Aes128Ccm8 = Ccm<Aes128, U8, U12>;

/// RustCrypto's AES generation in use, behind one interface: `aes` 0.9 / `ctr` 0.10 / `ccm` 0.6
/// (`cipher` 0.5, `hybrid-array`) on AArch64, where its ARMv8 backend needs no configuration;
/// `aes` 0.8 / `ctr` 0.9 / `ccm` 0.5 (`cipher` 0.4, `generic-array`) everywhere else (why:
/// rtci-crypto's Cargo.toml). The rest of this file names only what is here: the array type of
/// a slice, the block traits, key set-up, and counter mode over a borrowed cipher.
#[cfg(not(target_arch = "aarch64"))]
mod rc {
  use aes::cipher::BlockCipher;
  pub(super) use aes::cipher::BlockDecrypt as BlockDec;
  pub(super) use aes::cipher::BlockEncrypt as BlockEnc;
  use aes::cipher::BlockSizeUser;
  use aes::cipher::InnerIvInit;
  pub(super) use aes::cipher::KeyInit;
  use aes::cipher::StreamCipher;
  use aes::cipher::StreamCipherCoreWrapper;
  use aes::cipher::consts::U16;
  use aes::cipher::generic_array::ArrayLength;
  use aes::cipher::generic_array::GenericArray;
  pub(super) use ccm::aead::AeadInPlace as CcmInPlace;

  /// `s` as the array type of `N` bytes (`s` has that length: checked by the caller).
  pub(super) fn arr<N: ArrayLength<u8>>(s: &[u8]) -> &GenericArray<u8, N> {
    GenericArray::from_slice(s)
  }

  pub(super) fn arr_mut<N: ArrayLength<u8>>(
    s: &mut [u8],
  ) -> &mut GenericArray<u8, N> {
    GenericArray::from_mut_slice(s)
  }

  /// AES counter mode with a big-endian 128-bit counter over a cipher used by reference.
  pub(super) trait CtrBlock: Send {
    fn ctr_apply(&self, iv: &[u8], data: &mut [u8]);
  }

  impl<C: Send> CtrBlock for C
  where
    for<'a> &'a C: BlockEnc + BlockCipher + BlockSizeUser<BlockSize = U16>,
  {
    fn ctr_apply(&self, iv: &[u8], data: &mut [u8]) {
      let mut stream = StreamCipherCoreWrapper::from_core(ctr::CtrCore::<
        &C,
        ctr::flavors::Ctr128BE,
      >::inner_iv_init(
        self, arr(iv)
      ));
      stream.apply_keystream(data);
    }
  }
}

#[cfg(target_arch = "aarch64")]
mod rc {
  pub(super) use aes::cipher::BlockCipherDecrypt as BlockDec;
  pub(super) use aes::cipher::BlockCipherEncrypt as BlockEnc;
  use aes::cipher::BlockSizeUser;
  use aes::cipher::InnerIvInit;
  pub(super) use aes::cipher::KeyInit;
  use aes::cipher::StreamCipher;
  use aes::cipher::StreamCipherCoreWrapper;
  use aes::cipher::array::Array;
  use aes::cipher::array::ArraySize;
  use aes::cipher::consts::U16;
  use ccm::aead::AeadInOut;
  use ccm::aead::Nonce;
  use ccm::aead::Tag;

  /// `s` as the array type of `N` bytes (`s` has that length: checked by the caller).
  pub(super) fn arr<N: ArraySize>(s: &[u8]) -> &Array<u8, N> {
    <&Array<u8, N>>::try_from(s).expect("a slice of the array's length")
  }

  pub(super) fn arr_mut<N: ArraySize>(s: &mut [u8]) -> &mut Array<u8, N> {
    <&mut Array<u8, N>>::try_from(s).expect("a slice of the array's length")
  }

  /// AES counter mode with a big-endian 128-bit counter over a cipher used by reference.
  pub(super) trait CtrBlock: Send {
    fn ctr_apply(&self, iv: &[u8], data: &mut [u8]);
  }

  impl<C: Send + Sync + BlockEnc + BlockSizeUser<BlockSize = U16>> CtrBlock
    for C
  {
    fn ctr_apply(&self, iv: &[u8], data: &mut [u8]) {
      let mut stream = StreamCipherCoreWrapper::from_core(ctr::CtrCore::<
        &C,
        ctr::flavors::Ctr128BE,
      >::inner_iv_init(
        self, arr(iv)
      ));
      stream.apply_keystream(data);
    }
  }

  /// AES-CCM in place with a detached tag: `aead` 0.6's in-out form, under the names the
  /// `aead` 0.5 trait has (its in-place trait is deprecated in 0.6).
  pub(super) trait CcmInPlace: AeadInOut {
    fn encrypt_in_place_detached(
      &self,
      nonce: &Nonce<Self>,
      aad: &[u8],
      buffer: &mut [u8],
    ) -> ccm::aead::Result<Tag<Self>> {
      self.encrypt_inout_detached(nonce, aad, buffer.into())
    }

    fn decrypt_in_place_detached(
      &self,
      nonce: &Nonce<Self>,
      aad: &[u8],
      buffer: &mut [u8],
      tag: &Tag<Self>,
    ) -> ccm::aead::Result<()> {
      self.decrypt_inout_detached(nonce, aad, buffer.into(), tag)
    }
  }

  impl<T: AeadInOut> CcmInPlace for T {}
}

/// Fills `output` from the thread-local CSPRNG shared by the built-in providers.
///
/// This is a ChaCha-based generator seeded from the operating system and periodically reseeded,
/// not a per-call OS read. `ring::rand::SystemRandom` and `aws_lc_rs::rand::SystemRandom` reach
/// the OS on every call — measured at ~829 ns and ~2196 ns for an 8-byte fill, against ~8 ns
/// here. DTLS 1.2 draws a CBC record IV *per record*. Its AES-GCM explicit nonce is not drawn:
/// it is the record's epoch and sequence number (`record_explicit_nonce` in
/// `rtci-dtls/src/crypto/mod.rs`). When this generator was introduced the GCM nonce was still
/// drawn per record too, and per-call OS reads showed up as a 3-8x regression on DTLS
/// encryption; see `rtci-dtls/benches/README.md`.
///
/// This restores what the pre-provider code did (`rand::rng()`), and matches how BoringSSL and
/// OpenSSL buffer internally. A deployment that requires every byte of entropy to come from a
/// validated module supplies its own [`RTCRandom`](crate::RTCRandom) implementation; that is what
/// the trait is for.
///
/// While a deterministic source is active on the thread (feature `deterministic`,
/// `shared::random::Deterministic`) the bytes come from that source instead.
pub(crate) fn fill_random(output: &mut [u8]) -> Result<(), CryptoError> {
  #[cfg(feature = "deterministic")]
  if shared::random::is_deterministic() {
    shared::random::fill(output);
    return Ok(());
  }
  rand::fill(output);
  Ok(())
}

pub(crate) fn md5(data: &[u8]) -> Vec<u8> {
  Md5::digest(data).to_vec()
}

/// SHA-224 for the ring provider, which has none of its own.
#[cfg(feature = "crypto-ring")]
pub(crate) fn sha224(data: &[u8]) -> Vec<u8> {
  sha2::Sha224::digest(data).to_vec()
}

/// One AES block under `key`: the SRTP key derivation (RFC 3711 section 4.3.3, RFC 6188 section
/// 3), whose key is the master key. Without AES hardware `aes` runs its portable fixsliced code,
/// whose key schedule computation leaves copies of the schedule in its stack frames (the
/// object itself is erased on drop by the `zeroize` feature; its temporaries are not). Left
/// there, the next object built over those frames carries them into the heap in its unused
/// bytes: the portable pass of `rtci-srtp/tests/key_residue.rs` found the master key's
/// fixsliced schedule inside a live ring AES-GCM key object (run 46330510022, Nehalem and
/// qemu64). So on that path the call runs in a frame of its own and its measured depth is
/// overwritten afterwards, in every build and whatever [`crate::set_record_stack_erasure`] says:
/// it is master key material, not a record path (RFC 7714 section 13.1, RFC 3711 section 9).
pub(crate) fn block_encrypt(
  algorithm: BlockCipherAlgorithm,
  key: &[u8],
  block: &mut [u8],
) -> Result<(), CryptoError> {
  if crate::secret::rustcrypto_aes_hardware() {
    return block_encrypt_work(algorithm, key, block);
  }
  #[inline(never)]
  fn own_frame(
    algorithm: BlockCipherAlgorithm,
    key: &[u8],
    block: &mut [u8],
  ) -> Result<(), CryptoError> {
    block_encrypt_work(algorithm, key, block)
  }
  let result = own_frame(algorithm, key, block);
  crate::secret::scrub_stack_bytes::<
    { crate::secret::record_depth::RUSTCRYPTO_AES_KEY_SETUP },
  >();
  result
}

/// [`block_encrypt`] without the overwrite: what the depth probe and the erasure test measure.
#[inline(always)]
pub(crate) fn block_encrypt_work(
  algorithm: BlockCipherAlgorithm,
  key: &[u8],
  block: &mut [u8],
) -> Result<(), CryptoError> {
  check_len(AES_BLOCK_LEN, block.len(), LengthKind::Output)?;
  match algorithm {
    BlockCipherAlgorithm::Aes128 => {
      check_key_len(16, key.len())?;
      Aes128::new_from_slice(key)
        .map_err(|_| invalid_key(16, key.len()))?
        .encrypt_block(rc::arr_mut(block));
    }
    BlockCipherAlgorithm::Aes256 => {
      check_key_len(32, key.len())?;
      Aes256::new_from_slice(key)
        .map_err(|_| invalid_key(32, key.len()))?
        .encrypt_block(rc::arr_mut(block));
    }
    BlockCipherAlgorithm::Aes192 => {
      check_key_len(24, key.len())?;
      Aes192::new_from_slice(key)
        .map_err(|_| invalid_key(24, key.len()))?
        .encrypt_block(rc::arr_mut(block));
    }
  }
  Ok(())
}

pub(crate) fn new_stream_cipher(
  algorithm: StreamCipherAlgorithm,
  key: &[u8],
) -> Result<Box<dyn StreamCipher>, CryptoError> {
  match algorithm {
    StreamCipherAlgorithm::Aes128Ctr => check_key_len(16, key.len())?,
    StreamCipherAlgorithm::Aes256Ctr => check_key_len(32, key.len())?,
    StreamCipherAlgorithm::Aes192Ctr => check_key_len(24, key.len())?,
  }
  // The cipher object is built on the stack and moved into its box, bytes it never
  // initialised included (see `AesCtr`): those must not be what an earlier call left there.
  crate::scrub_stack();
  Ok(expanded_stream_cipher(algorithm, key))
}

/// Expands `key` (of the algorithm's length) and boxes the cipher. A frame of its own, so that
/// it and everything it calls lie in the stack [`new_stream_cipher`] has just overwritten.
#[inline(never)]
fn expanded_stream_cipher(
  algorithm: StreamCipherAlgorithm,
  key: &[u8],
) -> Box<dyn StreamCipher> {
  match algorithm {
    StreamCipherAlgorithm::Aes128Ctr => {
      Box::new(AesCtr::new(Aes128::new(rc::arr(key))))
    }
    StreamCipherAlgorithm::Aes256Ctr => {
      Box::new(AesCtr::new(Aes256::new(rc::arr(key))))
    }
    StreamCipherAlgorithm::Aes192Ctr => {
      Box::new(AesCtr::new(Aes192::new(rc::arr(key))))
    }
  }
}

pub(crate) fn new_cbc(
  algorithm: CbcAlgorithm,
  key: &[u8],
) -> Result<Box<dyn CbcCipher>, CryptoError> {
  match algorithm {
    CbcAlgorithm::Aes256Cbc => Ok(Box::new(AesCbc {
      key: ExpandedAesKey::new_256(key)?,
    })),
  }
}

pub(crate) fn new_ccm(
  algorithm: AeadAlgorithm,
  key: &[u8],
) -> Result<Box<dyn AeadCipher>, CryptoError> {
  check_key_len(16, key.len())?;
  let cipher = match algorithm {
    AeadAlgorithm::Aes128Ccm => CommonCcm::Full(
      Aes128Ccm::new_from_slice(key).map_err(|_| invalid_key(16, key.len()))?,
    ),
    AeadAlgorithm::Aes128Ccm8 => CommonCcm::Short(
      Aes128Ccm8::new_from_slice(key)
        .map_err(|_| invalid_key(16, key.len()))?,
    ),
    _ => {
      return Err(CryptoError::UnsupportedAlgorithm(
        crate::CryptoAlgorithm::Aead(algorithm),
      ));
    }
  };
  Ok(Box::new(cipher))
}

// Stores an expanded key inside an already boxed cipher object, avoiding another allocation in
// every constructed state object. Only AES-256 is needed: `CbcAlgorithm` has a single variant,
// and CTR now goes through the `ctr` crate.
#[allow(clippy::large_enum_variant)]
enum ExpandedAesKey {
  Aes256(Aes256),
}

impl ExpandedAesKey {
  fn new_256(key: &[u8]) -> Result<Self, CryptoError> {
    check_key_len(32, key.len())?;
    Ok(Self::Aes256(
      Aes256::new_from_slice(key).map_err(|_| invalid_key(32, key.len()))?,
    ))
  }

  fn encrypt(&self, block: &mut [u8; AES_BLOCK_LEN]) {
    match self {
      Self::Aes256(cipher) => cipher.encrypt_block(rc::arr_mut(block)),
    }
  }

  fn decrypt(&self, block: &mut [u8; AES_BLOCK_LEN]) {
    match self {
      Self::Aes256(cipher) => cipher.decrypt_block(rc::arr_mut(block)),
    }
  }
}

/// One record's work with RustCrypto's AES (AES-CTR, AES-CBC, AES-CCM). In an unoptimised build
/// it runs in a frame of its own and the stack below the caller is overwritten afterwards
/// ([`crate::secret::scrub_record_stack`]: the unoptimised AES-NI code leaves round keys in
/// stack temporaries); in an optimised build it is `work()`, inlined, on a CPU with AES hardware,
/// and followed by an overwrite of its measured depth on one without (`aes`'s portable code).
#[inline(always)]
fn record_work<R>(work: impl FnOnce() -> R) -> R {
  #[cfg(debug_assertions)]
  {
    #[inline(never)]
    fn own_frame<R>(work: impl FnOnce() -> R) -> R {
      work()
    }
    let value = own_frame(work);
    crate::secret::scrub_record_stack();
    value
  }
  #[cfg(not(debug_assertions))]
  {
    // Without AES hardware `aes` runs its portable fixsliced code, which leaves schedule
    // copies in its stack frames: overwritten after the call (`record_depth`).
    if crate::secret::rustcrypto_aes_hardware() {
      work()
    } else {
      crate::secret::erased_record_call::<
        { crate::secret::record_depth::RUSTCRYPTO_AES_PORTABLE },
        _,
      >(work)
    }
  }
}

/// One AES-CCM record: [`record_work`], and with [`crate::set_record_stack_erasure`] on (the
/// default) followed by an overwrite of its measured depth (`record_depth::CCM`) in an
/// optimised build too. With rustc 1.89 an
/// optimised AES-CCM record path left one to three round keys of a DTLS 1.3 AES-CCM record key
/// in dead stack frames, none with 1.99.1 or 1.100 (`rtci-dtls/tests/key_residue.rs`): what a
/// compiler keeps in registers is its choice, so the overwrite does not depend on it.
#[inline(always)]
fn ccm_record_work<R>(work: impl FnOnce() -> R) -> R {
  if crate::record_stack_erasure() {
    crate::secret::erased_record_call::<{ crate::secret::record_depth::CCM }, _>(
      work,
    )
  } else {
    record_work(work)
  }
}

/// AES counter mode over a key schedule expanded once.
///
/// Delegates to the `ctr` crate rather than driving `encrypt_block` once per 16-byte block, which
/// defeats the batching that lets AES-NI / ARMv8 crypto instructions pipeline. Measured ~9-10%
/// faster on a 1200-byte SRTP payload. See `rtci-srtp/benches/README.md`.
///
/// The schedule lives here, in the boxed cipher object, and a call runs `ctr` over a
/// reference to it: nothing key-dependent but the keystream is built per call. Until 0.2 the
/// object kept the key and each call expanded it into a cipher on its stack: both AES
/// schedules of the session key were then left in a dead stack frame by every packet (RFC
/// 7714 section 13.1; found by `rtci-srtp/tests/key_residue.rs`).
///
/// Erasure. `aes` zeroizes the schedule it used when the cipher is dropped, but its cipher
/// types are unions of a hardware and a (larger) portable schedule, and the bytes of the
/// variant not in use are never written by it: they are whatever the stack held where the
/// value was built, carried into the box by the move. So this type drops the cipher in place
/// and then overwrites every byte of it, used or not, and [`new_stream_cipher`] builds it over
/// stack it has just overwritten.
struct AesCtr<C> {
  cipher: ManuallyDrop<C>,
}

impl<C> AesCtr<C> {
  fn new(cipher: C) -> Self {
    Self {
      cipher: ManuallyDrop::new(cipher),
    }
  }
}

impl<C> Drop for AesCtr<C> {
  fn drop(&mut self) {
    // SAFETY: the cipher is dropped once, here, and never used again (`ManuallyDrop` keeps
    // the drop glue from touching it afterwards). Its bytes are then overwritten through a
    // raw byte pointer: after the drop in place the field holds no value, only memory this
    // value owns, so the writes do not depend on the cipher's layout.
    unsafe {
      ManuallyDrop::drop(&mut self.cipher);
      let bytes = (&raw mut self.cipher).cast::<u8>();
      for offset in 0..size_of::<C>() {
        std::ptr::write_volatile(bytes.add(offset), 0);
      }
    }
    compiler_fence(Ordering::SeqCst);
  }
}

impl<C: CtrBlock> StreamCipher for AesCtr<C> {
  fn apply_keystream(
    &mut self,
    iv: &[u8],
    data: &mut [u8],
  ) -> Result<(), CryptoError> {
    record_work(|| {
      check_nonce_len(AES_BLOCK_LEN, iv.len())?;
      // SRTP counter mode (RFC 3711 section 4.1.1) is AES-CTR with a big-endian 128-bit
      // counter.
      self.cipher.ctr_apply(iv, data);
      Ok(())
    })
  }
}

struct AesCbc {
  key: ExpandedAesKey,
}

impl CbcCipher for AesCbc {
  fn block_len(&self) -> usize {
    AES_BLOCK_LEN
  }

  fn encrypt_blocks(
    &mut self,
    iv: &[u8],
    blocks: &mut [u8],
  ) -> Result<(), CryptoError> {
    record_work(|| {
      check_nonce_len(AES_BLOCK_LEN, iv.len())?;
      check_blocks(blocks)?;
      let mut previous: [u8; AES_BLOCK_LEN] = iv
        .try_into()
        .map_err(|_| invalid_nonce(AES_BLOCK_LEN, iv.len()))?;

      // `check_blocks` has already rejected a length that is not a whole number of blocks,
      // so the remainder this returns is empty and the array chunks are the whole input.
      for block in blocks.as_chunks_mut::<AES_BLOCK_LEN>().0 {
        for (byte, prior) in block.iter_mut().zip(previous) {
          *byte ^= prior;
        }
        self.key.encrypt(block);
        previous = *block;
      }
      Ok(())
    })
  }

  fn decrypt_blocks(
    &mut self,
    iv: &[u8],
    blocks: &mut [u8],
  ) -> Result<(), CryptoError> {
    record_work(|| {
      check_nonce_len(AES_BLOCK_LEN, iv.len())?;
      check_blocks(blocks)?;
      let mut previous: [u8; AES_BLOCK_LEN] = iv
        .try_into()
        .map_err(|_| invalid_nonce(AES_BLOCK_LEN, iv.len()))?;

      for block in blocks.as_chunks_mut::<AES_BLOCK_LEN>().0 {
        // The ciphertext masks the *next* block, so it has to be kept before decryption
        // overwrites it in place.
        let ciphertext = *block;
        self.key.decrypt(block);
        for (byte, prior) in block.iter_mut().zip(previous) {
          *byte ^= prior;
        }
        previous = ciphertext;
      }
      Ok(())
    })
  }
}

enum CommonCcm {
  Full(Aes128Ccm),
  Short(Aes128Ccm8),
}

impl AeadCipher for CommonCcm {
  fn tag_len(&self) -> usize {
    match self {
      Self::Full(_) => 16,
      Self::Short(_) => 8,
    }
  }

  fn seal_in_place(
    &mut self,
    nonce: &[u8],
    aad: &[u8],
    plaintext_and_ciphertext: &mut [u8],
    tag_out: &mut [u8],
  ) -> Result<(), CryptoError> {
    ccm_record_work(|| {
      check_nonce_len(CCM_NONCE_LEN, nonce.len())?;
      check_tag_len(self.tag_len(), tag_out.len())?;
      match self {
        Self::Full(cipher) => {
          let tag = cipher
            .encrypt_in_place_detached(
              rc::arr(nonce),
              aad,
              plaintext_and_ciphertext,
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
          tag_out.copy_from_slice(&tag);
        }
        Self::Short(cipher) => {
          let tag = cipher
            .encrypt_in_place_detached(
              rc::arr(nonce),
              aad,
              plaintext_and_ciphertext,
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
          tag_out.copy_from_slice(&tag);
        }
      }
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
    ccm_record_work(|| {
      check_nonce_len(CCM_NONCE_LEN, nonce.len())?;
      check_tag_len(self.tag_len(), tag.len())?;
      match self {
        Self::Full(cipher) => cipher
          .decrypt_in_place_detached(
            rc::arr(nonce),
            aad,
            ciphertext_and_plaintext,
            rc::arr(tag),
          )
          .map_err(|_| CryptoError::AuthenticationFailed),
        Self::Short(cipher) => cipher
          .decrypt_in_place_detached(
            rc::arr(nonce),
            aad,
            ciphertext_and_plaintext,
            rc::arr(tag),
          )
          .map_err(|_| CryptoError::AuthenticationFailed),
      }
    })
  }
}

/// HMAC-SHA1 (RFC 2104) over RustCrypto's SHA-1 compression function (`sha1::block_api::compress`),
/// keyed once: the ring provider's HMAC-SHA1 always, the AWS-LC provider's where `sha1` uses SHA
/// instructions and AWS-LC is not in FIPS mode (`providers::aws_lc_rs`, `new_hmac`).
///
/// `ring` exposes SHA-1 only as `HMAC_SHA1_FOR_LEGACY_USE_ONLY` and does not use the SHA
/// instructions for it, measuring 4469 ns against RustCrypto's 1373 ns over a 1212-byte SRTP
/// packet: 3.3x, and the whole of the SRTP AES-CM/HMAC regression. The built-in providers are
/// already composite (AES-CTR, CCM, CBC and MD5 come from RustCrypto too), so HMAC-SHA1 is
/// composed the same way rather than making the slower backend the default. AWS-LC computes
/// each MAC on a copy of its keyed `HMAC_CTX` in its own stack frames, which leaves both padded
/// key states in dead frames after every packet unless the stack is overwritten after it
/// (`record_depth::AWS_LC_HMAC`, 8 KiB); this type leaves nothing there on SHA hardware, so the
/// AWS-LC provider uses it there too.
///
/// The keyed state is the key in another form: the SHA-1 states after `key XOR ipad` and
/// `key XOR opad` compute any MAC under it (RFC 7714 section 13.1 for SRTP; the record MAC keys
/// of the DTLS CBC suite). Where it lives, and why the composition is this crate's:
///
/// * The two states live in this object, which `new_hmac` boxes, and are erased when it is
///   dropped (`Zeroize`, `ZeroizeOnDrop`).
/// * A MAC copies the inner state into a local, runs the compression function over it and the
///   message, then over a copy of the outer state; every local that held a state, a padded key
///   or a block is overwritten before `sign` returns (volatile writes, compiler fence). No
///   other copy is made. `hmac` 0.13's `HmacReset` (used until erase-2) made one more: its
///   `reset` builds the inner state in a stack temporary (`self.digest =
///   self.ipad_digest.clone()`) and moves it into the object, leaving the temporary unerased;
///   whether a later call happened to overwrite it depended on the layout, and with `aes` 0.9 on
///   AArch64 nothing did (the NULL profiles' SRTP / SRTCP and the DTLS CBC suite's HMAC inner
///   states, optimised builds, macOS arm64, run 46375229220).
/// * The compression function's own temporaries: on SHA hardware (SHA-NI, the AArch64 SHA
///   extension) an optimised build keeps the state in vector registers; without SHA
///   instructions `sha1` runs its portable code, which leaves the message schedule and state
///   copies in its frames, and in an unoptimised build every temporary has a stack slot: both
///   run each MAC under the record overwrite (`record_depth::RUSTCRYPTO_SHA1_PORTABLE`, 128 KiB
///   unoptimised), whichever provider made the object.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct RustCryptoHmacSha1 {
  inner: [u32; 5],
  outer: [u32; 5],
}

const SHA1_BLOCK: usize = 64;
const SHA1_INIT: [u32; 5] = [
  0x6745_2301,
  0xefcd_ab89,
  0x98ba_dcfe,
  0x1032_5476,
  0xc3d2_e1f0,
];

/// Overwrites `bytes` with zeros, with volatile writes and a compiler fence, so that the
/// optimiser cannot remove the writes as stores to a local about to die.
fn erase_bytes(bytes: &mut [u8]) {
  for byte in bytes.iter_mut() {
    // SAFETY: `byte` is a valid, aligned, exclusive reference.
    unsafe { std::ptr::write_volatile(byte, 0) };
  }
  compiler_fence(Ordering::SeqCst);
}

fn erase_words(words: &mut [u32; 5]) {
  for word in words.iter_mut() {
    // SAFETY: `word` is a valid, aligned, exclusive reference.
    unsafe { std::ptr::write_volatile(word, 0) };
  }
  compiler_fence(Ordering::SeqCst);
}

impl RustCryptoHmacSha1 {
  pub(crate) fn new(key: &[u8]) -> Self {
    // K0 (RFC 2104 section 2): the key, hashed first when longer than a block, zero-padded.
    let mut k0 = [0u8; SHA1_BLOCK];
    if key.len() > SHA1_BLOCK {
      let mut digest = <Sha1 as sha1::Digest>::digest(key);
      k0[..digest.len()].copy_from_slice(&digest);
      erase_bytes(&mut digest);
    } else {
      k0[..key.len()].copy_from_slice(key);
    }
    let mut pad = [0u8; SHA1_BLOCK];
    let mut keyed = Self {
      inner: SHA1_INIT,
      outer: SHA1_INIT,
    };
    for (p, k) in pad.iter_mut().zip(k0.iter()) {
      *p = *k ^ 0x36;
    }
    sha1::block_api::compress(&mut keyed.inner, std::slice::from_ref(&pad));
    for (p, k) in pad.iter_mut().zip(k0.iter()) {
      *p = *k ^ 0x5c;
    }
    sha1::block_api::compress(&mut keyed.outer, std::slice::from_ref(&pad));
    erase_bytes(&mut pad);
    erase_bytes(&mut k0);
    keyed
  }

  /// The MAC of the concatenation of `input` into `output` (20 bytes).
  fn mac(&self, input: &[&[u8]], output: &mut [u8]) {
    let mut state = self.inner;
    let mut block = [0u8; SHA1_BLOCK];
    let mut filled = 0usize;
    // The key block is already in `inner`.
    let mut total = SHA1_BLOCK as u64;
    for part in input {
      total += part.len() as u64;
      let mut rest: &[u8] = part;
      if filled > 0 {
        let take = rest.len().min(SHA1_BLOCK - filled);
        block[filled..filled + take].copy_from_slice(&rest[..take]);
        filled += take;
        rest = &rest[take..];
        if filled == SHA1_BLOCK {
          sha1::block_api::compress(&mut state, std::slice::from_ref(&block));
          filled = 0;
        }
      }
      let (whole, tail) = rest.as_chunks::<SHA1_BLOCK>();
      if !whole.is_empty() {
        sha1::block_api::compress(&mut state, whole);
      }
      block[..tail.len()].copy_from_slice(tail);
      filled += tail.len();
    }
    // SHA-1 padding (FIPS 180-4 section 5.1.1): 0x80, zeros, the length in bits.
    block[filled] = 0x80;
    block[filled + 1..].fill(0);
    if filled + 1 > SHA1_BLOCK - 8 {
      sha1::block_api::compress(&mut state, std::slice::from_ref(&block));
      block.fill(0);
    }
    block[SHA1_BLOCK - 8..].copy_from_slice(&(total * 8).to_be_bytes());
    sha1::block_api::compress(&mut state, std::slice::from_ref(&block));
    // The outer hash: the outer key block (in `outer`) and the 20-byte inner hash.
    let mut outer = self.outer;
    block.fill(0);
    for (chunk, word) in
      block[..20].as_chunks_mut::<4>().0.iter_mut().zip(state)
    {
      chunk.copy_from_slice(&word.to_be_bytes());
    }
    block[20] = 0x80;
    block[SHA1_BLOCK - 8..]
      .copy_from_slice(&(((SHA1_BLOCK + 20) as u64) * 8).to_be_bytes());
    sha1::block_api::compress(&mut outer, std::slice::from_ref(&block));
    for (chunk, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(outer) {
      chunk.copy_from_slice(&word.to_be_bytes());
    }
    erase_words(&mut state);
    erase_words(&mut outer);
    erase_bytes(&mut block);
  }
}

impl crate::Mac for RustCryptoHmacSha1 {
  fn output_len(&self) -> usize {
    20
  }

  fn sign(
    &mut self,
    input: &[&[u8]],
    output: &mut [u8],
  ) -> Result<(), CryptoError> {
    check_tag_len(20, output.len())?;
    let mut mac = || self.mac(input, output);
    // Without SHA instructions `sha1` runs its portable code, and in an unoptimised build
    // every temporary of the compression function has a stack slot: both leave copies of
    // the states in its frames, overwritten after the call (`record_depth`).
    if crate::secret::rustcrypto_sha1_hardware() && !cfg!(debug_assertions) {
      mac();
    } else {
      crate::secret::erased_record_call::<
        { crate::secret::record_depth::RUSTCRYPTO_SHA1_PORTABLE },
        _,
      >(mac);
    }
    Ok(())
  }

  fn verify(
    &mut self,
    input: &[&[u8]],
    expected: &[u8],
  ) -> Result<(), CryptoError> {
    check_tag_len(20, expected.len())?;
    let mut actual = [0u8; 20];
    self.sign(input, &mut actual)?;
    if crate::constant_time_eq(&actual, expected) {
      Ok(())
    } else {
      Err(CryptoError::AuthenticationFailed)
    }
  }
}

fn check_blocks(blocks: &[u8]) -> Result<(), CryptoError> {
  if blocks.is_empty() || !blocks.len().is_multiple_of(AES_BLOCK_LEN) {
    return Err(CryptoError::OutputTooSmall {
      required: blocks
        .len()
        .next_multiple_of(AES_BLOCK_LEN)
        .max(AES_BLOCK_LEN),
      actual: blocks.len(),
    });
  }
  Ok(())
}

enum LengthKind {
  Output,
}

fn check_len(
  expected: usize,
  actual: usize,
  kind: LengthKind,
) -> Result<(), CryptoError> {
  if expected == actual {
    return Ok(());
  }
  match kind {
    LengthKind::Output => Err(CryptoError::OutputTooSmall {
      required: expected,
      actual,
    }),
  }
}

pub(crate) fn check_key_len(
  expected: usize,
  actual: usize,
) -> Result<(), CryptoError> {
  if expected == actual {
    Ok(())
  } else {
    Err(invalid_key(expected, actual))
  }
}

pub(crate) fn check_nonce_len(
  expected: usize,
  actual: usize,
) -> Result<(), CryptoError> {
  if expected == actual {
    Ok(())
  } else {
    Err(invalid_nonce(expected, actual))
  }
}

pub(crate) fn check_tag_len(
  expected: usize,
  actual: usize,
) -> Result<(), CryptoError> {
  if expected == actual {
    Ok(())
  } else {
    Err(CryptoError::InvalidTagLength { expected, actual })
  }
}

fn invalid_key(expected: usize, actual: usize) -> CryptoError {
  CryptoError::InvalidKeyLength { expected, actual }
}

fn invalid_nonce(expected: usize, actual: usize) -> CryptoError {
  CryptoError::InvalidNonceLength { expected, actual }
}
