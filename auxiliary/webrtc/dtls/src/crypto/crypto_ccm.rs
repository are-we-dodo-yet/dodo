// AES-CCM (Counter with CBC-MAC)
// Alternative to GCM mode.
// Available in OpenSSL as of TLS 1.3 (2018), but disabled by default.
// Two AES computations per block, thus expected to be somewhat slower than AES-GCM.
// RFC 6655 year 2012 https://tools.ietf.org/html/rfc6655
// Much lower adoption, probably because it came after GCM and offer no significant benefit.

// https://github.com/RustCrypto/AEADs
// https://docs.rs/ccm/0.3.0/ccm/ Or https://crates.io/crates/aes-ccm?

use std::io::Cursor;
use std::sync::Arc;

use crypto::AeadAlgorithm;
use crypto::AeadCipher;
use crypto::RTCCryptoProvider;
use shared::error::*;

use super::*;
use crate::record_layer::record_layer_header::*;

const CRYPTO_CCM_NONCE_LENGTH: usize = 12;

#[derive(Clone)]
/// The authentication tag length a CCM suite uses.
pub enum CryptoCcmTagLen {
  /// An 8-byte tag, as the `_CCM_8` suites use.
  CryptoCcm8TagLength,
  /// The full 16-byte tag.
  CryptoCcmTagLength,
}

/// AES-CCM authenticated encryption for DTLS records, holding the per-direction keys.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CryptoCcm {
  #[zeroize(skip)]
  provider: Arc<dyn RTCCryptoProvider>,
  #[zeroize(skip)]
  local_ccm: Box<dyn AeadCipher>,
  #[zeroize(skip)]
  remote_ccm: Box<dyn AeadCipher>,
  /// The implicit nonce parts of the key block (RFC 6655 section 3): key material.
  local_write_iv: Vec<u8>,
  remote_write_iv: Vec<u8>,
}

impl CryptoCcm {
  /// Builds the cipher from the local and remote keys and salts.
  pub fn new(
    provider: Arc<dyn RTCCryptoProvider>,
    tag_len: &CryptoCcmTagLen,
    local_key: &[u8],
    local_write_iv: &[u8],
    remote_key: &[u8],
    remote_write_iv: &[u8],
  ) -> Result<Self> {
    let algorithm = match tag_len {
      CryptoCcmTagLen::CryptoCcmTagLength => AeadAlgorithm::Aes128Ccm,
      CryptoCcmTagLen::CryptoCcm8TagLength => AeadAlgorithm::Aes128Ccm8,
    };
    // Each key schedule is built on the stack before it is boxed: see `scrub_stack`.
    crypto::scrub_stack();
    let local_ccm = provider
      .crypto()
      .new_aead(algorithm, local_key)
      .map_err(crypto_error)?;
    // Each key schedule is built on the stack before it is boxed: see `scrub_stack`.
    crypto::scrub_stack();
    let remote_ccm = provider
      .crypto()
      .new_aead(algorithm, remote_key)
      .map_err(crypto_error)?;
    crypto::scrub_stack();
    Ok(CryptoCcm {
      provider,
      local_ccm,
      local_write_iv: local_write_iv.to_vec(),
      remote_ccm,
      remote_write_iv: remote_write_iv.to_vec(),
    })
  }

  /// Protects one record, returning header plus ciphertext.
  ///
  /// # Errors
  ///
  /// Fails if the cipher rejects the input.
  pub fn encrypt(
    &mut self,
    pkt_rlh: &RecordLayerHeader,
    raw: &[u8],
  ) -> Result<Vec<u8>> {
    self.encrypt_with(pkt_rlh, raw, None)
  }

  /// [`Self::encrypt`], for a `tls12_cid` record when `cid` is given (RFC 9146): the
  /// additional data then covers the connection id, which is not in `raw`.
  pub(crate) fn encrypt_with(
    &mut self,
    pkt_rlh: &RecordLayerHeader,
    raw: &[u8],
    cid: Option<&[u8]>,
  ) -> Result<Vec<u8>> {
    let payload = &raw[RECORD_LAYER_HEADER_SIZE..];
    let raw = &raw[..RECORD_LAYER_HEADER_SIZE];

    // The implicit salt, then the record's epoch and sequence number as the explicit
    // nonce: unique per record under this key, unlike a random value.
    let mut nonce = [0u8; CRYPTO_CCM_NONCE_LENGTH];
    nonce[..4].copy_from_slice(&self.local_write_iv[..4]);
    nonce[4..].copy_from_slice(&record_explicit_nonce(pkt_rlh));

    let additional_data = record_additional_data(pkt_rlh, payload.len(), cid);

    let mut buffer = payload.to_vec();
    let mut tag = vec![0; self.local_ccm.tag_len()];
    self
      .local_ccm
      .seal_in_place(&nonce, &additional_data, &mut buffer, &mut tag)
      .map_err(crypto_error)?;

    let mut r = Vec::with_capacity(raw.len() + 8 + buffer.len() + tag.len());

    r.extend_from_slice(raw);
    r.extend_from_slice(&nonce[4..]);
    r.extend_from_slice(&buffer);
    r.extend_from_slice(&tag);

    // Update recordLayer size to include explicit nonce
    let r_len = (r.len() - RECORD_LAYER_HEADER_SIZE) as u16;
    r[RECORD_LAYER_HEADER_SIZE - 2..RECORD_LAYER_HEADER_SIZE]
      .copy_from_slice(&r_len.to_be_bytes());

    Ok(r)
  }

  /// Unprotects one record.
  ///
  /// # Errors
  ///
  /// Fails if authentication fails or the record is too short.
  pub fn decrypt(&mut self, r: &[u8]) -> Result<Vec<u8>> {
    self.decrypt_with(r, None)
  }

  /// [`Self::decrypt`], for a `tls12_cid` record when `cid` is given (RFC 9146); `r` is
  /// the record without its connection id.
  pub(crate) fn decrypt_with(
    &mut self,
    r: &[u8],
    cid: Option<&[u8]>,
  ) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(r);
    let h = RecordLayerHeader::unmarshal(&mut reader)?;
    // Every record handed here is opened and authenticated, whatever its content type. A
    // ChangeCipherSpec is sent under the current cipher state (RFC 5246 section 7.1): the
    // handshake's one is an epoch-0 record and never reaches a cipher, so one that claims
    // a protected epoch is protected like any other record of it, or is not the peer's.
    // Handing it back unopened let anyone spoofing the peer's address inject a record the
    // association took as authenticated (RFC 6347 sections 4.1.2.1 and 4.1.2.7).

    if r.len() <= (RECORD_LAYER_HEADER_SIZE + 8) {
      return Err(Error::ErrNotEnoughRoomForNonce);
    }

    let mut nonce = [0; CRYPTO_CCM_NONCE_LENGTH];
    nonce[..4].copy_from_slice(&self.remote_write_iv[..4]);
    nonce[4..].copy_from_slice(
      &r[RECORD_LAYER_HEADER_SIZE..RECORD_LAYER_HEADER_SIZE + 8],
    );

    let out = &r[RECORD_LAYER_HEADER_SIZE + 8..];

    let tag_len = self.remote_ccm.tag_len();
    if out.len() < tag_len {
      return Err(Error::ErrInvalidMac);
    }
    let tag_start = out.len() - tag_len;
    let additional_data = record_additional_data(&h, tag_start, cid);
    let mut buffer = out[..tag_start].to_vec();
    self
      .remote_ccm
      .open_in_place(&nonce, &additional_data, &mut buffer, &out[tag_start..])
      .map_err(authentication_error)?;

    let mut d = Vec::with_capacity(RECORD_LAYER_HEADER_SIZE + buffer.len());
    d.extend_from_slice(&r[..RECORD_LAYER_HEADER_SIZE]);
    d.extend_from_slice(&buffer);

    Ok(d)
  }
}
