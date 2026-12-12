use bytes::BytesMut;
use shared::error::Result;
use shared::marshal::Unmarshal;

use super::*;
use crate::key_derivation::SRTCP_INDEX_SIZE;

impl Context {
  /// Overhead added by SRTCP protection (ESRTCP index + auth tag + MKI).
  #[must_use]
  pub fn srtcp_protection_overhead(&self) -> usize {
    SRTCP_INDEX_SIZE
      + self.profile.rtcp_auth_tag_len()
      + self.profile.aead_auth_tag_len()
      + self.keys[self.sending_key].mki.len()
  }

  /// Decrypts an SRTCP packet in place in `buf`, truncating off the trailer on success.
  ///
  /// Preserves the backing allocation of `buf` (including shared slab slices) with zero
  /// heap allocation.
  ///
  /// # Errors
  ///
  /// Same as [`Self::decrypt_rtcp`].
  pub fn decrypt_rtcp_in_place(&mut self, buf: &mut BytesMut) -> Result<()> {
    let ssrc_hint = buf
      .get(4..8)
      .map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let tail = self.profile.rtcp_auth_tag_len() + self.mki_field_len();
    let index_hint = buf
      .len()
      .checked_sub(tail + SRTCP_INDEX_SIZE)
      .and_then(|at| buf.get(at..at + SRTCP_INDEX_SIZE))
      .map_or(0, |b| {
        u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff)
      });
    let result = self.unprotect_rtcp_in_place(buf);
    let (ssrc, index) = match &result {
      Err(Error::SrtcpSsrcDuplicated(ssrc, index)) => (*ssrc, *index as u64),
      _ => (ssrc_hint, index_hint),
    };
    self.note_unprotect_result(PacketKind::Rtcp, ssrc, index, result)
  }

  fn unprotect_rtcp_in_place(&mut self, buf: &mut BytesMut) -> Result<()> {
    let auth_tag_len = self.profile.rtcp_auth_tag_len();
    let mki_len = self.mki_field_len();
    let min_len = 8
      + SRTCP_INDEX_SIZE
      + mki_len
      + auth_tag_len
      + self.profile.aead_auth_tag_len();
    if buf.len() < min_len {
      return Err(Error::ErrTooShortRtcp);
    }

    let mut hdr_slice = &buf[..];
    rtcp::Header::unmarshal(&mut hdr_slice)?;

    let key = self.receiving_key(buf, auth_tag_len)?;
    self.check_key_lifetime(key, PacketKind::Rtcp)?;

    let index = self.keys[key].cipher.get_rtcp_index(buf, mki_len);
    let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

    if let Some(state) = self.srtcp_ssrc_states.get_mut(&ssrc) {
      if let Some(replay_detector) = &mut state.replay_detector
        && !replay_detector.check(index as u64)
      {
        return Err(Error::SrtcpSsrcDuplicated(ssrc, index));
      }
      self.keys[key]
        .cipher
        .decrypt_rtcp_in_place(buf, index, ssrc, mki_len)?;
      if let Some(replay_detector) = &mut state.replay_detector {
        replay_detector.accept();
      }
    } else {
      if self.srtcp_ssrc_states.len() >= MAX_SSRC_STATES {
        return Err(Error::SrtpTooManySsrcs(ssrc, MAX_SSRC_STATES));
      }
      self.keys[key]
        .cipher
        .decrypt_rtcp_in_place(buf, index, ssrc, mki_len)?;
      let state = self.get_srtcp_ssrc_state(ssrc)?;
      if let Some(replay_detector) = &mut state.replay_detector
        && replay_detector.check(index as u64)
      {
        replay_detector.accept();
      }
    }
    self.count_packet(key, PacketKind::Rtcp);
    Ok(())
  }

  /// Protects an RTCP packet in place in `buf`, appending the SRTCP trailer.
  ///
  /// When `buf` already has at least [`Self::srtcp_protection_overhead`] bytes of spare
  /// capacity (e.g. from a pre-sized slab), performs zero heap allocations.
  ///
  /// # Errors
  ///
  /// Same as [`Self::encrypt_rtcp`].
  pub fn encrypt_rtcp_in_place(&mut self, buf: &mut BytesMut) -> Result<()> {
    if buf.len() < 8 {
      return Err(Error::ErrTooShortRtcp);
    }

    let mut hdr_slice = &buf[..];
    rtcp::Header::unmarshal(&mut hdr_slice)?;

    let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

    let key = self.sending_key;
    self.check_key_lifetime(key, PacketKind::Rtcp)?;

    let ssrc_count = self.srtcp_ssrc_states.len();
    let new_srtcp_replay_detector = &self.new_srtcp_replay_detector;
    let state = match self.srtcp_ssrc_states.entry(ssrc) {
      std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
      std::collections::hash_map::Entry::Vacant(e) => {
        if ssrc_count >= MAX_SSRC_STATES {
          return Err(Error::SrtpTooManySsrcs(ssrc, MAX_SSRC_STATES));
        }
        e.insert(SrtcpSsrcState {
          ssrc,
          replay_detector: Some(new_srtcp_replay_detector()),
          ..Default::default()
        })
      }
    };
    let index = state.srtcp_index;
    let encrypt = self.srtcp_encryption;
    let master_key = &mut self.keys[key];
    master_key.cipher.encrypt_rtcp_in_place(
      buf,
      index,
      ssrc,
      encrypt,
      &master_key.mki,
    )?;

    state.srtcp_index = (index + 1) & MAX_SRTCP_INDEX;
    self.count_packet(key, PacketKind::Rtcp);
    Ok(())
  }

  /// DecryptRTCP decrypts a RTCP packet with an encrypted payload
  ///
  /// The packet is authenticated whatever its E flag says, and decrypted only when the flag
  /// is set (RFC 3711 section 3.4, RFC 7714 section 9.3).
  ///
  /// # Errors
  ///
  /// Fails if authentication fails, if the packet is a replay or too short, if it names a
  /// master key the context does not have, or with [`Error::ErrExceededMaxPackets`] once the
  /// master key reached its lifetime (RFC 3711 section 9.2).
  pub fn decrypt_rtcp(&mut self, encrypted: &[u8]) -> Result<BytesMut> {
    let result = self.unprotect_rtcp(encrypted);
    let (ssrc, index) = match &result {
      Err(Error::SrtcpSsrcDuplicated(ssrc, index)) => (*ssrc, *index as u64),
      _ => {
        // The SSRC and the SRTCP index (E flag cleared) as the packet gives them.
        let ssrc = encrypted
          .get(4..8)
          .map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        let tail = self.profile.rtcp_auth_tag_len() + self.mki_field_len();
        let index = encrypted
          .len()
          .checked_sub(tail + SRTCP_INDEX_SIZE)
          .and_then(|at| encrypted.get(at..at + SRTCP_INDEX_SIZE))
          .map_or(0, |b| {
            u64::from(
              u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff,
            )
          });
        (ssrc, index)
      }
    };
    self.note_unprotect_result(PacketKind::Rtcp, ssrc, index, result)
  }

  fn unprotect_rtcp(&mut self, encrypted: &[u8]) -> Result<BytesMut> {
    // A received SRTCP packet must be at least the minimum valid size for the
    // negotiated profile: the RTCP header through the SSRC (read at bytes
    // 4..8), the trailing SRTCP index, the MKI when the context uses one, and the
    // auth tag that `get_rtcp_index` and the cipher read from the end (the HMAC
    // tag for AES-CM, the AEAD tag for GCM). A shorter packet from the network
    // would otherwise index out of bounds and panic (a remotely triggerable DoS).
    // This is self-contained: it does not rely on the individual ciphers' own guards.
    let auth_tag_len = self.profile.rtcp_auth_tag_len();
    let mki_len = self.mki_field_len();
    let min_len = 8
      + SRTCP_INDEX_SIZE
      + mki_len
      + auth_tag_len
      + self.profile.aead_auth_tag_len();
    if encrypted.len() < min_len {
      return Err(Error::ErrTooShortRtcp);
    }

    let mut buf = encrypted;
    rtcp::Header::unmarshal(&mut buf)?;

    let key = self.receiving_key(encrypted, auth_tag_len)?;
    self.check_key_lifetime(key, PacketKind::Rtcp)?;

    let index = self.keys[key].cipher.get_rtcp_index(encrypted, mki_len);
    let ssrc = u32::from_be_bytes([
      encrypted[4],
      encrypted[5],
      encrypted[6],
      encrypted[7],
    ]);

    // Per-SSRC state is created only once a packet for that SSRC authenticates, so packets
    // under made-up SSRCs cannot grow the state map.
    let dst = if let Some(state) = self.srtcp_ssrc_states.get_mut(&ssrc) {
      if let Some(replay_detector) = &mut state.replay_detector
        && !replay_detector.check(index as u64)
      {
        return Err(Error::SrtcpSsrcDuplicated(ssrc, index));
      }
      let dst = self.keys[key]
        .cipher
        .decrypt_rtcp(encrypted, index, ssrc, mki_len)?;
      if let Some(replay_detector) = &mut state.replay_detector {
        replay_detector.accept();
      }
      dst
    } else {
      // Refuse a further SSRC before spending a decryption on it.
      if self.srtcp_ssrc_states.len() >= MAX_SSRC_STATES {
        return Err(Error::SrtpTooManySsrcs(ssrc, MAX_SSRC_STATES));
      }
      let dst = self.keys[key]
        .cipher
        .decrypt_rtcp(encrypted, index, ssrc, mki_len)?;
      let state = self.get_srtcp_ssrc_state(ssrc)?;
      if let Some(replay_detector) = &mut state.replay_detector
        && replay_detector.check(index as u64)
      {
        // A new SSRC's detector has not seen this index yet: check, then accept.
        replay_detector.accept();
      }
      dst
    };
    self.count_packet(key, PacketKind::Rtcp);

    Ok(dst)
  }

  /// EncryptRTCP marshals and encrypts an RTCP packet, writing to the dst buffer provided.
  /// If the dst buffer does not have the capacity to hold `len(plaintext) + 14` bytes, a new one will be allocated and returned.
  ///
  /// The first packet of an SSRC carries SRTCP index 0, and each later one the next index
  /// modulo 2^31 (RFC 3711 section 3.4).
  ///
  /// # Errors
  ///
  /// Fails with [`Error::ErrExceededMaxPackets`] once the master key has protected its
  /// lifetime of SRTCP packets, 2^31 at most (RFC 3711 section 9.2, RFC 7714 section 9.4):
  /// one more would reuse a keystream, or a GCM nonce, under the same key. See
  /// [`ContextEvent::KeyExhausted`].
  pub fn encrypt_rtcp(&mut self, decrypted: &[u8]) -> Result<BytesMut> {
    if decrypted.len() < 8 {
      return Err(Error::ErrTooShortRtcp);
    }

    let mut buf = decrypted;
    rtcp::Header::unmarshal(&mut buf)?;

    let ssrc = u32::from_be_bytes([
      decrypted[4],
      decrypted[5],
      decrypted[6],
      decrypted[7],
    ]);

    // No (master key, SSRC, index) triple is ever used twice: an SSRC's indexes are
    // consecutive modulo 2^31, and a master key protects at most 2^31 SRTCP packets, over
    // all its SSRCs. So an index may wrap only under another master key than the one it
    // was first used with.
    let key = self.sending_key;
    self.check_key_lifetime(key, PacketKind::Rtcp)?;

    let ssrc_count = self.srtcp_ssrc_states.len();
    let new_srtcp_replay_detector = &self.new_srtcp_replay_detector;
    let state = match self.srtcp_ssrc_states.entry(ssrc) {
      std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
      std::collections::hash_map::Entry::Vacant(e) => {
        if ssrc_count >= MAX_SSRC_STATES {
          return Err(Error::SrtpTooManySsrcs(ssrc, MAX_SSRC_STATES));
        }
        e.insert(SrtcpSsrcState {
          ssrc,
          replay_detector: Some(new_srtcp_replay_detector()),
          ..Default::default()
        })
      }
    };
    let index = state.srtcp_index;
    let encrypt = self.srtcp_encryption;
    let master_key = &mut self.keys[key];
    let dst = master_key.cipher.encrypt_rtcp(
      decrypted,
      index,
      ssrc,
      encrypt,
      &master_key.mki,
    )?;

    state.srtcp_index = (index + 1) & MAX_SRTCP_INDEX;
    self.count_packet(key, PacketKind::Rtcp);

    Ok(dst)
  }
}
