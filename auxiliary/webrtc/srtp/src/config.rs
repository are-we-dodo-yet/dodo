use shared::error::Error;
use shared::error::Result;

use crate::option::*;
use crate::protection_profile::*;

/// RFC 5764 exporter label used to derive SRTP master keys and salts from DTLS.
pub const LABEL_EXTRACTOR_DTLS_SRTP: &str = "EXTRACTOR-dtls_srtp";

/// SessionKeys bundles the keys required to setup an SRTP session
///
/// The keys and salts are zeroized when the value is dropped, and `Debug` prints their lengths
/// only (RFC 3711 section 3.2.1: master keys are kept secret; RFC 7714 section 13.1: keys and
/// salts are erased when no longer needed).
#[derive(Default, Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SessionKeys {
  /// The master key used to protect outbound packets.
  pub local_master_key: Vec<u8>,
  /// The master salt used to protect outbound packets.
  pub local_master_salt: Vec<u8>,
  /// The master key used to unprotect inbound packets.
  pub remote_master_key: Vec<u8>,
  /// The master salt used to unprotect inbound packets.
  pub remote_master_salt: Vec<u8>,
}

impl std::fmt::Debug for SessionKeys {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SessionKeys")
      .field(
        "local_master_key",
        &format_args!("[REDACTED; {}]", self.local_master_key.len()),
      )
      .field(
        "local_master_salt",
        &format_args!("[REDACTED; {}]", self.local_master_salt.len()),
      )
      .field(
        "remote_master_key",
        &format_args!("[REDACTED; {}]", self.remote_master_key.len()),
      )
      .field(
        "remote_master_salt",
        &format_args!("[REDACTED; {}]", self.remote_master_salt.len()),
      )
      .finish()
  }
}

/// Config is used to configure a session.
/// The top-level integration exports keying material from DTLS and installs it here, or callers
/// can directly pass the keys themselves.
/// After a Config is passed to a session it must not be modified.
#[derive(Default)]
pub struct Config {
  /// The master keys and salts for both directions.
  pub keys: SessionKeys,
  /// The negotiated protection profile, which fixes the cipher and tag lengths.
  pub profile: ProtectionProfile,
  //LoggerFactory: logging.LoggerFactory
  /// List of local/remote context options.
  /// Replay protection is on by default, for every context: one created with `None` uses a
  /// window of [`DEFAULT_REPLAY_PROTECTION_WINDOW`] (64) packets. A context only checks for
  /// replays when it unprotects, so the local options matter only to a context used that way.
  pub local_rtp_options: Option<ContextOption>,
  /// Replay-protection options for the inbound RTP context. Enabled by default.
  pub remote_rtp_options: Option<ContextOption>,

  /// Replay-protection options for the outbound RTCP context.
  pub local_rtcp_options: Option<ContextOption>,
  /// Replay-protection options for the inbound RTCP context. Enabled by default.
  pub remote_rtcp_options: Option<ContextOption>,
}

impl Config {
  /// Returns the exact number of DTLS exporter bytes required by this profile.
  #[must_use]
  pub fn keying_material_len(&self) -> usize {
    let key_len = self.profile.key_len();
    let salt_len = self.profile.salt_len();
    (key_len * 2) + (salt_len * 2)
  }

  /// Splits DTLS-SRTP exporter output into local and remote master keys and salts according to
  /// RFC 5764.
  ///
  /// # Errors
  ///
  /// Returns an error unless `keying_material` has exactly [`Self::keying_material_len`] bytes.
  pub fn set_session_keys_from_keying_material(
    &mut self,
    keying_material: &[u8],
    is_client: bool,
  ) -> Result<()> {
    let expected = self.keying_material_len();
    if keying_material.len() != expected {
      return Err(Error::Other(format!(
        "invalid DTLS-SRTP keying material length: expected {expected}, got {}",
        keying_material.len()
      )));
    }

    let key_len = self.profile.key_len();
    let salt_len = self.profile.salt_len();

    let (client_write_key, rest) = keying_material.split_at(key_len);
    let (server_write_key, rest) = rest.split_at(key_len);
    let (client_write_salt, server_write_salt) = rest.split_at(salt_len);

    let (local_key, local_salt, remote_key, remote_salt) = if is_client {
      (
        client_write_key,
        client_write_salt,
        server_write_key,
        server_write_salt,
      )
    } else {
      (
        server_write_key,
        server_write_salt,
        client_write_key,
        client_write_salt,
      )
    };
    // Dropping the previous keys zeroizes them.
    self.keys = SessionKeys {
      local_master_key: local_key.to_vec(),
      local_master_salt: local_salt.to_vec(),
      remote_master_key: remote_key.to_vec(),
      remote_master_salt: remote_salt.to_vec(),
    };

    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn material(len: usize) -> Vec<u8> {
    (0..len).map(|value| value as u8).collect()
  }

  /// RFC 5764 section 4.2: the exporter gives 2 * (SRTPSecurityParams.master_key_len +
  /// SRTPSecurityParams.master_salt_len) bytes, split as client key, server key, client salt,
  /// server salt. The lengths are the RFCs' (RFC 5764 4.1.2 for the AES-CM and NULL
  /// profiles: 128-bit keys, 112-bit salts; RFC 7714 section 14.2 for AES-GCM: 128 or 256-bit
  /// keys, 96-bit salts), written out here rather than taken from the code under test, for
  /// every profile with a DTLS-SRTP code point.
  #[test]
  fn rejects_keying_material_with_the_wrong_length() {
    let profiles = [
      (ProtectionProfile::Aes128CmHmacSha1_80, 16, 14, 60),
      (ProtectionProfile::Aes128CmHmacSha1_32, 16, 14, 60),
      (ProtectionProfile::NullHmacSha1_80, 16, 14, 60),
      (ProtectionProfile::NullHmacSha1_32, 16, 14, 60),
      (ProtectionProfile::AeadAes128Gcm, 16, 12, 56),
      (ProtectionProfile::AeadAes256Gcm, 32, 12, 88),
    ];
    for (profile, key, salt, total) in profiles {
      assert!(profile.dtls_srtp_id().is_some(), "{profile:?}");
      let mut config = Config {
        profile,
        ..Default::default()
      };
      assert_eq!(config.keying_material_len(), total, "{profile:?}");

      for actual in [0, total - 1, total + 1, 2 * total] {
        let error = config
          .set_session_keys_from_keying_material(&material(actual), true)
          .expect_err("a length other than the profile's is refused");
        match error {
          Error::Other(message) => assert_eq!(
            message,
            format!(
              "invalid DTLS-SRTP keying material length: expected {total}, got {actual}"
            ),
            "{profile:?}"
          ),
          other => panic!("{profile:?}: {other:?}"),
        }
        // Nothing was installed.
        assert!(
          config.keys.local_master_key.is_empty()
            && config.keys.local_master_salt.is_empty()
            && config.keys.remote_master_key.is_empty()
            && config.keys.remote_master_salt.is_empty(),
          "{profile:?}"
        );
      }

      // The exact length is taken and split where RFC 5764 4.2 says.
      let bytes = material(total);
      config
        .set_session_keys_from_keying_material(&bytes, true)
        .expect("the profile's length");
      assert_eq!(config.keys.local_master_key, bytes[..key], "{profile:?}");
      assert_eq!(
        config.keys.remote_master_key,
        bytes[key..2 * key],
        "{profile:?}"
      );
      assert_eq!(
        config.keys.local_master_salt,
        bytes[2 * key..2 * key + salt],
        "{profile:?}"
      );
      assert_eq!(
        config.keys.remote_master_salt,
        bytes[2 * key + salt..],
        "{profile:?}"
      );
    }
  }

  /// RFC 3711 section 3.2.1, RFC 7714 section 13.1: key bytes never reach a log through
  /// `Debug`.
  #[test]
  fn session_keys_debug_output_holds_no_key_bytes() {
    let mut config = Config {
      profile: ProtectionProfile::Aes128CmHmacSha1_80,
      ..Default::default()
    };
    let bytes: Vec<u8> = (0..config.keying_material_len())
      .map(|value| 0xA0 + value as u8)
      .collect();
    config
      .set_session_keys_from_keying_material(&bytes, true)
      .unwrap();
    assert_eq!(
      format!("{:?}", config.keys),
      "SessionKeys { local_master_key: [REDACTED; 16], local_master_salt: [REDACTED; 14], \
             remote_master_key: [REDACTED; 16], remote_master_salt: [REDACTED; 14] }"
    );
  }

  #[test]
  fn assigns_client_and_server_material_by_role() -> Result<()> {
    let mut client = Config {
      profile: ProtectionProfile::Aes128CmHmacSha1_80,
      ..Default::default()
    };
    let bytes = material(client.keying_material_len());
    client.set_session_keys_from_keying_material(&bytes, true)?;

    let mut server = Config {
      profile: client.profile,
      ..Default::default()
    };
    server.set_session_keys_from_keying_material(&bytes, false)?;

    assert_eq!(client.keys.local_master_key, server.keys.remote_master_key);
    assert_eq!(
      client.keys.local_master_salt,
      server.keys.remote_master_salt
    );
    assert_eq!(client.keys.remote_master_key, server.keys.local_master_key);
    assert_eq!(
      client.keys.remote_master_salt,
      server.keys.local_master_salt
    );
    Ok(())
  }
}
