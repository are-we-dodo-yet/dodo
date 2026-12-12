//! TLS for TURN over TLS (`turns:`, RFC 8656 section 3.1, RFC 7350 for the URI), as a
//! [`StreamLayer`] around rustls used sans-I/O: `rustls::ClientConnection` reads and writes
//! byte buffers, never a socket.
//!
//! The ALPN identifier is `stun.turn` (RFC 7443). Certificates are verified against the roots
//! or the verifier the application gives ([`TurnTlsConfig`]), or, with the `turn-tls-webpki-roots`
//! feature, the Mozilla roots of `webpki-roots`; without one of them no `turns:` server is
//! contacted (an unverifiable TLS server is no better than none).

use std::io::Read;
use std::io::Write;
use std::sync::Arc;

use shared::error::Error;
use shared::error::Result;
use shared::stream::StreamLayer;

/// The ALPN protocol id of TURN (RFC 7443 section 3).
pub const ALPN_STUN_TURN: &[u8] = b"stun.turn";

/// How the engine's TURN-over-TLS connections verify the server
/// (`SettingEngineBuilder::with_turn_tls`).
#[derive(Clone, Default)]
pub struct TurnTlsConfig {
  /// Trusted roots.
  pub roots: Option<Arc<rustls::RootCertStore>>,
  /// A verifier of the application's, used instead of the roots.
  pub verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
  /// Use the `webpki-roots` (Mozilla) roots when neither of the above is given. Needs the
  /// `turn-tls-webpki-roots` feature.
  pub webpki_roots: bool,
  /// TLS 1.2 is offered besides TLS 1.3 (RFC 8656 section 3.1 allows both). On by default:
  /// deployed servers still need it, such as coturn 4.6.1 (what Ubuntu 24.04 and Debian 13
  /// ship), which refuses a ClientHello that offers TLS 1.3 alone and settles on TLS 1.2 when
  /// both are offered (fixed in coturn 4.6.2).
  pub disable_tls12: bool,
}

impl std::fmt::Debug for TurnTlsConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TurnTlsConfig")
      .field("roots", &self.roots.as_ref().map(|r| r.len()))
      .field("verifier", &self.verifier.is_some())
      .field("webpki_roots", &self.webpki_roots)
      .field("disable_tls12", &self.disable_tls12)
      .finish()
  }
}

/// The rustls provider of the engine's crypto backend (ring first when both are built, as
/// elsewhere in the engine), else the process default.
///
/// On either backend the key exchange groups are set here, in the same order:
/// `[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`, the hybrid
/// post-quantum groups (RFC 10024, draft-ietf-tls-ecdhe-mlkem; 0x11EC, 0x11ED) first, so TURN
/// over TLS 1.3 has post-quantum key exchange on both backends, as DTLS 1.3 does. The order is
/// the engine's own and not rustls's default (rustls's aws-lc-rs default has X25519MLKEM768
/// first too, no SecP384r1MLKEM1024, and the curves in another order; a rustls feature could
/// change it for every rustls user of the process, which this does not).
pub(crate) fn rustls_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
  rustls_provider_with(false, false)
}

/// [`rustls_provider`], preferring SecP384r1MLKEM1024 when `prefer_post_quantum_1024`
/// (`SettingEngineBuilder::with_prefer_post_quantum_1024`): the groups
/// `[SecP384r1MLKEM1024, X25519MLKEM768, X25519, secp256r1, secp384r1]`, with key shares for
/// both hybrids (`rtci_dtls::rustls_provider`). With `require_post_quantum`
/// (`SettingEngineBuilder::with_require_post_quantum_key_exchange`) the groups are retained to
/// the two hybrids, in that order ([`hybrids_only`]), the process default's too: one without them has no group left, and no TLS configuration is
/// made on it.
pub(crate) fn rustls_provider_with(
  prefer_post_quantum_1024: bool,
  require_post_quantum: bool,
) -> Option<Arc<rustls::crypto::CryptoProvider>> {
  let provider = engine_rustls_provider(prefer_post_quantum_1024)?;
  Some(if require_post_quantum {
    Arc::new(hybrids_only(Arc::unwrap_or_clone(provider)))
  } else {
    provider
  })
}

/// `provider` with its key exchange groups retained to the hybrid post-quantum groups
/// X25519MLKEM768 (0x11EC) and SecP384r1MLKEM1024 (0x11ED), in their order: what
/// `rtci_dtls::rustls_provider::require_post_quantum_key_exchange` does, here without a crypto
/// backend too (a process-default provider).
pub(crate) fn hybrids_only(
  provider: rustls::crypto::CryptoProvider,
) -> rustls::crypto::CryptoProvider {
  rustls::crypto::CryptoProvider {
    kx_groups: provider
      .kx_groups
      .iter()
      .copied()
      .filter(|group| {
        let name = group.name();
        name == rustls::NamedGroup::X25519MLKEM768
          || name == rustls::NamedGroup::from(0x11ed)
      })
      .collect(),
    ..provider
  }
}

/// The provider of [`rustls_provider_with`] before a requirement is applied.
fn engine_rustls_provider(
  prefer_post_quantum_1024: bool,
) -> Option<Arc<rustls::crypto::CryptoProvider>> {
  #[cfg(feature = "crypto-ring")]
  {
    Some(ring_rustls_provider_with(prefer_post_quantum_1024))
  }
  #[cfg(all(feature = "crypto-aws-lc-rs", not(feature = "crypto-ring")))]
  {
    Some(aws_lc_rs_rustls_provider_with(prefer_post_quantum_1024))
  }
  #[cfg(not(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
  {
    let _ = prefer_post_quantum_1024;
    rustls::crypto::CryptoProvider::get_default().cloned()
  }
}

/// The engine's rustls provider on ring (`rtci_dtls::rustls_provider`): ring's suites and
/// signature algorithms, and the hybrids from `rtci-crypto`'s ring provider (ML-KEM-768 from
/// RustCrypto's `ml-kem` beside ring's X25519, ML-KEM-1024 beside ring's P-384) first. rustls's
/// own ring provider, deprecated in 0.23.48 for lacking a post-quantum key exchange, is not
/// used.
#[cfg(feature = "crypto-ring")]
pub(crate) fn ring_rustls_provider() -> Arc<rustls::crypto::CryptoProvider> {
  ring_rustls_provider_with(false)
}

#[cfg(feature = "crypto-ring")]
pub(crate) fn ring_rustls_provider_with(
  prefer_post_quantum_1024: bool,
) -> Arc<rustls::crypto::CryptoProvider> {
  Arc::new(if prefer_post_quantum_1024 {
    dtls::rustls_provider::ring_crypto_provider_prefer_post_quantum_1024()
  } else {
    dtls::rustls_provider::ring_crypto_provider()
  })
}

/// The engine's rustls provider on aws-lc-rs (`rtci_dtls::rustls_provider::aws_lc_rs_crypto_provider`):
/// rustls's aws-lc-rs provider (its suites, signature algorithms, random source and key loader)
/// with the key exchange groups set to
/// `[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`, AWS-LC's ML-KEM in both
/// hybrids (SecP384r1MLKEM1024 through `rtci-crypto`'s aws-lc-rs provider: rustls has no such
/// group). rustls's aws-lc-rs X25519MLKEM768 also offers its X25519 half as a share of its own,
/// so the ClientHello carries both and a server without the hybrid completes on X25519 without
/// a HelloRetryRequest.
#[cfg(feature = "crypto-aws-lc-rs")]
pub(crate) fn aws_lc_rs_rustls_provider() -> Arc<rustls::crypto::CryptoProvider>
{
  aws_lc_rs_rustls_provider_with(false)
}

#[cfg(feature = "crypto-aws-lc-rs")]
pub(crate) fn aws_lc_rs_rustls_provider_with(
  prefer_post_quantum_1024: bool,
) -> Arc<rustls::crypto::CryptoProvider> {
  Arc::new(if prefer_post_quantum_1024 {
    dtls::rustls_provider::aws_lc_rs_crypto_provider_prefer_post_quantum_1024()
  } else {
    dtls::rustls_provider::aws_lc_rs_crypto_provider()
  })
}

impl TurnTlsConfig {
  /// The rustls client configuration, or `None` when nothing could verify a server.
  pub(crate) fn client_config(
    &self,
  ) -> Result<Option<Arc<rustls::ClientConfig>>> {
    self.client_config_with(false, false)
  }

  /// The rustls client configuration, preferring SecP384r1MLKEM1024 when
  /// `prefer_post_quantum_1024` and requiring a hybrid post-quantum key exchange when
  /// `require_post_quantum` (the hybrids alone, TLS 1.3 alone: [`rustls_provider_with`]), or
  /// `None` when nothing could verify a server.
  pub(crate) fn client_config_with(
    &self,
    prefer_post_quantum_1024: bool,
    require_post_quantum: bool,
  ) -> Result<Option<Arc<rustls::ClientConfig>>> {
    if self.verifier.is_none()
      && self.roots.is_none()
      && (!self.webpki_roots || !cfg!(feature = "turn-tls-webpki-roots"))
    {
      return Ok(None);
    }
    let Some(provider) =
      rustls_provider_with(prefer_post_quantum_1024, require_post_quantum)
    else {
      return Ok(None);
    };
    self.client_config_versions(provider, require_post_quantum)
  }

  /// The rustls client configuration on `provider`, or `None` when nothing could verify a
  /// server.
  pub(crate) fn client_config_on(
    &self,
    provider: Arc<rustls::crypto::CryptoProvider>,
  ) -> Result<Option<Arc<rustls::ClientConfig>>> {
    self.client_config_versions(provider, false)
  }

  /// [`Self::client_config_on`], offering TLS 1.3 alone when `tls13_only` (a required
  /// post-quantum key exchange: the hybrids are TLS 1.3 groups) or `disable_tls12`.
  fn client_config_versions(
    &self,
    provider: Arc<rustls::crypto::CryptoProvider>,
    tls13_only: bool,
  ) -> Result<Option<Arc<rustls::ClientConfig>>> {
    let versions: &[&'static rustls::SupportedProtocolVersion] =
      if self.disable_tls12 || tls13_only {
        &[&rustls::version::TLS13]
      } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
      };
    let builder = rustls::ClientConfig::builder_with_provider(provider)
      .with_protocol_versions(versions)
      .map_err(|e| Error::Other(format!("TURN TLS versions: {e}")))?;
    let mut config = if let Some(verifier) = &self.verifier {
      builder
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth()
    } else if let Some(roots) = &self.roots {
      builder
        .with_root_certificates(roots.clone())
        .with_no_client_auth()
    } else if self.webpki_roots {
      #[cfg(feature = "turn-tls-webpki-roots")]
      {
        let roots = rustls::RootCertStore {
          roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
      }
      #[cfg(not(feature = "turn-tls-webpki-roots"))]
      {
        return Ok(None);
      }
    } else {
      return Ok(None);
    };
    #[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
    {
      config.kx_selector = &dtls::rustls_provider::HybridKeyShareSelector;
    }
    config.alpn_protocols = vec![ALPN_STUN_TURN.to_vec()];
    Ok(Some(Arc::new(config)))
  }
}

/// rustls's client connection as a stream layer.
pub(crate) struct TlsLayer {
  conn: rustls::ClientConnection,
  peer_closed: bool,
}

impl TlsLayer {
  pub(crate) fn new(
    config: Arc<rustls::ClientConfig>,
    server_name: &str,
  ) -> Result<Self> {
    let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
      .map_err(|e| {
        Error::Other(format!("TURN TLS server name {server_name}: {e}"))
      })?;
    let conn = rustls::ClientConnection::new(config, name)
      .map_err(|e| Error::Other(format!("TURN TLS: {e}")))?;
    Ok(Self {
      conn,
      peer_closed: false,
    })
  }
}

fn tls_error(e: impl std::fmt::Display) -> Error {
  Error::Other(format!("TURN TLS: {e}"))
}

impl StreamLayer for TlsLayer {
  fn receive(&mut self, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
      let n = self.conn.read_tls(&mut data).map_err(tls_error)?;
      if n == 0 {
        break;
      }
      let state = self.conn.process_new_packets().map_err(tls_error)?;
      if state.peer_has_closed() {
        self.peer_closed = true;
      }
    }
    Ok(())
  }

  fn read_plaintext(&mut self, out: &mut Vec<u8>) -> Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
      match self.conn.reader().read(&mut buf) {
        Ok(0) => break,
        Ok(n) => out.extend_from_slice(&buf[..n]),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
        // An end of stream without close_notify: the connection closes anyway.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
          self.peer_closed = true;
          break;
        }
        Err(e) => return Err(tls_error(e)),
      }
    }
    Ok(())
  }

  fn is_established(&self) -> bool {
    !self.conn.is_handshaking()
  }

  fn send(&mut self, plaintext: &[u8]) -> Result<()> {
    self.conn.writer().write_all(plaintext).map_err(tls_error)
  }

  fn write_wire(&mut self, out: &mut Vec<u8>) -> Result<()> {
    while self.conn.wants_write() {
      self.conn.write_tls(out).map_err(tls_error)?;
    }
    Ok(())
  }

  fn close(&mut self) {
    self.conn.send_close_notify();
  }

  fn peer_closed(&self) -> bool {
    self.peer_closed
  }
}
