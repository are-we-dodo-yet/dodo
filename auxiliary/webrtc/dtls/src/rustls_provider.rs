//! The engine's rustls `CryptoProvider`s and the hybrid
//! post-quantum key exchange groups behind them.
//!
//! **ring.** rustls 0.23.48 deprecates its own ring provider
//! (`rustls::crypto::ring::default_provider`, "no support for post-quantum algorithms"). The
//! engine's TLS on ring (TURN over TLS, `stuns:` reflexive discovery) and its WebPKI
//! certificate verifiers take `ring_crypto_provider` instead: ring's cipher suites, signature
//! verification algorithms (the table rustls builds from `webpki::ring`), random source and key
//! loader, which rustls does export, and the key exchange groups
//! `[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`, the first two being the
//! hybrid post-quantum groups of `rtci-crypto`'s ring provider
//! (RFC 10024, draft-ietf-tls-ecdhe-mlkem: ML-KEM-768 from RustCrypto's `ml-kem` beside ring's
//! X25519, code point 0x11EC; ML-KEM-1024 beside ring's P-384, 0x11ED) as rustls
//! `SupportedKxGroup`s. So the default build's TLS 1.3
//! offers a key exchange whose confidentiality does not rest on X25519 alone, as its DTLS 1.3
//! does.
//!
//! **aws-lc-rs.** rustls's aws-lc-rs provider has X25519MLKEM768 and no SecP384r1MLKEM1024;
//! `AWS_LC_RS_SECP384R1MLKEM1024` is that group over `rtci-crypto`'s aws-lc-rs provider
//! (AWS-LC's ML-KEM-1024 and P-384), and `aws_lc_rs_crypto_provider` is rustls's aws-lc-rs
//! provider with the same group order as on ring.
//!
//! **Key shares.** rustls's client sends one key share, its first group's, and beside it the
//! share its `ActiveKeyExchange::hybrid_component` names. By default the ClientHello carries
//! X25519MLKEM768's share and an X25519 share that is the X25519 half of the hybrid's (the key
//! reuse draft-ietf-tls-hybrid-design section 3.2 permits; rustls's own aws-lc-rs group does
//! the same). A server without the hybrid takes the X25519 share at once, with no
//! HelloRetryRequest (RFC 8446 section 4.1.4). SecP384r1MLKEM1024 is listed second without a
//! share: a rustls server takes the first of the client's groups it has, so one that has
//! SecP384r1MLKEM1024 and not X25519MLKEM768 asks for its share with a HelloRetryRequest.
//!
//! **Preferring SecP384r1MLKEM1024** (`ring_crypto_provider_prefer_post_quantum_1024`,
//! `aws_lc_rs_crypto_provider_prefer_post_quantum_1024`): the groups are
//! `[SecP384r1MLKEM1024, X25519MLKEM768, X25519, secp256r1, secp384r1]` and the ClientHello
//! carries SecP384r1MLKEM1024's share (1665 bytes) and X25519MLKEM768's (1216): the first group
//! is SecP384r1MLKEM1024 with X25519MLKEM768 as its second share (its `hybrid_component`), so a
//! server that has only X25519MLKEM768 needs no HelloRetryRequest either. rustls sends at most
//! two shares, so there is no room for X25519's as well: a server with curves only answers with
//! a HelloRetryRequest for its curve (one round trip more), where the default ClientHello needs
//! none.
//!
//! **Requiring a post-quantum key exchange** (`require_post_quantum_key_exchange`, the rustls
//! form of `ConfigBuilder::with_require_post_quantum_key_exchange`): any of the providers above
//! with its key exchange groups retained to the two hybrids, in its order. The ClientHello then
//! lists X25519MLKEM768 and SecP384r1MLKEM1024 alone and carries no classical share (rustls sends
//! a hybrid's classical half only when that curve is one of the provider's groups), and the client
//! refuses a ServerHello or HelloRetryRequest that names any other group, the hybrid's own
//! classical half included (rustls finds no such group in the provider). The hybrids are TLS 1.3
//! groups, so a TLS 1.2 server shares none with such a client: a configuration that requires them
//! offers TLS 1.3 alone.

#[cfg(feature = "crypto-ring")]
use std::sync::Arc;
use std::sync::Mutex;

use rustls::Error;
use rustls::NamedGroup;
use rustls::PeerMisbehaved;
use rustls::ProtocolVersion;
#[cfg(feature = "crypto-ring")]
use rustls::SignatureScheme;
use rustls::crypto::ActiveKeyExchange;
use rustls::crypto::CompletedKeyExchange;
#[cfg(feature = "crypto-ring")]
use rustls::crypto::CryptoProvider;
#[cfg(feature = "crypto-ring")]
use rustls::crypto::GetRandomFailed;
#[cfg(feature = "crypto-ring")]
use rustls::crypto::KeyProvider;
#[cfg(feature = "crypto-ring")]
use rustls::crypto::SecureRandom;
use rustls::crypto::SharedSecret;
use rustls::crypto::SupportedKxGroup;
#[cfg(feature = "crypto-ring")]
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::ffdhe_groups::FfdheGroup;
#[cfg(feature = "crypto-ring")]
use rustls::pki_types::PrivateKeyDer;
#[cfg(feature = "crypto-ring")]
use rustls::sign::SigningKey;
#[cfg(feature = "crypto-ring")]
use webpki::ring as webpki_algs;
#[cfg(feature = "crypto-ring")]
use zeroize::Zeroizing;

use crate::crypto_provider::KeyExchangeAlgorithm;
use crate::crypto_provider::RTCCrypto;
#[cfg(feature = "crypto-ring")]
use crate::crypto_provider::RTCRandom;
use crate::crypto_provider::{self as crypto};

#[cfg(all(test, feature = "crypto-ring"))]
mod rustls_provider_test;

/// The engine's rustls provider on ring: ring's cipher suites and signature verification
/// algorithms, and the key exchange groups [`RING_KX_GROUPS`]
/// (`[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`).
#[cfg(feature = "crypto-ring")]
#[must_use]
pub fn ring_crypto_provider() -> CryptoProvider {
  CryptoProvider {
    cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
    kx_groups: RING_KX_GROUPS.to_vec(),
    signature_verification_algorithms: SUPPORTED_SIG_ALGS,
    secure_random: &Ring,
    key_provider: &Ring,
  }
}

/// [`ring_crypto_provider`] preferring SecP384r1MLKEM1024: the key exchange groups
/// [`RING_KX_GROUPS_PREFER_POST_QUANTUM_1024`]
/// (`[SecP384r1MLKEM1024, X25519MLKEM768, X25519, secp256r1, secp384r1]`), with key shares for
/// the two hybrids (see the module documentation).
#[cfg(feature = "crypto-ring")]
#[must_use]
pub fn ring_crypto_provider_prefer_post_quantum_1024() -> CryptoProvider {
  CryptoProvider {
    kx_groups: RING_KX_GROUPS_PREFER_POST_QUANTUM_1024.to_vec(),
    ..ring_crypto_provider()
  }
}

/// Whether `group` is one of the hybrid post-quantum key exchange groups of the engine's rustls
/// providers: X25519MLKEM768 (0x11EC) or SecP384r1MLKEM1024 (0x11ED).
#[must_use]
pub fn is_post_quantum_hybrid(group: NamedGroup) -> bool {
  group == NamedGroup::X25519MLKEM768
    || group == NamedGroup::from(SECP384R1MLKEM1024_CODE)
}

/// [`rustls::client::KeyShareSelector`] matching the engine's post-quantum key-share policy:
///
/// - Honors any `hint` (e.g. after a `HelloRetryRequest`).
/// - Always selects the most preferred group (`supported[0]`).
/// - When `supported[0]` is `SecP384r1MLKEM1024`, also selects `X25519MLKEM768` (if offered) so
///   servers supporting only `X25519MLKEM768` complete in 1 RTT without a `HelloRetryRequest`.
/// - When `supported[0]` is `X25519MLKEM768`, also selects the first non-hybrid classical group
///   (if any — omitted when `require_post_quantum_key_exchange` strips classical groups), avoiding
///   a wasted `SecP384r1MLKEM1024` share under rustls 0.23.49's `PostQuantumAndClassical`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HybridKeyShareSelector;

impl rustls::client::KeyShareSelector for HybridKeyShareSelector {
  fn select_key_shares(
    &self,
    hint: Option<usize>,
    supported: &[&'static dyn SupportedKxGroup],
  ) -> rustls::client::KeyShareSelection {
    if let Some(hint) = hint {
      return rustls::client::KeyShareSelection::new().with(hint);
    }
    let Some(first) = supported.first() else {
      return rustls::client::KeyShareSelection::new();
    };
    let mut selection = rustls::client::KeyShareSelection::new().with(0);
    let first_name = first.name();
    if first_name == NamedGroup::from(SECP384R1MLKEM1024_CODE) {
      if let Some(idx) = supported
        .iter()
        .position(|g| g.name() == NamedGroup::X25519MLKEM768)
      {
        selection.insert(idx);
      }
    } else if first_name == NamedGroup::X25519MLKEM768
      && let Some(idx) = supported
        .iter()
        .position(|g| !is_post_quantum_hybrid(g.name()))
    {
      selection.insert(idx);
    }
    selection
  }
}

/// `provider` requiring a post-quantum key exchange: its key exchange groups retained to the
/// hybrids ([`is_post_quantum_hybrid`]), in their order, everything else as it is. A rustls
/// client on it offers the hybrids alone and fails a handshake whose server selects anything
/// else; a server on it refuses a client that offers neither (see the module documentation).
/// Use it with TLS 1.3 alone: the hybrids are TLS 1.3 groups.
#[must_use]
pub fn require_post_quantum_key_exchange(
  provider: rustls::crypto::CryptoProvider,
) -> rustls::crypto::CryptoProvider {
  rustls::crypto::CryptoProvider {
    kx_groups: provider
      .kx_groups
      .iter()
      .copied()
      .filter(|group| is_post_quantum_hybrid(group.name()))
      .collect(),
    ..provider
  }
}

/// The code point of SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem), which rustls 0.23.48 has
/// no `NamedGroup` variant for.
const SECP384R1MLKEM1024_CODE: u16 = 0x11ed;

/// The key exchange groups the engine's rustls provider on ring offers, in order: the hybrid
/// post-quantum groups first (X25519MLKEM768, then SecP384r1MLKEM1024, which a client lists
/// without a key share), then rustls's ring groups.
#[cfg(feature = "crypto-ring")]
pub static RING_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
  X25519MLKEM768,
  SECP384R1MLKEM1024,
  rustls::crypto::ring::kx_group::X25519,
  rustls::crypto::ring::kx_group::SECP256R1,
  rustls::crypto::ring::kx_group::SECP384R1,
];

/// [`RING_KX_GROUPS`] with SecP384r1MLKEM1024 first, as
/// [`SECP384R1MLKEM1024_WITH_X25519MLKEM768`]: a client sends key shares for both hybrids.
#[cfg(feature = "crypto-ring")]
pub static RING_KX_GROUPS_PREFER_POST_QUANTUM_1024: &[&dyn SupportedKxGroup] =
  &[
    SECP384R1MLKEM1024_WITH_X25519MLKEM768,
    X25519MLKEM768,
    rustls::crypto::ring::kx_group::X25519,
    rustls::crypto::ring::kx_group::SECP256R1,
    rustls::crypto::ring::kx_group::SECP384R1,
  ];

/// X25519MLKEM768 (RFC 10024, draft-ietf-tls-ecdhe-mlkem; 0x11EC) for rustls, on `rtci-crypto`'s
/// ring provider: the client share is the ML-KEM-768 encapsulation key followed by the X25519
/// public key (1216 bytes), the server share the ciphertext followed by an X25519 public key
/// (1120), the secret the ML-KEM shared secret followed by the X25519 one (64), as rustls's
/// own aws-lc-rs group lays them out. Its X25519 half is its `hybrid_component`. TLS 1.3 only.
#[cfg(feature = "crypto-ring")]
pub static X25519MLKEM768: &dyn SupportedKxGroup = &CryptoKxGroup {
  backend: Backend::Ring,
  algorithm: KeyExchangeAlgorithm::X25519MlKem768,
  code: 0x11ec,
};

/// SecP384r1MLKEM1024 (RFC 10024; 0x11ED) for rustls, on `rtci-crypto`'s ring provider
/// (RustCrypto's ML-KEM-1024 beside ring's P-384): the client share is the uncompressed P-384
/// point followed by the ML-KEM-1024 encapsulation key (97 + 1568 = 1665 bytes), the server
/// share a P-384 point followed by the ciphertext (1665), the secret the P-384 secret followed
/// by the ML-KEM one (48 + 32 = 80). Its P-384 half is its `hybrid_component`. TLS 1.3 only.
#[cfg(feature = "crypto-ring")]
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &CryptoKxGroup {
  backend: Backend::Ring,
  algorithm: KeyExchangeAlgorithm::SecP384r1MlKem1024,
  code: 0x11ed,
};

/// SecP384r1MLKEM1024 whose client side also offers an X25519MLKEM768 share (both on ring):
/// [`SECP384R1MLKEM1024`] with [`X25519MLKEM768`] started beside it and named as its
/// `hybrid_component`, so that rustls sends both shares and completes whichever the server
/// takes. As a server it is [`SECP384R1MLKEM1024`].
#[cfg(feature = "crypto-ring")]
pub static SECP384R1MLKEM1024_WITH_X25519MLKEM768: &dyn SupportedKxGroup =
  &WithSecondShare {
    first: SECP384R1MLKEM1024,
    second: X25519MLKEM768,
  };

/// SecP384r1MLKEM1024 (RFC 10024; 0x11ED) for rustls on `rtci-crypto`'s aws-lc-rs provider
/// (AWS-LC's ML-KEM-1024 and P-384; rustls's aws-lc-rs provider has no such group). The layout
/// of `SECP384R1MLKEM1024`; no `hybrid_component`. TLS 1.3 only.
#[cfg(feature = "crypto-aws-lc-rs")]
pub static AWS_LC_RS_SECP384R1MLKEM1024: &dyn SupportedKxGroup =
  &CryptoKxGroup {
    backend: Backend::AwsLcRs,
    algorithm: KeyExchangeAlgorithm::SecP384r1MlKem1024,
    code: 0x11ed,
  };

/// [`AWS_LC_RS_SECP384R1MLKEM1024`] whose client side also offers a share of rustls's
/// aws-lc-rs X25519MLKEM768, as `SECP384R1MLKEM1024_WITH_X25519MLKEM768` does on ring.
#[cfg(feature = "crypto-aws-lc-rs")]
pub static AWS_LC_RS_SECP384R1MLKEM1024_WITH_X25519MLKEM768:
  &dyn SupportedKxGroup = &WithSecondShare {
  first: AWS_LC_RS_SECP384R1MLKEM1024,
  second: rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
};

/// The key exchange groups the engine's rustls provider on aws-lc-rs offers, in the order of
/// `RING_KX_GROUPS`: rustls's aws-lc-rs X25519MLKEM768, [`AWS_LC_RS_SECP384R1MLKEM1024`]
/// (listed without a key share), then rustls's aws-lc-rs curves.
#[cfg(feature = "crypto-aws-lc-rs")]
pub static AWS_LC_RS_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
  rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
  AWS_LC_RS_SECP384R1MLKEM1024,
  rustls::crypto::aws_lc_rs::kx_group::X25519,
  rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
  rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// [`AWS_LC_RS_KX_GROUPS`] with SecP384r1MLKEM1024 first, as
/// [`AWS_LC_RS_SECP384R1MLKEM1024_WITH_X25519MLKEM768`]: a client sends key shares for both
/// hybrids.
#[cfg(feature = "crypto-aws-lc-rs")]
pub static AWS_LC_RS_KX_GROUPS_PREFER_POST_QUANTUM_1024:
  &[&dyn SupportedKxGroup] = &[
  AWS_LC_RS_SECP384R1MLKEM1024_WITH_X25519MLKEM768,
  rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
  rustls::crypto::aws_lc_rs::kx_group::X25519,
  rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
  rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// rustls's aws-lc-rs provider (its suites, signature algorithms, random source and key
/// loader) with the key exchange groups [`AWS_LC_RS_KX_GROUPS`].
#[cfg(feature = "crypto-aws-lc-rs")]
#[must_use]
pub fn aws_lc_rs_crypto_provider() -> rustls::crypto::CryptoProvider {
  rustls::crypto::CryptoProvider {
    kx_groups: AWS_LC_RS_KX_GROUPS.to_vec(),
    ..rustls::crypto::aws_lc_rs::default_provider()
  }
}

/// [`aws_lc_rs_crypto_provider`] preferring SecP384r1MLKEM1024: the key exchange groups
/// [`AWS_LC_RS_KX_GROUPS_PREFER_POST_QUANTUM_1024`].
#[cfg(feature = "crypto-aws-lc-rs")]
#[must_use]
pub fn aws_lc_rs_crypto_provider_prefer_post_quantum_1024()
-> rustls::crypto::CryptoProvider {
  rustls::crypto::CryptoProvider {
    kx_groups: AWS_LC_RS_KX_GROUPS_PREFER_POST_QUANTUM_1024.to_vec(),
    ..rustls::crypto::aws_lc_rs::default_provider()
  }
}

/// The `rtci-crypto` provider a group runs on.
#[derive(Debug, Clone, Copy)]
enum Backend {
  #[cfg(feature = "crypto-ring")]
  Ring,
  #[cfg(feature = "crypto-aws-lc-rs")]
  AwsLcRs,
}

impl Backend {
  fn crypto(self) -> &'static dyn RTCCrypto {
    match self {
      #[cfg(feature = "crypto-ring")]
      Self::Ring => &crypto::providers::RingCrypto,
      #[cfg(feature = "crypto-aws-lc-rs")]
      Self::AwsLcRs => &crypto::providers::AwsLcRsCrypto,
    }
  }
}

/// A hybrid key exchange group of `rtci-crypto` as a rustls group.
#[derive(Debug)]
struct CryptoKxGroup {
  backend: Backend,
  algorithm: KeyExchangeAlgorithm,
  /// The code point. rustls 0.23.48 has no `NamedGroup` variant for SecP384r1MLKEM1024
  /// (0x11ED) and reads it from the wire as `NamedGroup::Unknown(0x11ed)`; `NamedGroup::from`
  /// gives whatever rustls makes of the code, so a later rustls that names it still matches.
  code: u16,
}

impl CryptoKxGroup {
  fn named(&self) -> NamedGroup {
    NamedGroup::from(self.code)
  }

  fn error(&self, error: crypto::CryptoError) -> Error {
    match error {
      crypto::CryptoError::InvalidPublicKey => {
        PeerMisbehaved::InvalidKeyShare.into()
      }
      crypto::CryptoError::RandomnessFailed => {
        rustls::crypto::GetRandomFailed.into()
      }
      other => Error::General(format!("{:?}: {other}", self.named())),
    }
  }
}

/// The rustls group of a classical component.
fn classical_group(algorithm: KeyExchangeAlgorithm) -> Option<NamedGroup> {
  match algorithm {
    KeyExchangeAlgorithm::X25519 => Some(NamedGroup::X25519),
    KeyExchangeAlgorithm::P256 => Some(NamedGroup::secp256r1),
    KeyExchangeAlgorithm::P384 => Some(NamedGroup::secp384r1),
    _ => None,
  }
}

impl SupportedKxGroup for CryptoKxGroup {
  fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
    let exchange = self
      .backend
      .crypto()
      .start_key_exchange(self.algorithm)
      .map_err(|error| self.error(error))?;
    let share = exchange.public_key().to_vec();
    // The classical half (X25519 or P-384), which rustls offers as a key share of its own
    // where the provider has that group.
    let classical =
      exchange
        .classical_component()
        .and_then(|(algorithm, share)| {
          Some((classical_group(algorithm)?, share.to_vec()))
        });
    Ok(Box::new(ActiveCryptoKx {
      group: CryptoKxGroup {
        backend: self.backend,
        algorithm: self.algorithm,
        code: self.code,
      },
      exchange: Mutex::new(Some(exchange)),
      share,
      classical,
    }))
  }

  /// The server's side: a KEM, so the share depends on the client's (an encapsulation),
  /// which the default of this method (start, then complete) cannot do.
  fn start_and_complete(
    &self,
    client_share: &[u8],
  ) -> Result<CompletedKeyExchange, Error> {
    let (share, secret) = self
      .backend
      .crypto()
      .key_exchange_respond(self.algorithm, client_share)
      .map_err(|error| self.error(error))?;
    Ok(CompletedKeyExchange {
      group: self.named(),
      pub_key: share,
      secret: SharedSecret::from(secret.into_bytes()),
    })
  }

  fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
    None
  }

  fn name(&self) -> NamedGroup {
    self.named()
  }

  fn usable_for_version(&self, version: ProtocolVersion) -> bool {
    version == ProtocolVersion::TLSv1_3
  }
}

/// The client's half under way. rustls wants it `Sync`; `rtci-crypto`'s is `Send` only, so it
/// sits behind a mutex and is taken out once, to complete.
struct ActiveCryptoKx {
  group: CryptoKxGroup,
  exchange: Mutex<Option<Box<dyn crypto::ActiveKeyExchange>>>,
  share: Vec<u8>,
  /// The classical public key inside `share` and its group: the classical component.
  classical: Option<(NamedGroup, Vec<u8>)>,
}

impl ActiveCryptoKx {
  fn take(&self) -> Result<Box<dyn crypto::ActiveKeyExchange>, Error> {
    self
      .exchange
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .take()
      .ok_or_else(|| {
        Error::General(format!("{:?} completed twice", self.group.named()))
      })
  }
}

impl ActiveKeyExchange for ActiveCryptoKx {
  fn complete(
    self: Box<Self>,
    peer_pub_key: &[u8],
  ) -> Result<SharedSecret, Error> {
    let secret = self
      .take()?
      .complete(peer_pub_key)
      .map_err(|error| self.group.error(error))?;
    Ok(SharedSecret::from(secret.into_bytes()))
  }

  /// The classical half of the share (X25519 for X25519MLKEM768, secp384r1 for
  /// SecP384r1MLKEM1024), which rustls sends as a key share of its own when that group is
  /// one of the provider's (X25519 is: `RING_KX_GROUPS`), so a server without the hybrid
  /// needs no HelloRetryRequest.
  fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
    self
      .classical
      .as_ref()
      .map(|(group, share)| (*group, share.as_slice()))
  }

  /// The server chose the classical group: the agreement with that half alone.
  fn complete_hybrid_component(
    self: Box<Self>,
    peer_pub_key: &[u8],
  ) -> Result<SharedSecret, Error> {
    let secret = self
      .take()?
      .complete_classical_component(peer_pub_key)
      .map_err(|error| self.group.error(error))?;
    Ok(SharedSecret::from(secret.into_bytes()))
  }

  fn pub_key(&self) -> &[u8] {
    &self.share
  }

  fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
    None
  }

  fn group(&self) -> NamedGroup {
    self.group.named()
  }
}

/// A group whose client side starts a second group's exchange beside its own and names it as
/// its `hybrid_component`, which rustls sends as a second key share and completes when the
/// server takes it (`complete_hybrid_component`): the way, within rustls 0.23's one share and
/// one component, to send SecP384r1MLKEM1024's share and X25519MLKEM768's. The two key pairs
/// are independent (RFC 8446 section 4.2.8). Its server side is the first group's.
#[derive(Debug)]
struct WithSecondShare {
  first: &'static dyn SupportedKxGroup,
  second: &'static dyn SupportedKxGroup,
}

impl SupportedKxGroup for WithSecondShare {
  fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
    Ok(Box::new(ActiveWithSecondShare {
      first: self.first.start()?,
      second: self.second.start()?,
    }))
  }

  fn start_and_complete(
    &self,
    client_share: &[u8],
  ) -> Result<CompletedKeyExchange, Error> {
    self.first.start_and_complete(client_share)
  }

  fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
    None
  }

  fn name(&self) -> NamedGroup {
    self.first.name()
  }

  fn usable_for_version(&self, version: ProtocolVersion) -> bool {
    self.first.usable_for_version(version)
  }
}

struct ActiveWithSecondShare {
  first: Box<dyn ActiveKeyExchange>,
  second: Box<dyn ActiveKeyExchange>,
}

impl ActiveKeyExchange for ActiveWithSecondShare {
  /// The server took the first group: the second exchange is dropped unused.
  fn complete(
    self: Box<Self>,
    peer_pub_key: &[u8],
  ) -> Result<SharedSecret, Error> {
    self.first.complete(peer_pub_key)
  }

  /// The second group's share, sent beside the first's.
  fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
    Some((self.second.group(), self.second.pub_key()))
  }

  /// The server took the second group: the first exchange is dropped unused.
  fn complete_hybrid_component(
    self: Box<Self>,
    peer_pub_key: &[u8],
  ) -> Result<SharedSecret, Error> {
    self.second.complete(peer_pub_key)
  }

  fn pub_key(&self) -> &[u8] {
    self.first.pub_key()
  }

  fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
    None
  }

  fn group(&self) -> NamedGroup {
    self.first.group()
  }
}

/// ring's random source and key loader, through what rustls exports (`rtci-crypto`'s ring
/// provider draws from ring's `SystemRandom`, as rustls's own did).
#[cfg(feature = "crypto-ring")]
#[derive(Debug)]
struct Ring;

#[cfg(feature = "crypto-ring")]
impl SecureRandom for Ring {
  fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
    crypto::providers::RingRandom
      .fill_secret(buf)
      .map_err(|_| GetRandomFailed)
  }
}

#[cfg(feature = "crypto-ring")]
impl KeyProvider for Ring {
  fn load_private_key(
    &self,
    key_der: PrivateKeyDer<'static>,
  ) -> Result<Arc<dyn SigningKey>, Error> {
    rustls::crypto::ring::sign::any_supported_type(&Zeroizing::new(key_der))
  }
}

/// The signature verification algorithms of rustls's ring provider (rustls 0.23.48,
/// `src/crypto/ring/mod.rs` `SUPPORTED_SIG_ALGS`, which rustls does not export): webpki's
/// ring algorithms, and the TLS signature schemes each verifies.
#[cfg(feature = "crypto-ring")]
static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms =
  WebPkiSupportedAlgorithms {
    all: &[
      webpki_algs::ECDSA_P256_SHA256,
      webpki_algs::ECDSA_P256_SHA384,
      webpki_algs::ECDSA_P384_SHA256,
      webpki_algs::ECDSA_P384_SHA384,
      webpki_algs::ED25519,
      webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
      webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
      webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
      webpki_algs::RSA_PKCS1_2048_8192_SHA256,
      webpki_algs::RSA_PKCS1_2048_8192_SHA384,
      webpki_algs::RSA_PKCS1_2048_8192_SHA512,
      webpki_algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
      webpki_algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
      webpki_algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
      // In TLS 1.2 the curve is not fixed by the scheme; in TLS 1.3 it is.
      (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[
          webpki_algs::ECDSA_P384_SHA384,
          webpki_algs::ECDSA_P256_SHA384,
        ],
      ),
      (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[
          webpki_algs::ECDSA_P256_SHA256,
          webpki_algs::ECDSA_P384_SHA256,
        ],
      ),
      (SignatureScheme::ED25519, &[webpki_algs::ED25519]),
      (
        SignatureScheme::RSA_PSS_SHA512,
        &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
      ),
      (
        SignatureScheme::RSA_PSS_SHA384,
        &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
      ),
      (
        SignatureScheme::RSA_PSS_SHA256,
        &[webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
      ),
      (
        SignatureScheme::RSA_PKCS1_SHA512,
        &[webpki_algs::RSA_PKCS1_2048_8192_SHA512],
      ),
      (
        SignatureScheme::RSA_PKCS1_SHA384,
        &[webpki_algs::RSA_PKCS1_2048_8192_SHA384],
      ),
      (
        SignatureScheme::RSA_PKCS1_SHA256,
        &[webpki_algs::RSA_PKCS1_2048_8192_SHA256],
      ),
    ],
  };
