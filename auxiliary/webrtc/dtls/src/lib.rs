#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![forbid(unsafe_code)]
#![allow(dead_code)]

//! DTLS 1.2 for the Sans-I/O WebRTC stack.
//!
//! An implementation of Datagram Transport Layer Security ([RFC 6347]) with the extensions
//! WebRTC requires: DTLS-SRTP key export ([RFC 5764]), extended master secret
//! ([RFC 7627]), and elliptic-curve cipher suites ([RFC 4492], [RFC 5289]). It secures the
//! media and data-channel path: SRTP keying material comes out of the DTLS handshake, and
//! SCTP data channels run over the DTLS association itself.
//!
//! # Structure
//!
//! * [`endpoint`] — the Sans-I/O entry point: feed it datagrams, poll it for the datagrams
//!   it wants to send and the events it produces. No sockets, no timers of its own.
//! * [`config`] — certificates, cipher-suite and curve preferences, the client/server role,
//!   and the SRTP protection profiles to negotiate.
//! * [`handshake`], [`flight`], [`state`] — the handshake message types and the flight state
//!   machine that drives them, including retransmission.
//! * [`cipher_suite`], [`crypto`], [`curve`], [`signature_hash_algorithm`] — the
//!   cryptographic primitives and the negotiated-suite abstraction.
//! * [`extension`] — the ClientHello/ServerHello extensions, including `use_srtp` and SNI.
//! * [`alert`], [`content`], [`record_layer`] — the record layer and its content types.
//!
//! # Key material
//!
//! Every struct holding secret key material derives `Zeroize` and `ZeroizeOnDrop`, or holds
//! each secret in a type that does (`rtci_crypto::SecretVec`, `zeroize::Zeroizing`), and
//! key material is never built in a buffer that grows (a growing `Vec` frees its old allocation
//! as it is). What a provider's own objects keep is the provider's to erase: the ring provider
//! does not erase its AES-GCM, ChaCha20-Poly1305 and header-protection keys, the AWS-LC
//! provider does. `docs/key-erasure.md` lists every secret, where it lives and which test
//! checks it.
//!
//! # Example
//!
//! A WebRTC handshake is configured with a self-signed certificate and the SRTP profiles to
//! negotiate through `use_srtp`; the keys for those profiles are then exported from the
//! completed handshake rather than signalled:
//!
//! ```
//! use rtci_dtls::config::{ConfigBuilder, ExtendedMasterSecretType};
//! use rtci_dtls::extension::extension_use_srtp::SrtpProtectionProfile;
//!
//! let builder = ConfigBuilder::default()
//!     .with_srtp_protection_profiles(vec![
//!         SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
//!         SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
//!     ])
//!     .with_extended_master_secret(ExtendedMasterSecretType::Require);
//! # let _ = builder;
//! ```
//!
//! # Session resumption
//!
//! Off unless configured ([`session`]). DTLS 1.3 resumes with tickets and a new (EC)DHE
//! exchange (`psk_dhe_ke`), which keeps forward secrecy. DTLS 1.2 resumes too, by default,
//! as soon as tickets, a session cache or a session store are configured, and that is a
//! different trade: a resumed DTLS 1.2 association runs no key exchange, and an RFC 5077
//! ticket is the master secret sealed under the server's ticket key, so there is no forward
//! secrecy against the ticket key, the cache or the store.
//! [`ConfigBuilder::with_dtls12_resumption`](config::ConfigBuilder::with_dtls12_resumption)`(false)`
//! takes DTLS 1.2 out of resumption; see the notes on
//! [`ConfigBuilder`](config::ConfigBuilder#session-resumption-and-forward-secrecy).
//!
//! A peer-certificate check
//! ([`ConfigBuilder::with_verify_peer_certificate`](config::ConfigBuilder::with_verify_peer_certificate))
//! runs again on the certificates a resumption carries, and is not called for a DTLS 1.3
//! external PSK handshake, which has no certificate and authenticates by the key (RFC 8446
//! section 4.2.11).
//!
//! Most applications do not depend on this crate directly — the
//! [`rtci`](https://docs.rs/rtci) crate drives it as one layer of the peer-connection
//! pipeline.
//!
//! [RFC 6347]: https://datatracker.ietf.org/doc/html/rfc6347
//! [RFC 5764]: https://datatracker.ietf.org/doc/html/rfc5764
//! [RFC 7627]: https://datatracker.ietf.org/doc/html/rfc7627
//! [RFC 4492]: https://datatracker.ietf.org/doc/html/rfc4492
//! [RFC 5289]: https://datatracker.ietf.org/doc/html/rfc5289

/// The crypto provider API.
///
/// Re-exported because this crate's public constructors take an `Arc<dyn RTCCryptoProvider>`,
/// which a caller must be able to name without adding — and version-matching — a direct
/// `rtci-crypto` dependency. Named `crypto_provider` here because this crate already has its own
/// [`crypto`] module for DTLS record ciphers and certificates.
pub use ::crypto as crypto_provider;

/// Alert records: fatal errors and the orderly `close_notify`.
pub mod alert;
/// Application data records — the payload DTLS carries once the handshake completes.
pub mod application_data;
/// The ChangeCipherSpec record, which switches a side over to the negotiated keys.
pub mod change_cipher_spec;
/// The negotiable cipher suites and the [`CipherSuite`] trait they
/// implement.
pub mod cipher_suite;
/// Certificate types a server may request from a client.
pub mod client_certificate_type;
/// The compression-methods field. DTLS in WebRTC always negotiates null compression.
pub mod compression_methods;
pub mod config;
/// Connection state shared across the handshake and record layers.
pub mod conn;
/// Record content types: handshake, alert, change-cipher-spec and application data.
pub mod content;
pub(crate) mod cookie;
pub mod crypto;
/// Elliptic curves and the key-exchange values exchanged over them.
pub mod curve;
pub(crate) mod dtls13;
/// The Sans-I/O entry point: feed it datagrams, poll it for output and events.
pub mod endpoint;
/// ClientHello and ServerHello extensions, including `use_srtp` and SNI.
pub mod extension;
/// The flight state machine, which drives the handshake and its retransmissions.
pub mod flight;
/// Reassembly of handshake messages fragmented across datagrams.
pub mod fragment_buffer;
/// The checks the fuzz targets in `fuzz/` run, shared with the replay test of
/// `fuzz/regressions/`. Built with `cfg(fuzzing)` (cargo-fuzz) or for this crate's tests; not
/// part of the supported API.
#[cfg(any(fuzzing, test))]
#[doc(hidden)]
pub mod fuzz_oracles;
/// Entry points for stateful fuzz targets. Gated behind `cfg(fuzzing)`; not part of the
/// supported API.
#[cfg(all(
  fuzzing,
  any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")
))]
pub mod fuzzing;
pub mod handshake;
/// Handshake orchestration: state, roles and the verification callbacks.
pub mod handshaker;
/// The pseudo-random function that expands the master secret into keys.
pub mod prf;
/// The record layer: framing, sequence numbers and epochs.
pub mod record_layer;
/// DTLS 1.2 session resumption (RFC 5246 section 7.3, RFC 5077, RFC 7627 section 5.3).
pub(crate) mod resumption;
/// The engine's rustls `CryptoProvider`s and key exchange groups: on the ring backend, with
/// the X25519MLKEM768 and SecP384r1MLKEM1024 key exchanges of `rtci-crypto`'s ring provider;
/// on aws-lc-rs, SecP384r1MLKEM1024 from `rtci-crypto`'s aws-lc-rs provider beside rustls's
/// own groups.
#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
pub mod rustls_provider;
pub mod session;
/// Signature and hash algorithm pairs, as negotiated for certificate verification.
pub mod signature_hash_algorithm;
/// The negotiated connection state: keys, sequence numbers and peer identity.
pub mod state;

use cipher_suite::*;
use extension::extension_use_srtp::SrtpProtectionProfile;

pub(crate) fn find_matching_srtp_profile(
  a: &[SrtpProtectionProfile],
  b: &[SrtpProtectionProfile],
) -> Result<SrtpProtectionProfile, ()> {
  for a_profile in a {
    for b_profile in b {
      if a_profile == b_profile {
        return Ok(*a_profile);
      }
    }
  }
  Err(())
}

/// The profile a server answers a client's `use_srtp` with (RFC 5764 section 4.1.1): the first
/// of the server's own profiles that the client offered when `server_preference` is set
/// (`ConfigBuilder::with_srtp_server_preference`), else the first of the client's that the
/// server supports. Either way one the client offered.
pub(crate) fn select_srtp_profile(
  client: &[SrtpProtectionProfile],
  server: &[SrtpProtectionProfile],
  server_preference: bool,
) -> Result<SrtpProtectionProfile, ()> {
  if server_preference {
    find_matching_srtp_profile(server, client)
  } else {
    find_matching_srtp_profile(client, server)
  }
}

pub(crate) fn find_matching_cipher_suite(
  a: &[CipherSuiteId],
  b: &[CipherSuiteId],
) -> Result<CipherSuiteId, ()> {
  for a_suite in a {
    for b_suite in b {
      if a_suite == b_suite {
        return Ok(*a_suite);
      }
    }
  }
  Err(())
}
