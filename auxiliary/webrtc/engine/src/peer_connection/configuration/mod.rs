//! WebRTC peer connection configuration module.
//!
//! This module provides comprehensive configuration options for RTCPeerConnection,
//! including ICE servers, transport policies, bundling strategies, and engine settings.
//!
//! # Overview
//!
//! WebRTC connections require careful configuration to work across various network
//! topologies, NAT traversal scenarios, and media requirements. This module provides:
//!
//! - **ICE Configuration** - STUN/TURN server setup for NAT traversal
//! - **Transport Policies** - Control ICE candidate selection and RTCP multiplexing
//! - **Bundle Policies** - Media track bundling strategies
//! - **Certificates** - Custom DTLS certificates for peer authentication
//! - **Media Engine** - Codec and RTP extension configuration
//! - **Setting Engine** - Low-level transport and timing parameters
//! - **Interceptor Registry** - RTP/RTCP interceptor chain configuration (NACK, TWCC, Reports)
//!
//! # Quick Start
//!
//! ```
//! # use std::time::Instant;
//! use rtci::peer_connection::RTCPeerConnectionBuilder;
//! use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Simple configuration with STUN server
//! let peer_connection = RTCPeerConnectionBuilder::new()
//!     .with_configuration(
//!         RTCConfigurationBuilder::new()
//!             .with_ice_servers(vec![
//!                 RTCIceServer {
//!                     urls: vec!["stun:stun.l.google.com:19302".to_string()],
//!                     ..Default::default()
//!                 }
//!             ])
//!             .build()
//!     )
//!     .build(Instant::now())?;
//! # Ok(())
//! # }
//! ```
//!
//! # Configuration Examples
//!
//! ## STUN and TURN Servers
//!
//! ```
//! use rtci::peer_connection::configuration::RTCConfigurationBuilder;
//! use rtci::peer_connection::configuration::RTCIceServer;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = RTCConfigurationBuilder::new()
//!     .with_ice_servers(vec![
//!         // Public STUN server
//!         RTCIceServer {
//!             urls: vec!["stun:stun.l.google.com:19302".to_string()],
//!             ..Default::default()
//!         },
//!         // TURN server with authentication
//!         RTCIceServer {
//!             urls: vec!["turn:turn.example.com:3478".to_string()],
//!             username: "user".to_string(),
//!             credential: "password".to_string(),
//!             ..Default::default()
//!         },
//!     ])
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! ## Force TURN/Relay Only (Privacy Mode)
//!
//! ```
//! use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceTransportPolicy};
//! use rtci::peer_connection::configuration::RTCIceServer;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Only use TURN relays, hide local IP addresses
//! let config = RTCConfigurationBuilder::new()
//!     .with_ice_servers(vec![
//!         RTCIceServer {
//!             urls: vec!["turn:turn.example.com:3478".to_string()],
//!             username: "user".to_string(),
//!             credential: "password".to_string(),
//!             ..Default::default()
//!         },
//!     ])
//!     .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! ## Custom Certificate
//!
//! ```
//! use rtci::peer_connection::configuration::RTCConfigurationBuilder;
//! use rtci::peer_connection::certificate::RTCCertificate;
//! use rtci::crypto::{self, SignatureScheme};
//! use rtci::peer_connection::certificate::CertificateParams;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//!     let provider = crypto::default_provider()?;
//! // Generate custom certificate for peer identity
//! let certificate = RTCCertificate::generate(
//!     provider.crypto(),
//!     SignatureScheme::EcdsaP256Sha256,
//!     CertificateParams::new(vec!["localhost".to_owned()])?,
//! )?;
//!
//! let config = RTCConfigurationBuilder::new()
//!     .with_certificates(vec![certificate])
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! ## Bundle Policy Configuration
//!
//! ```
//! use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCBundlePolicy};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Only the first m= section of an initial offer carries a transport
//! let config = RTCConfigurationBuilder::new()
//!     .with_bundle_policy(RTCBundlePolicy::MustBundle)
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! ## RTCP Multiplexing
//!
//! ```
//! use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCRtcpMuxPolicy};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Require RTCP-mux (standard for modern WebRTC)
//! let config = RTCConfigurationBuilder::new()
//!     .with_rtcp_mux_policy(RTCRtcpMuxPolicy::Require)
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! ## Complete Configuration
//!
//! ```
//! use rtci::peer_connection::configuration::{
//!     RTCConfigurationBuilder,
//!     RTCBundlePolicy,
//!     RTCRtcpMuxPolicy,
//!     RTCIceTransportPolicy,
//! };
//! use rtci::peer_connection::configuration::RTCIceServer;
//! use rtci::peer_connection::certificate::RTCCertificate;
//! use rtci::crypto::{self, SignatureScheme};
//! use rtci::peer_connection::certificate::CertificateParams;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//!     let provider = crypto::default_provider()?;
//! let certificate = RTCCertificate::generate(
//!     provider.crypto(),
//!     SignatureScheme::EcdsaP256Sha256,
//!     CertificateParams::new(vec!["localhost".to_owned()])?,
//! )?;
//!
//! let config = RTCConfigurationBuilder::new()
//!     .with_ice_servers(vec![
//!         RTCIceServer {
//!             urls: vec!["stun:stun.l.google.com:19302".to_string()],
//!             ..Default::default()
//!         },
//!     ])
//!     .with_ice_transport_policy(RTCIceTransportPolicy::All)
//!     .with_bundle_policy(RTCBundlePolicy::MustBundle)
//!     .with_rtcp_mux_policy(RTCRtcpMuxPolicy::Require)
//!     .with_certificates(vec![certificate])
//!     .with_ice_candidate_pool_size(5)
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! # Configuration Policies
//!
//! ## Bundle Policy
//!
//! Controls how media tracks are bundled onto transports:
//!
//! - **Balanced** - Bundle audio/video separately if peer doesn't support bundling
//! - **MaxCompat** - Separate transports for each track (maximum compatibility)
//! - **MustBundle** - Only the first m= section of an initial offer carries a transport
//! - **MaxBundle** - The W3C name of `MustBundle` (RFC 9429 section 4.1.1 deprecates the name;
//!   the setting engine can have it ignored)
//!
//! ## ICE Transport Policy
//!
//! Controls which ICE candidates are used:
//!
//! - **All** - Use all candidates (host, srflx, relay) - default
//! - **Relay** - Only use TURN relays (hides IP addresses, privacy mode)
//!
//! ## RTCP Mux Policy
//!
//! Controls RTCP multiplexing:
//!
//! - **Negotiate** - Try to multiplex, fall back to separate ports
//! - **Require** - Require multiplexing (standard for WebRTC, recommended)
//!
//! # Specification
//!
//! * [W3C RTCConfiguration](https://www.w3.org/TR/webrtc/#rtcconfiguration-dictionary)
//! * [RFC 8834 - WebRTC Transports](https://datatracker.ietf.org/doc/html/rfc8834)
//! * [RFC 8445 - ICE](https://datatracker.ietf.org/doc/html/rfc8445)

use serde::Deserialize;
use serde::Serialize;
use shared::error::Error;
use shared::error::Result;

use crate::peer_connection::certificate::RTCCertificate;
pub use crate::peer_connection::transport::ice::server::RTCIceServer;

pub mod behaviour_profile;
pub(crate) mod bundle_policy;
pub(crate) mod ice_transport_policy;
pub mod interceptor_registry;
pub mod media_engine;
pub(crate) mod offer_answer_options;
pub mod remote_bitrate_limit;
pub(crate) mod rtcp_mux_policy;
pub(crate) mod sdp_semantics;
pub mod setting_engine;

pub use behaviour_profile::BehaviourProfile;
pub use bundle_policy::RTCBundlePolicy;
pub use ice_transport_policy::ICEGatherPolicy;
pub use ice_transport_policy::RTCIceTransportPolicy;
pub use offer_answer_options::RTCAnswerOptions;
pub use offer_answer_options::RTCOfferOptions;
pub use rtcp_mux_policy::RTCRtcpMuxPolicy;
pub use sdp_semantics::RTCSdpSemantics;

pub(crate) const UNSPECIFIED_STR: &str = "Unspecified";

/// Overwrites the TURN credentials of `servers` in place, before they are freed (the crate's
/// key-erasure rule, docs/key-erasure.md).
pub(crate) fn erase_ice_server_credentials(servers: &mut [RTCIceServer]) {
  for server in servers {
    zeroize::Zeroize::zeroize(&mut server.credential);
  }
}

/// webrtc-extensions section 16, `RTCConfigurationTargetLatency`: the latency class the
/// application targets. The User Agent "is expected to set up the network link" for it: with
/// "lowest" to optimise the connection latency (a SHOULD to use techniques like network slicing
/// where available), with "none" without trying to (perhaps for power instead). The engine
/// opens no link; the value is read by what does, such as `rtci-stream-driver`'s `PeerDriver`.
#[derive(
  Default, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RTCConfigurationTargetLatency {
  /// "lowest" (the default): set up the link to optimise latency.
  #[default]
  Lowest,
  /// "none": set up the link without trying to optimise latency.
  None,
}

/// A Configuration defines how peer-to-peer communication via PeerConnection
/// is established or re-established.
/// Configurations may be set up once and reused across multiple connections.
/// Configurations are treated as readonly. As long as they are unmodified,
/// they are safe for concurrent use.
///
/// ## Specifications
///
/// * [W3C]
///
/// [W3C]: https://w3c.github.io/webrtc-pc/#rtcconfiguration-dictionary
///
/// Serialization follows the W3C RTCConfiguration dictionary naming
/// (`iceServers`, `iceTransportPolicy`, etc.).  Certificates are **excluded**
/// from serialization because they contain private-key material; use
/// [`RTCCertificate::serialize_pem`] / [`RTCCertificate::from_pem`] to
/// persist them separately and re-attach via [`RTCConfigurationBuilder::with_certificates`].
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RTCConfiguration {
  /// ice_servers defines a slice describing servers available to be used by
  /// ICE, such as STUN and TURN servers.
  pub(crate) ice_servers: Vec<RTCIceServer>,

  /// ice_transport_policy indicates which candidates the ICEAgent is allowed
  /// to use.
  pub(crate) ice_transport_policy: RTCIceTransportPolicy,

  /// bundle_policy indicates which media-bundling policy to use when gathering
  /// ICE candidates.
  pub(crate) bundle_policy: RTCBundlePolicy,

  /// rtcp_mux_policy indicates which rtcp-mux policy to use when gathering ICE
  /// candidates.
  pub(crate) rtcp_mux_policy: RTCRtcpMuxPolicy,

  /// peer_identity sets the target peer identity for the PeerConnection.
  /// The PeerConnection will not establish a connection to a remote peer
  /// unless it can be successfully authenticated with the provided name.
  pub(crate) peer_identity: String,

  /// Certificates are excluded from both serialization and deserialization because
  /// they contain private-key material.  Persist them separately with
  /// `RTCCertificate::serialize_pem()` / `RTCCertificate::from_pem()` and re-attach
  /// via [`RTCConfigurationBuilder::with_certificates`].
  #[serde(skip)]
  pub(crate) certificates: Vec<RTCCertificate>,

  /// The size of the prefetched ICE pool (W3C 4.2.1 `iceCandidatePoolSize`; RFC 9429
  /// sections 3.5.4, 4.1.1): the ICE components the engine pre-gathers for before the first
  /// local description. 0 (the default, a MUST of RFC 9429 section 4.1.1) pre-gathers
  /// nothing.
  pub(crate) ice_candidate_pool_size: u8,

  /// webrtc-extensions 10.2 `rtpHeaderEncryptionPolicy` (Cryptex, RFC 9335), default
  /// "negotiate"; it cannot change after construction.
  pub(crate) rtp_header_encryption_policy:
    crate::peer_connection::cryptex::RTCRtpHeaderEncryptionPolicy,

  /// webrtc-extensions 13.2 `alwaysNegotiateDataChannels`, default false; it cannot change
  /// after construction.
  pub(crate) always_negotiate_data_channels: bool,

  /// webrtc-extensions 16 `targetLatency`, default "lowest".
  pub(crate) target_latency: RTCConfigurationTargetLatency,
}

impl RTCConfiguration {
  /// Returns the ICE servers configured for this peer connection.
  ///
  /// This is useful for ICE candidate gathering implementations that need
  /// to know which STUN/TURN servers to use.
  pub fn ice_servers(&self) -> &[RTCIceServer] {
    &self.ice_servers
  }

  /// Returns the ICE transport policy.
  ///
  /// This indicates which candidates the ICE agent is allowed to use.
  pub fn ice_transport_policy(&self) -> RTCIceTransportPolicy {
    self.ice_transport_policy
  }

  /// Returns the bundle policy.
  ///
  /// This indicates which media-bundling policy to use when gathering ICE candidates.
  pub fn bundle_policy(&self) -> RTCBundlePolicy {
    self.bundle_policy
  }

  /// Returns the RTCP mux policy.
  ///
  /// This indicates which RTCP-mux policy to use when gathering ICE candidates.
  pub fn rtcp_mux_policy(&self) -> RTCRtcpMuxPolicy {
    self.rtcp_mux_policy
  }

  /// webrtc-extensions 10.2 `rtpHeaderEncryptionPolicy`.
  pub fn rtp_header_encryption_policy(
    &self,
  ) -> crate::peer_connection::cryptex::RTCRtpHeaderEncryptionPolicy {
    self.rtp_header_encryption_policy
  }

  /// webrtc-extensions 13.2 `alwaysNegotiateDataChannels`.
  pub fn always_negotiate_data_channels(&self) -> bool {
    self.always_negotiate_data_channels
  }

  /// webrtc-extensions 16 `targetLatency` (default "lowest").
  pub fn target_latency(&self) -> RTCConfigurationTargetLatency {
    self.target_latency
  }

  /// Returns the peer identity.
  ///
  /// This is the target peer identity for the PeerConnection.
  /// The PeerConnection will not establish a connection to a remote peer
  /// unless it can be successfully authenticated with the provided name.
  pub fn peer_identity(&self) -> &str {
    &self.peer_identity
  }

  /// Returns the certificates configured for this peer connection.
  ///
  /// These certificates are used for DTLS authentication.
  pub fn certificates(&self) -> &[RTCCertificate] {
    &self.certificates
  }

  /// Returns the ICE candidate pool size.
  ///
  /// This describes the size of the prefetched ICE pool.
  pub fn ice_candidate_pool_size(&self) -> u8 {
    self.ice_candidate_pool_size
  }

  /// get_ice_servers side-steps the strict parsing mode of the ice package
  /// (as defined in https://datatracker.ietf.org/doc/html/rfc7064) by copying and then
  /// stripping any erroneous queries from "stun(s):" URLs before parsing.
  #[allow(clippy::assigning_clones)]
  fn get_ice_servers(&self) -> Vec<RTCIceServer> {
    let mut ice_servers = self.ice_servers.clone();

    for ice_server in &mut ice_servers {
      for raw_url in &mut ice_server.urls {
        if raw_url.starts_with("stun") {
          // strip the query from "stun(s):" if present
          let parts: Vec<&str> = raw_url.split('?').collect();
          *raw_url = parts[0].to_owned();
        }
      }
    }

    ice_servers
  }

  /// The constructor's checks (W3C webrtc-pc 4.4.1.1): the certificates have not expired,
  /// then "set the configuration" with no configuration before it
  /// ([`Self::set_the_configuration`]), the one validation `set_configuration` runs too.
  pub(crate) fn validate(&mut self) -> Result<()> {
    // <https://www.w3.org/TR/webrtc/#constructor> (step #3)
    if !self.certificates.is_empty() {
      // Wall-clock time to check X.509 certificate expiry (a test's fixed clock under a
      // deterministic source).
      let now = shared::time::wall_clock_now();
      for cert in &self.certificates {
        cert
          .expires
          .duration_since(now)
          .map_err(|_| Error::ErrCertificateExpired)?;
      }
    }
    self.set_the_configuration(None, false)
  }

  /// W3C webrtc-pc 4.4.1.5 "set the configuration", the checks and normalisation the
  /// constructor (`old` is `None`) and `set_configuration` (`old` is the connection's
  /// `[[Configuration]]`) share; nothing is stored here, so a refused configuration changes
  /// nothing.
  ///
  /// - With an `old` configuration, the members that cannot change: the certificates (the
  ///   same ones in the same order), `bundlePolicy`, `rtcpMuxPolicy`, the webrtc-extensions
  ///   10.2 / 13.2 policies, and `iceCandidatePoolSize` once a local description was set
  ///   (`local_description_was_set`): W3C `InvalidModificationError`.
  /// - `iceServers` truncated to [`MAX_ICE_SERVERS`], and each server run through
  ///   "validate an ICE server URL" (`SyntaxError`, or `InvalidAccessError` for TURN
  ///   credentials).
  pub(crate) fn set_the_configuration(
    &mut self,
    old: Option<&RTCConfiguration>,
    local_description_was_set: bool,
  ) -> Result<()> {
    if let Some(old) = old {
      // "the ECMAScript object represented by the value ... at index is not the same":
      // the same certificate and expiry.
      if self.certificates.len() != old.certificates.len()
        || self
          .certificates
          .iter()
          .zip(&old.certificates)
          .any(|(new, old)| new != old || new.expires != old.expires)
      {
        return Err(Error::ErrModifyingCertificates);
      }
      if self.bundle_policy != old.bundle_policy {
        return Err(Error::ErrModifyingBundlePolicy);
      }
      if self.rtcp_mux_policy != old.rtcp_mux_policy {
        return Err(Error::ErrModifyingRTCPMuxPolicy);
      }
      // webrtc-extensions 10.2 and 13.2: neither policy changes after construction.
      if self.rtp_header_encryption_policy != old.rtp_header_encryption_policy
        || self.always_negotiate_data_channels
          != old.always_negotiate_data_channels
      {
        return Err(Error::InvalidModificationError);
      }
      if self.ice_candidate_pool_size != old.ice_candidate_pool_size
        && local_description_was_set
      {
        return Err(Error::ErrModifyingICECandidatePoolSize);
      }
    }

    self.ice_servers.truncate(MAX_ICE_SERVERS);
    for server in &self.ice_servers {
      server.validate()?;
    }

    if self.ice_transport_policy == RTCIceTransportPolicy::Relay {
      let mut has_turn = false;
      for server in &self.get_ice_servers() {
        if server.urls()?.iter().any(|url| {
          url.scheme == ice::url::SchemeType::Turn
            || url.scheme == ice::url::SchemeType::Turns
        }) {
          has_turn = true;
          break;
        }
      }
      // Upstream (702ffbc0) rejects this configuration. The Brainwires fork only warns: an
      // application may allocate TURN itself and add relay candidates by hand, which a
      // relay-only policy still allows. The fork never narrows what it accepts; see FORK.md.
      if !has_turn {
        log::warn!(
          "Relay-only ICE transport policy configured, but no TURN/TURNS servers are \
                     available; only relay candidates the application adds itself can be used"
        );
      }
    }

    Ok(())
  }
}

/// The most ICE servers a configuration keeps; later ones are ignored (W3C webrtc-pc 4.2.1:
/// "Truncate iceServers to the maximum number of supported elements", which "MUST be at least
/// 32").
pub const MAX_ICE_SERVERS: usize = 32;

/// Builder for creating RTCConfiguration instances.
///
/// This registry provides a fluent API for configuring WebRTC peer connection settings:
/// - ICE servers (STUN/TURN) for NAT traversal
/// - Transport policies (which ICE candidates to use)
/// - Bundle and RTCP mux policies
/// - Custom DTLS certificates
/// - ICE candidate pool size
///
/// # Examples
///
/// ## Basic configuration with STUN
///
/// ```
/// use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = RTCConfigurationBuilder::new()
///     .with_ice_servers(vec![
///         RTCIceServer {
///             urls: vec!["stun:stun.l.google.com:19302".to_string()],
///             ..Default::default()
///         }
///     ])
///     .build();
/// # Ok(())
/// # }
/// ```
///
/// ## TURN server with credentials
///
/// ```
/// use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = RTCConfigurationBuilder::new()
///     .with_ice_servers(vec![
///         RTCIceServer {
///             urls: vec!["turn:turn.example.com:3478".to_string()],
///             username: "user".to_string(),
///             credential: "password".to_string(),
///             ..Default::default()
///         }
///     ])
///     .build();
/// # Ok(())
/// # }
/// ```
///
/// ## Relay-only (privacy mode)
///
/// ```
/// use rtci::peer_connection::configuration::{
///     RTCConfigurationBuilder,
///     RTCIceServer,
///     RTCIceTransportPolicy
/// };
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = RTCConfigurationBuilder::new()
///     .with_ice_servers(vec![
///         RTCIceServer {
///             urls: vec!["turn:turn.example.com:3478".to_string()],
///             username: "user".to_string(),
///             credential: "password".to_string(),
///             ..Default::default()
///         }
///     ])
///     .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
///     .build();
/// # Ok(())
/// # }
/// ```
///
/// ## Custom certificate
///
/// ```
/// use rtci::peer_connection::configuration::RTCConfigurationBuilder;
/// use rtci::peer_connection::certificate::RTCCertificate;
/// use rtci::crypto::{self, SignatureScheme};
/// use rtci::peer_connection::certificate::CertificateParams;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
///     let provider = crypto::default_provider()?;
/// let certificate = RTCCertificate::generate(
///     provider.crypto(),
///     SignatureScheme::EcdsaP256Sha256,
///     CertificateParams::new(vec!["localhost".to_owned()])?,
/// )?;
///
/// let config = RTCConfigurationBuilder::new()
///     .with_certificates(vec![certificate])
///     .build();
/// # Ok(())
/// # }
/// ```
#[derive(Default)]
pub struct RTCConfigurationBuilder(RTCConfiguration);

impl RTCConfigurationBuilder {
  /// Creates a new RTCConfigurationBuilder with default settings.
  ///
  /// Default values:
  /// - No ICE servers (local candidates only)
  /// - All ICE candidate types allowed
  /// - Balanced bundle policy
  /// - Required RTCP mux policy
  /// - No peer identity
  /// - Auto-generated certificates
  /// - ICE candidate pool size of 0
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::RTCConfigurationBuilder;
  ///
  /// let config = RTCConfigurationBuilder::new().build();
  /// ```
  pub fn new() -> Self {
    Self::default()
  }

  /// Sets the ICE servers for STUN and TURN.
  ///
  /// ICE servers are used for NAT traversal to establish peer-to-peer connectivity.
  /// Multiple servers can be provided for redundancy.
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
  ///
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_ice_servers(vec![
  ///         RTCIceServer {
  ///             urls: vec!["stun:stun.l.google.com:19302".to_string()],
  ///             ..Default::default()
  ///         },
  ///         RTCIceServer {
  ///             urls: vec!["turn:turn.example.com:3478".to_string()],
  ///             username: "user".to_string(),
  ///             credential: "pass".to_string(),
  ///             ..Default::default()
  ///         }
  ///     ])
  ///     .build();
  /// ```
  pub fn with_ice_servers(mut self, ice_servers: Vec<RTCIceServer>) -> Self {
    self.0.ice_servers = ice_servers;
    self
  }

  /// Sets the ICE transport policy.
  ///
  /// Controls which types of ICE candidates are allowed:
  /// - `All` (default): Use all candidate types (host, srflx, relay)
  /// - `Relay`: Only use TURN relay candidates (hides IP addresses)
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceTransportPolicy};
  ///
  /// // Privacy mode - only use TURN relays
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
  ///     .build();
  /// ```
  pub fn with_ice_transport_policy(
    mut self,
    ice_transport_policy: RTCIceTransportPolicy,
  ) -> Self {
    self.0.ice_transport_policy = ice_transport_policy;
    self
  }

  /// Sets the bundle policy.
  ///
  /// The policies of RFC 9429 section 4.1.1 are:
  /// - `Balanced` (the default): in an initial offer the second and later m= section of
  ///   each media type is bundle-only
  /// - `MaxCompat`: no m= section is bundle-only
  /// - `MustBundle`: every m= section but the first is bundle-only
  /// - `MaxBundle`: the W3C name of `MustBundle`; ignored with
  ///   `SettingEngineBuilder::with_max_bundle_as_must_bundle(false)`
  ///
  /// This engine has a single transport: all m= sections are bundled on one ICE/DTLS
  /// transport whatever the policy. See [`RTCBundlePolicy`].
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCBundlePolicy};
  ///
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_bundle_policy(RTCBundlePolicy::MustBundle)
  ///     .build();
  /// ```
  pub fn with_bundle_policy(mut self, bundle_policy: RTCBundlePolicy) -> Self {
    self.0.bundle_policy = bundle_policy;
    self
  }

  /// Sets the RTCP multiplexing policy.
  ///
  /// Controls whether RTCP is multiplexed with RTP:
  /// - `Negotiate`: Try to multiplex, fall back to separate ports
  /// - `Require` (default): Require multiplexing (standard for WebRTC)
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCRtcpMuxPolicy};
  ///
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_rtcp_mux_policy(RTCRtcpMuxPolicy::Require)
  ///     .build();
  /// ```
  pub fn with_rtcp_mux_policy(
    mut self,
    rtcp_mux_policy: RTCRtcpMuxPolicy,
  ) -> Self {
    self.0.rtcp_mux_policy = rtcp_mux_policy;
    self
  }

  /// Sets the target peer identity.
  ///
  /// If set, the peer connection will only connect to a remote peer that can be
  /// successfully authenticated with this identity.
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::RTCConfigurationBuilder;
  ///
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_peer_identitys("peer@example.com".to_string())
  ///     .build();
  /// ```
  pub fn with_peer_identitys(mut self, peer_identity: String) -> Self {
    self.0.peer_identity = peer_identity;
    self
  }

  /// Sets custom DTLS certificates.
  ///
  /// If not provided, certificates are auto-generated. Providing certificates allows
  /// for consistent peer identity across connections.
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::RTCConfigurationBuilder;
  /// use rtci::peer_connection::certificate::RTCCertificate;
  /// use rtci::crypto::{self, SignatureScheme};
  /// use rtci::peer_connection::certificate::CertificateParams;
  ///
  /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
  ///     let provider = crypto::default_provider()?;
  /// let certificate = RTCCertificate::generate(
  ///     provider.crypto(),
  ///     SignatureScheme::EcdsaP256Sha256,
  ///     CertificateParams::new(vec!["localhost".to_owned()])?,
  /// )?;
  ///
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_certificates(vec![certificate])
  ///     .build();
  /// # Ok(())
  /// # }
  /// ```
  pub fn with_certificates(
    mut self,
    certificates: Vec<RTCCertificate>,
  ) -> Self {
    self.0.certificates = certificates;
    self
  }

  /// Sets the ICE candidate pool size (W3C webrtc-pc 4.2.1 `iceCandidatePoolSize`, RFC 9429
  /// sections 3.5.4 and 4.1.1): the number of ICE components to pre-gather candidates for
  /// before the first `set_local_description`. The default, 0, pre-gathers nothing (RFC 9429
  /// section 4.1.1: "this MUST only occur upon application request, and therefore the
  /// default candidate pool size MUST be zero").
  ///
  /// With a non-zero size the engine gathers what it gathers itself for the connection's
  /// first ICE component before any local description: the TURN allocations (which without
  /// a pool wait for the local description) and the server-reflexive candidates, from the
  /// UDP host candidates the application has added. The engine has no sockets, so the
  /// application adds its host candidates right after building the connection (or after the
  /// `set_configuration` that sets the size), before `set_local_description`; the engine
  /// holds every candidate gathered then, the host candidates included, and hands them out
  /// (`OnIceCandidateEvent`) at once when the first local description is set, after the
  /// gathering state's move to "gathering" (RFC 9429 section 3.5.4). Measured in virtual
  /// time (`tests/ice_candidate_pool.rs`): the server-reflexive and relayed candidates
  /// arrive with the description instead of one and two round trips to the servers after
  /// it. Until then the pooled server-reflexive bindings are kept alive with a Binding
  /// every 15 s (as every server-reflexive binding is until ICE completes) and the
  /// allocations refreshed; pooling holds TURN server resources for that
  /// time (section 3.5.4's note).
  ///
  /// Before the first local description a new size takes effect at once (a size of 0
  /// deletes the pooled allocations), new STUN / TURN servers discard the pooled
  /// candidates and gather anew from them, and a new candidate policy filters the pool
  /// (RFC 9429 section 4.1.18); after it, a different size is refused
  /// (`ErrModifyingICECandidatePoolSize`). The pool serves the first offer/answer exchange
  /// only, and an answer discards what the first description did not use (section 5.11).
  /// **Limit: one component.** The pool pre-gathers for the connection's first transport
  /// only, whatever the size above 0. With `max-bundle` (or a description that bundles
  /// every section) that is the only transport. The second and later components (the
  /// transports `balanced` or `max-compat` give further m= sections) gather from
  /// `set_local_description` on, as RFC 9429 section 3.5.4 allows when the pool is
  /// depleted: "If the pool becomes depleted, either because a larger-than-expected number
  /// of ICE components are used or because the pool has not had enough time to gather
  /// candidates, the remaining candidates are gathered as usual." Those transports exist
  /// only once `create_offer` or a remote offer made them, and the application has no handle
  /// to give them host candidates before that. See the module documentation of
  /// `candidate_pool`.
  ///
  /// Without a pool (size 0) the engine sends nothing to a STUN or TURN server before the
  /// first local description, whatever host candidates the application adds before it
  /// (`SettingEngineBuilder::with_gathering_before_local_description` lets the STUN
  /// requests go earlier); the candidates the engine gathers are surfaced only once a local
  /// description represents their ICE generation (W3C webrtc-pc 5.6).
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::RTCConfigurationBuilder;
  ///
  /// let config = RTCConfigurationBuilder::new()
  ///     .with_ice_candidate_pool_size(5)
  ///     .build();
  /// ```
  pub fn with_ice_candidate_pool_size(
    mut self,
    ice_candidate_pool_size: u8,
  ) -> Self {
    self.0.ice_candidate_pool_size = ice_candidate_pool_size;
    self
  }

  /// Sets `rtpHeaderEncryptionPolicy` (webrtc-extensions 10.2; default "negotiate").
  pub fn with_rtp_header_encryption_policy(
    mut self,
    policy: crate::peer_connection::cryptex::RTCRtpHeaderEncryptionPolicy,
  ) -> Self {
    self.0.rtp_header_encryption_policy = policy;
    self
  }

  /// Sets `alwaysNegotiateDataChannels` (webrtc-extensions 13.2; default false).
  pub fn with_always_negotiate_data_channels(mut self, always: bool) -> Self {
    self.0.always_negotiate_data_channels = always;
    self
  }

  /// Sets `targetLatency` (webrtc-extensions 16; default "lowest").
  pub fn with_target_latency(
    mut self,
    target_latency: RTCConfigurationTargetLatency,
  ) -> Self {
    self.0.target_latency = target_latency;
    self
  }

  /// Builds the RTCConfiguration.
  ///
  /// Creates an immutable configuration that can be used to create a peer connection.
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::peer_connection::configuration::RTCConfigurationBuilder;
  ///
  /// let config = RTCConfigurationBuilder::new().build();
  /// ```
  pub fn build(self) -> RTCConfiguration {
    self.0
  }
}

#[cfg(test)]
mod test {
  use super::*;

  #[test]
  fn test_configuration_get_iceservers() {
    {
      let expected_server_str = "stun:stun.l.google.com:19302";
      let cfg = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
          urls: vec![expected_server_str.to_owned()],
          ..Default::default()
        }])
        .build();

      let parsed_urls = cfg.get_ice_servers();
      assert_eq!(parsed_urls[0].urls[0], expected_server_str);
    }

    {
      // ignore the fact that stun URLs shouldn't have a query
      let server_str = "stun:global.stun.twilio.com:3478?transport=udp";
      let expected_server_str = "stun:global.stun.twilio.com:3478";
      let cfg = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
          urls: vec![server_str.to_owned()],
          ..Default::default()
        }])
        .build();

      let parsed_urls = cfg.get_ice_servers();
      assert_eq!(parsed_urls[0].urls[0], expected_server_str);
    }
  }

  #[test]
  fn test_configuration_validate_relay_policy() {
    // Relay policy with no ICE servers is accepted (with a warning) by the Brainwires fork:
    // the application may add relay candidates it allocated itself.
    let mut cfg = RTCConfigurationBuilder::new()
      .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
      .build();
    assert!(cfg.validate().is_ok());

    // Relay policy with STUN server only is accepted the same way
    let mut cfg = RTCConfigurationBuilder::new()
      .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
      .with_ice_servers(vec![RTCIceServer {
        urls: vec!["stun:stun.l.google.com:19302".to_owned()],
        ..Default::default()
      }])
      .build();
    assert!(cfg.validate().is_ok());

    // Relay policy with TURN server should pass validation
    let mut cfg = RTCConfigurationBuilder::new()
      .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
      .with_ice_servers(vec![RTCIceServer {
        urls: vec!["turn:turn.example.com:3478".to_owned()],
        username: "user".to_owned(),
        credential: "pass".to_owned(),
      }])
      .build();
    assert!(cfg.validate().is_ok());
  }

  #[test]
  fn test_configuration_json_round_trip() {
    // Build a config with a non-empty certificates vec so we can prove
    // that serde(skip) actually omits them from the JSON output.
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
      .expect("generate key pair");
    let cert = RTCCertificate::from_key_pair(kp).expect("create certificate");

    let original = RTCConfigurationBuilder::new()
      .with_ice_servers(vec![RTCIceServer {
        urls: vec!["stun:stun.l.google.com:19302".to_owned()],
        ..Default::default()
      }])
      .with_ice_transport_policy(RTCIceTransportPolicy::All)
      .with_bundle_policy(RTCBundlePolicy::MaxBundle)
      .with_rtcp_mux_policy(RTCRtcpMuxPolicy::Require)
      .with_certificates(vec![cert])
      .build();

    // Confirm our original actually carries a certificate
    assert_eq!(original.certificates.len(), 1);

    let json = serde_json::to_string(&original).expect("serialize");

    // Validate camelCase keys and values via structured parsing
    let value: serde_json::Value =
      serde_json::from_str(&json).expect("parse json");
    assert_eq!(
      value["iceServers"][0]["urls"][0],
      serde_json::Value::String("stun:stun.l.google.com:19302".to_owned())
    );
    assert_eq!(
      value["iceTransportPolicy"],
      serde_json::Value::String("all".to_owned())
    );
    assert_eq!(
      value["bundlePolicy"],
      serde_json::Value::String("max-bundle".to_owned())
    );
    assert_eq!(
      value["rtcpMuxPolicy"],
      serde_json::Value::String("require".to_owned())
    );

    // Certificates must NOT appear in the serialized JSON
    assert!(
      value.get("certificates").is_none(),
      "certificates should be omitted from JSON (serde skip)"
    );

    // Deserialize back and verify round-trip fidelity
    let restored: RTCConfiguration =
      serde_json::from_str(&json).expect("deserialize");
    assert_eq!(restored.ice_servers.len(), 1);
    assert_eq!(
      restored.ice_servers[0].urls[0],
      "stun:stun.l.google.com:19302"
    );
    assert_eq!(restored.ice_transport_policy, RTCIceTransportPolicy::All);
    assert_eq!(restored.bundle_policy, RTCBundlePolicy::MaxBundle);
    assert_eq!(restored.rtcp_mux_policy, RTCRtcpMuxPolicy::Require);
    // certificates are skipped during both serialization and deserialization
    assert!(restored.certificates.is_empty());
  }

  #[test]
  fn test_configuration_json_partial_deserialize() {
    // Only iceServers provided — all other fields should get defaults
    let json = r#"{"iceServers":[{"urls":["stun:stun.l.google.com:19302"]}]}"#;
    let config: RTCConfiguration =
      serde_json::from_str(json).expect("partial deserialize");
    assert_eq!(config.ice_servers.len(), 1);
    assert_eq!(
      config.ice_servers[0].urls[0],
      "stun:stun.l.google.com:19302"
    );
    // Fields not present in JSON take the dictionary's defaults (W3C webrtc-pc 4.2.1:
    // iceTransportPolicy "all", bundlePolicy "balanced", rtcpMuxPolicy "require"), and
    // the configuration serialises them by those names.
    assert_eq!(config.ice_transport_policy, RTCIceTransportPolicy::All);
    assert_eq!(config.bundle_policy, RTCBundlePolicy::Balanced);
    assert_eq!(config.rtcp_mux_policy, RTCRtcpMuxPolicy::Require);
    let json = serde_json::to_value(RTCConfigurationBuilder::new().build())
      .expect("json");
    assert_eq!(json["iceTransportPolicy"], "all");
    assert_eq!(json["bundlePolicy"], "balanced");
    assert_eq!(json["rtcpMuxPolicy"], "require");
    assert!(config.certificates.is_empty());
    assert_eq!(config.ice_candidate_pool_size, 0);
  }

  /// webrtc-extensions section 16: `partial dictionary RTCConfiguration {
  /// RTCConfigurationTargetLatency targetLatency = "lowest"; }`, with the enum values
  /// "lowest" and "none". The member defaults to "lowest" (built and deserialised without
  /// it), serialises by its W3C name and values, and keeps what the builder sets.
  #[test]
  fn webrtc_ext_16_1_target_latency_defaults_to_lowest_and_takes_none() {
    let built = RTCConfigurationBuilder::new().build();
    assert_eq!(
      built.target_latency(),
      RTCConfigurationTargetLatency::Lowest
    );
    let json = serde_json::to_value(&built).expect("json");
    assert_eq!(json["targetLatency"], "lowest");
    let parsed: RTCConfiguration =
      serde_json::from_str("{}").expect("empty dictionary");
    assert_eq!(
      parsed.target_latency(),
      RTCConfigurationTargetLatency::Lowest
    );
    let none = RTCConfigurationBuilder::new()
      .with_target_latency(RTCConfigurationTargetLatency::None)
      .build();
    assert_eq!(none.target_latency(), RTCConfigurationTargetLatency::None);
    assert_eq!(
      serde_json::to_value(&none).expect("json")["targetLatency"],
      "none"
    );
    let parsed: RTCConfiguration =
      serde_json::from_str(r#"{"targetLatency":"none"}"#).expect("none");
    assert_eq!(parsed.target_latency(), RTCConfigurationTargetLatency::None);
  }
}
