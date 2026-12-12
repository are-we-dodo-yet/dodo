use std::fmt;

use shared::error::Error;

use super::flight3::*;
use super::*;
use crate::cipher_suite::CipherSuiteId;
use crate::compression_methods::*;
use crate::config::*;
use crate::conn::*;
use crate::content::*;
use crate::extension::extension_server_name::*;
use crate::extension::extension_supported_elliptic_curves::*;
use crate::extension::extension_supported_point_formats::*;
use crate::extension::extension_supported_signature_algorithms::*;
use crate::extension::extension_use_extended_master_secret::*;
use crate::extension::extension_use_srtp::*;
use crate::extension::renegotiation_info::ExtensionRenegotiationInfo;
use crate::extension::*;
use crate::handshake::handshake_message_client_hello::*;
use crate::handshake::*;
use crate::record_layer::record_layer_header::*;
use crate::record_layer::*;

#[derive(Debug, PartialEq)]
pub(crate) struct Flight1;

impl fmt::Display for Flight1 {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Flight 1")
  }
}

impl Flight for Flight1 {
  fn parse(
    &self,
    //tx: &mut mpsc::Sender<mpsc::Sender<()>>,
    state: &mut State,
    cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Box<dyn Flight>, (Option<Alert>, Option<Error>)> {
    // HelloVerifyRequest can be skipped by the server,
    // so allow ServerHello during flight1 also
    let (seq, msgs) = match cache.full_pull_map(
      state.handshake_recv_sequence,
      &[
        HandshakeCachePullRule {
          typ: HandshakeType::HelloVerifyRequest,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: true,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::ServerHello,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: true,
        },
      ],
    ) {
      // No valid message received. Keep reading
      Ok((seq, msgs)) => (seq, msgs),
      Err(_) => return Err((None, None)),
    };

    if msgs.contains_key(&HandshakeType::ServerHello) {
      // Flight1 and flight2 were skipped.
      // Parse as flight3.
      let flight3 = Flight3 {};
      return flight3.parse(/*tx,*/ state, cache, cfg);
    }

    if let Some(message) = msgs.get(&HandshakeType::HelloVerifyRequest) {
      // DTLS 1.2 clients must not assume that the server will use the protocol version
      // specified in HelloVerifyRequest message. RFC 6347 Section 4.2.1
      let h = match message {
        HandshakeMessage::HelloVerifyRequest(h) => h,
        _ => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::InternalError,
            }),
            None,
          ));
        }
      };

      if h.version != PROTOCOL_VERSION1_0 && h.version != PROTOCOL_VERSION1_2 {
        return Err((
          Some(Alert {
            alert_level: AlertLevel::Fatal,
            alert_description: AlertDescription::ProtocolVersion,
          }),
          Some(Error::ErrUnsupportedProtocolVersion),
        ));
      }

      state.v12_hs_mut().cookie.clone_from(&h.cookie);
      state.handshake_recv_sequence = seq;
      Ok(Box::new(Flight3 {}))
    } else {
      // Neither a HelloVerifyRequest nor a ServerHello has arrived yet: a handshake
      // record that delivered nothing (a fragment, or one that was discarded) is no
      // reason for an alert. This used to answer any such record, which anyone can send
      // from the server's address, with a fatal internal_error that ended the handshake.
      Err((None, None))
    }
  }

  fn generate(
    &self,
    state: &mut State,
    _cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Vec<Packet>, (Option<Alert>, Option<Error>)> {
    state.local_epoch = 0;
    state.remote_epoch = 0;

    state.named_curve = DEFAULT_NAMED_CURVE;
    if let Some(hs) = &mut state.v12_hs {
      hs.cookie = vec![];
    }
    if let Err(error) = state.local_random.populate(cfg.provider().random()) {
      return Err((None, Some(error)));
    }

    // DTLS 1.3 is offered in the same ClientHello (RFC 9147 section 5.3): its suites
    // ahead of the DTLS 1.2 ones, and supported_versions and key_share among the
    // extensions. The key shares are kept until the server has answered.
    state.tls13_offer = None;
    let early_data = state
      .v12_hs
      .as_deref_mut()
      .map_or_else(Vec::new, |hs| std::mem::take(&mut hs.early_data));
    if cfg.supports_dtls13() {
      match crate::dtls13::hello::ClientOffer::new(
        cfg,
        state.clock,
        &early_data,
      ) {
        Ok(offer) => state.tls13_offer = Some(Box::new(offer)),
        Err(error) => return Err((None, Some(error))),
      }
    }
    // RFC 9146 section 3: the connection id this client wants in the records it
    // receives. A ClientHello that also offers DTLS 1.3 carries one extension for both
    // versions (RFC 9147 section 5.1), the one of that offer.
    let cid_offer = match &state.tls13_offer {
      Some(offer) => offer.connection_id.clone(),
      None => cfg.connection_id_offer(),
    };
    if cid_offer.is_some() || state.v12_hs.is_some() {
      state.v12_hs_mut().connection_id_offer = cid_offer;
    }
    state.local_connection_id = None;
    state.remote_connection_id = None;
    // RFC 5246 7.4.1.2, RFC 5077 section 3.2: the DTLS 1.2 session to resume, if there is
    // one, and the request for a ticket. (A ClientHello that also offers DTLS 1.3 carries
    // the session id as its legacy_session_id, RFC 9147 section 5.3.)
    if let Err(error) = crate::resumption::client_offer(state, cfg) {
      return Err((None, Some(error)));
    }
    let extensions = client_hello_extensions(
      cfg,
      state.tls13_offer.as_deref(),
      state
        .v12_hs()
        .and_then(|hs| hs.connection_id_offer.as_deref()),
      state
        .v12_hs()
        .and_then(|hs| hs.session_ticket_offer.as_deref()),
    );

    let mut client_hello = HandshakeMessageClientHello {
      version: PROTOCOL_VERSION1_2,
      random: state.local_random.clone(),
      session_id: state
        .v12_hs()
        .map_or_else(Vec::new, |hs| hs.session_id.clone()),
      cookie: state.v12_hs().map_or_else(Vec::new, |hs| hs.cookie.clone()),

      cipher_suites: client_hello_cipher_suites(cfg),
      compression_methods: default_compression_methods(),
      extensions,
    };
    if let Err(error) =
      bind_client_hello(cfg, state.tls13_offer.as_deref(), &mut client_hello)
    {
      return Err((None, Some(error)));
    }
    // RFC 9147 section 6.1: the 0-RTT data, in epoch 1, goes out after the ClientHello.
    if let Some(hs) = &mut state.v12_hs {
      hs.early_datagrams.clear();
    }
    state.early_data_accepted = None;
    if let Some(offer) = &state.tls13_offer
      && let (Some(data), Some(psk)) = (&offer.early_data, offer.psks.first())
    {
      let mut body = vec![];
      let record = client_hello.marshal(&mut body).and_then(|()| {
        crate::dtls13::psk::early_data_record(
          cfg.provider().crypto(),
          psk,
          &body,
          data,
        )
      });
      match record {
        Ok(record) => {
          state
            .v12_hs_mut()
            .early_datagrams
            .push(bytes::BytesMut::from(&record[..]));
          state.early_data_accepted = Some(false);
        }
        Err(error) => return Err((None, Some(error))),
      }
    }

    Ok(vec![Packet {
      record: RecordLayer::new(
        PROTOCOL_VERSION1_2,
        0,
        Content::Handshake(Handshake::new(HandshakeMessage::ClientHello(
          client_hello,
        ))),
      ),
      should_encrypt: false,
      reset_local_sequence_number: false,
    }])
  }
}

/// The extensions of this client's ClientHello: the same in the first one and in the one that
/// answers HelloVerifyRequest (RFC 6347 4.2.1), and the set a ServerHello's extensions are
/// checked against (RFC 5246 7.4.1.4).
pub(crate) fn client_hello_extensions(
  cfg: &HandshakeConfig,
  tls13_offer: Option<&crate::dtls13::hello::ClientOffer>,
  connection_id: Option<&[u8]>,
  session_ticket: Option<&[u8]>,
) -> Vec<Extension> {
  let mut extensions = vec![
    Extension::SupportedSignatureAlgorithms(
      ExtensionSupportedSignatureAlgorithms {
        signature_hash_algorithms: cfg.local_signature_schemes.clone(),
      },
    ),
    // RFC 5746 3.4: empty in an initial handshake. The signalling suite is not sent as
    // well.
    Extension::RenegotiationInfo(ExtensionRenegotiationInfo::default()),
  ];

  if cfg.local_psk_callback.is_none() {
    extensions.extend_from_slice(&[
      Extension::SupportedEllipticCurves(ExtensionSupportedEllipticCurves {
        // With DTLS 1.3 offered the list has its groups too (the hybrid one); a
        // DTLS 1.2 server takes the first curve of it that it knows.
        elliptic_curves: if tls13_offer.is_some() {
          cfg.local_tls13_groups.clone()
        } else {
          cfg.local_named_curves.clone()
        },
      }),
      Extension::SupportedPointFormats(ExtensionSupportedPointFormats {
        point_formats: vec![ELLIPTIC_CURVE_POINT_FORMAT_UNCOMPRESSED],
      }),
    ]);
  }

  if !cfg.local_srtp_protection_profiles.is_empty() {
    extensions.push(Extension::UseSrtp(ExtensionUseSrtp {
      protection_profiles: cfg.local_srtp_protection_profiles.clone(),
      mki: vec![],
    }));
  }

  if cfg.extended_master_secret == ExtendedMasterSecretType::Request
    || cfg.extended_master_secret == ExtendedMasterSecretType::Require
  {
    extensions.push(Extension::UseExtendedMasterSecret(
      ExtensionUseExtendedMasterSecret { supported: true },
    ));
  }

  if let Some(host_name) = sni_host_name(&cfg.server_name) {
    extensions.push(Extension::ServerName(ExtensionServerName {
      server_name: host_name.to_owned(),
    }));
  }

  // RFC 7301 section 3.1: the application protocols this client offers, in its order of
  // preference.
  if !cfg.alpn_protocols.is_empty() {
    extensions.push(Extension::alpn(&cfg.alpn_protocols));
  }

  // RFC 5077 section 3.2: a ticket to resume with, or nothing to ask for one. Ahead of the
  // DTLS 1.3 extensions, whose pre_shared_key is the last of all (RFC 8446 section 4.2.11).
  if let Some(session_ticket) = session_ticket {
    extensions
      .push(crate::resumption::session_ticket_extension(session_ticket));
  }

  if let Some(offer) = tls13_offer {
    // Its connection_id, when it has one, is `connection_id`.
    extensions.extend(offer.extensions(cfg));
  } else if let Some(connection_id) = connection_id {
    extensions.push(Extension::connection_id(connection_id));
  }

  extensions
}

/// Writes the binders of the DTLS 1.3 PSKs `offer` carries into `client_hello`, whose last
/// extension is their pre_shared_key (RFC 8446 section 4.2.11.2): the binders cover the
/// ClientHello as it is written, up to the binders themselves.
pub(crate) fn bind_client_hello(
  cfg: &HandshakeConfig,
  offer: Option<&crate::dtls13::hello::ClientOffer>,
  client_hello: &mut HandshakeMessageClientHello,
) -> shared::error::Result<()> {
  let Some(offer) = offer.filter(|offer| !offer.psks.is_empty()) else {
    return Ok(());
  };
  let mut body = vec![];
  client_hello.marshal(&mut body)?;
  offer.bind(cfg, &mut body)?;
  let length = crate::dtls13::psk::binders_len(&offer.psks);
  let binders = &body[body.len() - length..];
  match client_hello.extensions.last_mut() {
    Some(Extension::Unknown {
      extension_type: crate::dtls13::messages::EXT_PRE_SHARED_KEY,
      data,
    }) if data.len() >= length => {
      let at = data.len() - length;
      data[at..].copy_from_slice(binders);
      Ok(())
    }
    _ => Err(Error::ErrInvalidExtensionType),
  }
}

/// The cipher suites of this client's ClientHello: the TLS 1.3 ones when DTLS 1.3 is offered,
/// then the DTLS 1.2 ones unless DTLS 1.3 is the least it accepts.
pub(crate) fn client_hello_cipher_suites(
  cfg: &HandshakeConfig,
) -> Vec<CipherSuiteId> {
  let mut suites = cfg.local_tls13_cipher_suites.clone();
  if cfg.supports_dtls12() || suites.is_empty() {
    suites.extend_from_slice(&cfg.local_cipher_suites);
  }
  suites
}

/// The HostName a client puts in its server_name extension for `server_name`, if it may send
/// one: RFC 6066 section 3 permits DNS host names only, not literal IPv4 or IPv6 addresses,
/// and writes them without a trailing dot. The configured name still names the certificate
/// that is expected; an address is simply not announced.
pub(crate) fn sni_host_name(server_name: &str) -> Option<&str> {
  let host_name = server_name.strip_suffix('.').unwrap_or(server_name);
  let is_address = host_name.parse::<std::net::IpAddr>().is_ok()
    || host_name
      .strip_prefix('[')
      .and_then(|rest| rest.strip_suffix(']'))
      .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
  (!host_name.is_empty() && !is_address).then_some(host_name)
}
