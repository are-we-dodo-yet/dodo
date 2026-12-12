use std::fmt;
use std::io::BufWriter;
#[cfg(test)]
use std::sync::Arc;

use log::*;
use shared::error::Error;

use super::flight6::*;
use super::*;
use crate::cipher_suite::*;
use crate::client_certificate_type::*;
use crate::compression_methods::*;
use crate::config::*;
use crate::content::*;
use crate::crypto::*;
use crate::curve::named_curve::*;
use crate::curve::*;
use crate::extension::extension_supported_point_formats::*;
use crate::extension::extension_use_extended_master_secret::*;
use crate::extension::extension_use_srtp::*;
use crate::extension::renegotiation_info::ExtensionRenegotiationInfo;
use crate::extension::*;
use crate::handshake::handshake_message_certificate::*;
use crate::handshake::handshake_message_certificate_request::*;
use crate::handshake::handshake_message_server_hello::*;
use crate::handshake::handshake_message_server_hello_done::*;
use crate::handshake::handshake_message_server_key_exchange::*;
use crate::handshake::*;
use crate::prf::*;
use crate::record_layer::record_layer_header::*;
use crate::record_layer::*;
use crate::signature_hash_algorithm::*;

#[derive(Debug, PartialEq)]
pub(crate) struct Flight4;

impl fmt::Display for Flight4 {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Flight 4")
  }
}

impl Flight for Flight4 {
  fn parse(
    &self,
    //tx: &mut mpsc::Sender<mpsc::Sender<()>>,
    state: &mut State,
    cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Box<dyn Flight>, (Option<Alert>, Option<Error>)> {
    // RFC 5246 7.4.6: the client sends a Certificate (empty if it has none) when, and only
    // when, it was asked for one.
    let certificate = HandshakeCachePullRule {
      typ: HandshakeType::Certificate,
      epoch: cfg.initial_epoch,
      is_client: true,
      optional: false,
    };
    let client_key_exchange = HandshakeCachePullRule {
      typ: HandshakeType::ClientKeyExchange,
      epoch: cfg.initial_epoch,
      is_client: true,
      optional: false,
    };
    let certificate_verify = HandshakeCachePullRule {
      typ: HandshakeType::CertificateVerify,
      epoch: cfg.initial_epoch,
      is_client: true,
      optional: true,
    };
    let requested = [certificate, client_key_exchange, certificate_verify];
    let rules = if requests_client_certificate(state, cfg) {
      &requested[..]
    } else {
      &requested[1..]
    };
    let (seq, msgs) =
      match cache.full_pull_map(state.handshake_recv_sequence, rules) {
        Ok((seq, msgs)) => (seq, msgs),
        Err(err) => return Err(pull_failure(err)),
      };

    let client_key_exchange =
      if let Some(HandshakeMessage::ClientKeyExchange(h)) =
        msgs.get(&HandshakeType::ClientKeyExchange)
      {
        h
      } else {
        return Err((
          Some(Alert {
            alert_level: AlertLevel::Fatal,
            alert_description: AlertDescription::InternalError,
          }),
          None,
        ));
      };

    if let Some(message) = msgs.get(&HandshakeType::Certificate) {
      let h = match message {
        HandshakeMessage::Certificate(h) => h,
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

      state.peer_certificates.clone_from(&h.certificate);
      trace!(
        "[handshake] PeerCertificates4 {}",
        state.peer_certificates.len()
      );
    }

    if let Some(message) = msgs.get(&HandshakeType::CertificateVerify) {
      let h = match message {
        HandshakeMessage::CertificateVerify(h) => h,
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

      // RFC 5246 7.4.8: CertificateVerify follows a client certificate; without one it
      // is out of place. (no_certificate(41) is an SSLv3 alert TLS 1.2 reserves.)
      if state.peer_certificates.is_empty() {
        return Err((
          Some(Alert {
            alert_level: AlertLevel::Fatal,
            alert_description: AlertDescription::UnexpectedMessage,
          }),
          Some(Error::ErrCertificateVerifyNoCertificate),
        ));
      }

      let plain_text = cache.pull_and_merge(&[
        HandshakeCachePullRule {
          typ: HandshakeType::ClientHello,
          epoch: cfg.initial_epoch,
          is_client: true,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::ServerHello,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::Certificate,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::ServerKeyExchange,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::CertificateRequest,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::ServerHelloDone,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::Certificate,
          epoch: cfg.initial_epoch,
          is_client: true,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::ClientKeyExchange,
          epoch: cfg.initial_epoch,
          is_client: true,
          optional: false,
        },
      ]);

      // Verify that the pair of hash algorithm and signature is listed.
      let mut valid_signature_scheme = false;
      for ss in &cfg.local_signature_schemes {
        if ss.hash == h.algorithm.hash && ss.signature == h.algorithm.signature
        {
          valid_signature_scheme = true;
          break;
        }
      }
      if !valid_signature_scheme {
        // RFC 5246 7.4.8: the pair is one the CertificateRequest listed.
        return Err((
          Some(Alert {
            alert_level: AlertLevel::Fatal,
            alert_description: AlertDescription::IllegalParameter,
          }),
          Some(Error::ErrNoAvailableSignatureSchemes),
        ));
      }

      // This flight is parsed again on every handshake record that arrives until it
      // completes, so the signature is checked only once for a given CertificateVerify
      // over a given transcript.
      let mut verified_key = plain_text;
      verified_key.push(h.algorithm.hash as u8);
      verified_key.push(h.algorithm.signature as u8);
      verified_key.extend_from_slice(&h.signature);
      if state
        .v12_hs()
        .and_then(|hs| hs.verified_certificate_verify.as_deref())
        != Some(verified_key.as_slice())
      {
        let plain_text =
          &verified_key[..verified_key.len() - 2 - h.signature.len()];

        // Without chain verification the peer-certificate callback (the WebRTC
        // fingerprint check) gets no chains, so it does not depend on the signature
        // check and, being far cheaper, runs first.
        let verifies_chain = cfg.client_auth as u8
          >= ClientAuthType::VerifyClientCertIfGiven as u8;
        let mut chains = vec![];
        if !verifies_chain
          && let Some(verify_peer_certificate) = &cfg.verify_peer_certificate
          && let Err(err) =
            verify_peer_certificate(&state.peer_certificates, &chains)
        {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::BadCertificate,
            }),
            Some(err),
          ));
        }

        if let Err(err) = verify_certificate_verify(
          cfg.provider().crypto(),
          plain_text,
          &h.algorithm,
          &h.signature,
          &state.peer_certificates,
          cfg.insecure_verification,
        ) {
          // RFC 5246 7.2.2: decrypt_error, a signature that does not verify.
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::DecryptError,
            }),
            Some(err),
          ));
        }

        let mut verified = false;
        if verifies_chain {
          if let Some(client_cert_verifier) = &cfg.client_cert_verifier {
            chains = match verify_client_cert(
              &state.peer_certificates,
              client_cert_verifier,
            ) {
              Ok(chains) => chains,
              Err(err) => {
                return Err((
                  Some(Alert {
                    alert_level: AlertLevel::Fatal,
                    alert_description: AlertDescription::BadCertificate,
                  }),
                  Some(err),
                ));
              }
            };
          } else {
            return Err((
              Some(Alert {
                alert_level: AlertLevel::Fatal,
                alert_description: AlertDescription::BadCertificate,
              }),
              Some(Error::ErrInvalidCertificate),
            ));
          }

          verified = true;

          if let Some(verify_peer_certificate) = &cfg.verify_peer_certificate
            && let Err(err) =
              verify_peer_certificate(&state.peer_certificates, &chains)
          {
            return Err((
              Some(Alert {
                alert_level: AlertLevel::Fatal,
                alert_description: AlertDescription::BadCertificate,
              }),
              Some(err),
            ));
          }
        }
        state.peer_certificates_verified = verified;
        state.v12_hs_mut().verified_certificate_verify = Some(verified_key);
      }
    } else if !state.peer_certificates.is_empty() {
      // A certificate was received, but we haven't seen a CertificateVerify
      // keep reading until we receive one
      return Err((None, None));
    }

    {
      let cipher_suite = state.cipher_suite.as_ref().map(|cipher_suite| {
        (cipher_suite.is_initialized(), cipher_suite.hash_func())
      });

      if let Some((cipher_suite_is_initialized, cipher_suite_hash_func)) =
        cipher_suite
        && !cipher_suite_is_initialized
      {
        let mut server_random = vec![];
        {
          let mut writer =
            BufWriter::<&mut Vec<u8>>::new(server_random.as_mut());
          let _ = state.local_random.marshal(&mut writer);
        }
        let mut client_random = vec![];
        {
          let mut writer =
            BufWriter::<&mut Vec<u8>>::new(client_random.as_mut());
          let _ = state.remote_random.marshal(&mut writer);
        }

        // Zeroized however this returns.
        let mut pre_master_secret = crypto::SecretVec::new(vec![]);
        if state.is_cipher_suite_psk() {
          let Some(local_psk_callback) = &cfg.local_psk_callback else {
            return Err((
              Some(Alert {
                alert_level: AlertLevel::Fatal,
                alert_description: AlertDescription::InternalError,
              }),
              Some(Error::ErrPskAndIdentityMustBeSetForClient),
            ));
          };

          let psk = match local_psk_callback(&client_key_exchange.identity_hint)
          {
            Ok(psk) => crypto::SecretVec::new(psk),
            Err(err) => {
              return Err((
                Some(Alert {
                  alert_level: AlertLevel::Fatal,
                  alert_description: AlertDescription::InternalError,
                }),
                Some(err),
              ));
            }
          };

          state
            .identity_hint
            .clone_from(&client_key_exchange.identity_hint);
          pre_master_secret = prf_psk_pre_master_secret(psk.as_ref());
        } else if let Some(local_keypair) = state
          .v12_hs
          .as_deref_mut()
          .and_then(|hs| hs.local_keypair.as_mut())
        {
          let curve = local_keypair.curve;
          pre_master_secret = match prf_pre_master_secret(
            &client_key_exchange.public_key,
            local_keypair,
            curve,
          ) {
            Ok(pre_master_secret) => {
              state.key_exchange_group = Some(curve);
              pre_master_secret
            }
            Err(err) => {
              return Err((
                Some(Alert {
                  alert_level: AlertLevel::Fatal,
                  alert_description: AlertDescription::IllegalParameter,
                }),
                Some(err),
              ));
            }
          };
        }

        if state.extended_master_secret {
          let hf = cipher_suite_hash_func;
          let session_hash = match cache.session_hash(
            cfg.provider().crypto(),
            hf,
            cfg.initial_epoch,
            &[],
          ) {
            Ok(s) => s,
            Err(err) => {
              return Err((
                Some(Alert {
                  alert_level: AlertLevel::Fatal,
                  alert_description: AlertDescription::InternalError,
                }),
                Some(err),
              ));
            }
          };

          state.master_secret = match prf_extended_master_secret(
            cfg.provider().crypto(),
            pre_master_secret.as_ref(),
            &session_hash,
            cipher_suite_hash_func,
          ) {
            Ok(ms) => ms,
            Err(err) => {
              return Err((
                Some(Alert {
                  alert_level: AlertLevel::Fatal,
                  alert_description: AlertDescription::InternalError,
                }),
                Some(err),
              ));
            }
          };
        } else {
          state.master_secret = match prf_master_secret(
            cfg.provider().crypto(),
            pre_master_secret.as_ref(),
            &client_random,
            &server_random,
            cipher_suite_hash_func,
          ) {
            Ok(ms) => ms,
            Err(err) => {
              return Err((
                Some(Alert {
                  alert_level: AlertLevel::Fatal,
                  alert_description: AlertDescription::InternalError,
                }),
                Some(err),
              ));
            }
          };
        }

        // RFC 5246 8.1: the premaster secret is deleted once the master secret has
        // been computed.
        drop(pre_master_secret);

        if let Some(cipher_suite) = &mut state.cipher_suite
          && let Err(err) = cipher_suite.init(
            cfg.provider().clone(),
            state.master_secret.as_ref(),
            &client_random,
            &server_random,
            false,
          )
        {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::InternalError,
            }),
            Some(err),
          ));
        }
      }
    }

    // Now, encrypted packets can be handled
    /*TODO:
    let (done_tx, mut done_rx) = mpsc::channel(1);
    if let Err(err) = tx.send(done_tx).await {
        return Err((
            Some(Alert {
                alert_level: AlertLevel::Fatal,
                alert_description: AlertDescription::InternalError,
            }),
            Some(Error::Other(err.to_string())),
        ));
    }

    done_rx.recv().await;*/

    let (seq, msgs) = match cache.full_pull_map(
      seq,
      &[HandshakeCachePullRule {
        typ: HandshakeType::Finished,
        epoch: cfg.initial_epoch + 1,
        is_client: true,
        optional: false,
      }],
    ) {
      Ok((seq, msgs)) => (seq, msgs),
      // No valid message received yet: keep reading. Out of order: fatal.
      Err(err) => return Err(pull_failure(err)),
    };

    state.handshake_recv_sequence = seq;

    let finished = if let Some(HandshakeMessage::Finished(h)) =
      msgs.get(&HandshakeType::Finished)
    {
      h
    } else {
      return Err((
        Some(Alert {
          alert_level: AlertLevel::Fatal,
          alert_description: AlertDescription::InternalError,
        }),
        None,
      ));
    };
    verify_client_finished(state, cache, cfg, finished)?;

    // A psk suite is sent no CertificateRequest (see `generate`), so skip `client_auth`
    // rather than fail it for a certificate it was never asked for.
    if state.is_cipher_suite_psk() {
      return Ok(Box::new(Flight6 {}) as Box<dyn Flight>);
    }

    match cfg.client_auth {
      ClientAuthType::RequireAnyClientCert => {
        trace!(
          "{} peer_certificates.len() {}",
          srv_cli_str(state.is_client),
          state.peer_certificates.len(),
        );
        if state.peer_certificates.is_empty() {
          return Err((
            // RFC 5246 7.4.6: handshake_failure for a required certificate
            // that was not sent; RFC 8122 6.2 (SDP offer/answer): bad_certificate.
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: missing_client_certificate_alert(cfg),
            }),
            Some(Error::ErrClientCertificateRequired),
          ));
        }
      }
      ClientAuthType::VerifyClientCertIfGiven => {
        if !state.peer_certificates.is_empty()
          && !state.peer_certificates_verified
        {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::BadCertificate,
            }),
            Some(Error::ErrClientCertificateNotVerified),
          ));
        }
      }
      ClientAuthType::RequireAndVerifyClientCert => {
        if state.peer_certificates.is_empty() {
          return Err((
            // RFC 5246 7.4.6: handshake_failure for a required certificate
            // that was not sent; RFC 8122 6.2 (SDP offer/answer): bad_certificate.
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: missing_client_certificate_alert(cfg),
            }),
            Some(Error::ErrClientCertificateRequired),
          ));
        }
        if !state.peer_certificates_verified {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::BadCertificate,
            }),
            Some(Error::ErrClientCertificateNotVerified),
          ));
        }
      }
      ClientAuthType::NoClientCert | ClientAuthType::RequestClientCert => {
        return Ok(Box::new(Flight6 {}) as Box<dyn Flight>);
      }
    }

    Ok(Box::new(Flight6 {}) as Box<dyn Flight>)
  }

  fn generate(
    &self,
    state: &mut State,
    _cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Vec<Packet>, (Option<Alert>, Option<Error>)> {
    let extensions = server_hello_extensions(state, cfg);

    let mut pkts = vec![Packet {
      record: RecordLayer::new(
        PROTOCOL_VERSION1_2,
        0,
        Content::Handshake(Handshake::new(HandshakeMessage::ServerHello(
          HandshakeMessageServerHello {
            // RFC 5246 7.4.1.3: the new session's id, if this server keeps it.
            session_id: state
              .v12_hs()
              .map_or_else(Vec::new, |hs| hs.session_id.clone()),
            version: PROTOCOL_VERSION1_2,
            random: state.local_random.clone(),
            cipher_suite: {
              if let Some(cipher_suite) = &state.cipher_suite {
                cipher_suite.id()
              } else {
                CipherSuiteId::Unsupported
              }
            },
            compression_method: default_compression_methods().ids[0],
            extensions,
          },
        ))),
      ),
      should_encrypt: false,
      reset_local_sequence_number: false,
    }];

    if !state.is_cipher_suite_psk() {
      let certificate = match cfg.get_certificate(&cfg.server_name) {
        Ok(cert) => cert,
        Err(err) => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::HandshakeFailure,
            }),
            Some(err),
          ));
        }
      };

      pkts.push(Packet {
        record: RecordLayer::new(
          PROTOCOL_VERSION1_2,
          0,
          Content::Handshake(Handshake::new(HandshakeMessage::Certificate(
            HandshakeMessageCertificate {
              certificate: certificate
                .certificate
                .iter()
                .map(|x| x.as_ref().to_owned())
                .collect(),
            },
          ))),
        ),
        should_encrypt: false,
        reset_local_sequence_number: false,
      });

      let mut server_random = vec![];
      {
        let mut writer = BufWriter::<&mut Vec<u8>>::new(server_random.as_mut());
        let _ = state.local_random.marshal(&mut writer);
      }
      let mut client_random = vec![];
      {
        let mut writer = BufWriter::<&mut Vec<u8>>::new(client_random.as_mut());
        let _ = state.remote_random.marshal(&mut writer);
      }

      // RFC 5246 7.4.3: a pair the client listed that the key can sign with, as chosen
      // with the cipher suite (`negotiate_client_hello`).
      let signature_hash_algo = match state.local_signature_scheme {
        Some(scheme) => scheme,
        None => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::HandshakeFailure,
            }),
            Some(Error::ErrNoAvailableSignatureSchemes),
          ));
        }
      };

      if let Some(public_key) = state
        .v12_hs()
        .and_then(|hs| hs.local_keypair.as_ref())
        .map(|kp| kp.public_key.clone())
      {
        let signature = match generate_key_signature(
          &client_random,
          &server_random,
          &public_key,
          state.named_curve,
          &signature_hash_algo,
          &certificate.private_key,
        ) {
          Ok(s) => s,
          Err(err) => {
            return Err((
              Some(Alert {
                alert_level: AlertLevel::Fatal,
                alert_description: AlertDescription::InternalError,
              }),
              Some(err),
            ));
          }
        };

        state.v12_hs_mut().local_key_signature = signature.clone();

        pkts.push(Packet {
          record: RecordLayer::new(
            PROTOCOL_VERSION1_2,
            0,
            Content::Handshake(Handshake::new(
              HandshakeMessage::ServerKeyExchange(
                HandshakeMessageServerKeyExchange {
                  identity_hint: vec![],
                  elliptic_curve_type: EllipticCurveType::NamedCurve,
                  named_curve: state.named_curve,
                  public_key,
                  algorithm: SignatureHashAlgorithm {
                    hash: signature_hash_algo.hash,
                    signature: signature_hash_algo.signature,
                  },
                  signature,
                },
              ),
            )),
          ),
          should_encrypt: false,
          reset_local_sequence_number: false,
        });
      }

      if cfg.client_auth as u8 > ClientAuthType::NoClientCert as u8 {
        pkts.push(Packet {
          record: RecordLayer::new(
            PROTOCOL_VERSION1_2,
            0,
            Content::Handshake(Handshake::new(
              HandshakeMessage::CertificateRequest(
                HandshakeMessageCertificateRequest {
                  certificate_types: vec![
                    ClientCertificateType::RsaSign,
                    ClientCertificateType::EcdsaSign,
                  ],
                  signature_hash_algorithms: cfg
                    .local_signature_schemes
                    .clone(),
                },
              ),
            )),
          ),
          should_encrypt: false,
          reset_local_sequence_number: false,
        });
      }
    } else if let Some(local_psk_identity_hint) = &cfg.local_psk_identity_hint {
      // To help the client in selecting which identity to use, the server
      // can provide a "PSK identity hint" in the ServerKeyExchange message.
      // If no hint is provided, the ServerKeyExchange message is omitted.
      //
      // https://tools.ietf.org/html/rfc4279#section-2
      pkts.push(Packet {
        record: RecordLayer::new(
          PROTOCOL_VERSION1_2,
          0,
          Content::Handshake(Handshake::new(
            HandshakeMessage::ServerKeyExchange(
              HandshakeMessageServerKeyExchange {
                identity_hint: local_psk_identity_hint.clone(),
                elliptic_curve_type: EllipticCurveType::Unsupported,
                named_curve: NamedCurve::Unsupported,
                public_key: vec![],
                algorithm: SignatureHashAlgorithm {
                  hash: HashAlgorithm::Unsupported,
                  signature: SignatureAlgorithm::Unsupported,
                },
                signature: vec![],
              },
            ),
          )),
        ),
        should_encrypt: false,
        reset_local_sequence_number: false,
      });
    }

    pkts.push(Packet {
      record: RecordLayer::new(
        PROTOCOL_VERSION1_2,
        0,
        Content::Handshake(Handshake::new(HandshakeMessage::ServerHelloDone(
          HandshakeMessageServerHelloDone {},
        ))),
      ),
      should_encrypt: false,
      reset_local_sequence_number: false,
    });

    Ok(pkts)
  }
}

/// The extensions of this server's ServerHello, in a full or an abbreviated handshake: only
/// extension types the ClientHello carried (RFC 5246 7.4.1.4), and of those defined by RFC 6066
/// none (section 3: not server_name, which this server never answers anyway).
pub(crate) fn server_hello_extensions(
  state: &mut State,
  cfg: &HandshakeConfig,
) -> Vec<Extension> {
  // RFC 5246 7.4.1.4: only extension types the ClientHello carried.
  let mut extensions = vec![];
  // RFC 5746 3.6: an empty renegotiation_info when the client signalled secure
  // renegotiation, by the extension or by the signalling suite (the one case where the
  // ClientHello need not have carried the type).
  // RFC 9146 section 3: the client offered connection ids and this server has them
  // configured: its own, which may be empty, goes in the ServerHello, and from the
  // first protected record on both use `tls12_cid` records where the receiver's
  // connection id is not empty.
  if state.remote_connection_id.is_some() {
    if state.local_connection_id.is_none() {
      state.local_connection_id = cfg.connection_id_offer();
    }
    if let Some(connection_id) = &state.local_connection_id {
      extensions.push(Extension::connection_id(connection_id));
    } else {
      state.remote_connection_id = None;
    }
  }
  // RFC 7301 section 3.1: the protocol selected from the client's list (flight 0).
  if let Some(protocol) = state.application_protocol.as_str() {
    let protocol = protocol.to_owned();
    extensions.push(Extension::alpn(std::slice::from_ref(&protocol)));
  }
  if state.secure_renegotiation {
    extensions.push(Extension::RenegotiationInfo(
      ExtensionRenegotiationInfo::default(),
    ));
  }
  if (cfg.extended_master_secret == ExtendedMasterSecretType::Request
    || cfg.extended_master_secret == ExtendedMasterSecretType::Require)
    && state.extended_master_secret
  {
    extensions.push(Extension::UseExtendedMasterSecret(
      ExtensionUseExtendedMasterSecret { supported: true },
    ));
  }

  if state.srtp_protection_profile != SrtpProtectionProfile::Unsupported {
    // RFC 5764 4.1.1: the one chosen profile. 4.1.3: an empty MKI, whatever the client
    // offered.
    extensions.push(Extension::UseSrtp(ExtensionUseSrtp {
      protection_profiles: vec![state.srtp_protection_profile],
      mki: vec![],
    }));
  }

  // RFC 8422 5.2: ec_point_formats answers the client's; supported_groups is not a
  // ServerHello extension.
  if !state.is_cipher_suite_psk() && state.remote_offered_point_formats {
    extensions.push(Extension::SupportedPointFormats(
      ExtensionSupportedPointFormats {
        point_formats: vec![ELLIPTIC_CURVE_POINT_FORMAT_UNCOMPRESSED],
      },
    ));
  }
  // RFC 5077 section 3.2: an empty SessionTicket extension announces a NewSessionTicket.
  if state.new_session_ticket {
    extensions.push(crate::resumption::session_ticket_extension(&[]));
  }
  extensions
}

/// Whether this server's flight carries a CertificateRequest (`Flight4::generate`): with a
/// client authentication mode that asks for a certificate, and a suite other than PSK.
fn requests_client_certificate(state: &State, cfg: &HandshakeConfig) -> bool {
  !state.is_cipher_suite_psk()
    && cfg.client_auth as u8 > ClientAuthType::NoClientCert as u8
}

/// RFC 5246 7.4.9: checks the client's Finished against the handshake messages this server
/// sent and received, up to but not including that Finished. Without it nothing tells the
/// server that the client saw the same handshake: a ClientHello altered on the way would be
/// noticed by the client alone, after the server had completed and exported keys.
pub(crate) fn verify_client_finished(
  state: &State,
  cache: &HandshakeCache,
  cfg: &HandshakeConfig,
  finished: &crate::handshake::handshake_message_finished::HandshakeMessageFinished,
) -> Result<(), (Option<Alert>, Option<Error>)> {
  let rule = |typ, is_client| HandshakeCachePullRule {
    typ,
    epoch: cfg.initial_epoch,
    is_client,
    optional: false,
  };
  let plain_text = cache.pull_and_merge(&[
    rule(HandshakeType::ClientHello, true),
    rule(HandshakeType::ServerHello, false),
    rule(HandshakeType::Certificate, false),
    rule(HandshakeType::ServerKeyExchange, false),
    rule(HandshakeType::CertificateRequest, false),
    rule(HandshakeType::ServerHelloDone, false),
    rule(HandshakeType::Certificate, true),
    rule(HandshakeType::ClientKeyExchange, true),
    rule(HandshakeType::CertificateVerify, true),
  ]);

  let internal_error = |err| {
    (
      Some(Alert {
        alert_level: AlertLevel::Fatal,
        alert_description: AlertDescription::InternalError,
      }),
      Some(err),
    )
  };
  let Some(cipher_suite) = &state.cipher_suite else {
    return Err(internal_error(Error::ErrCipherSuiteUnset));
  };
  let expected_verify_data = prf_verify_data_client(
    cfg.provider().crypto(),
    state.master_secret.as_ref(),
    &plain_text,
    cipher_suite.hash_func(),
  )
  .map_err(internal_error)?;

  if !crypto::constant_time_eq(&expected_verify_data, &finished.verify_data) {
    // RFC 5246 7.2.2: decrypt_error, a Finished that does not verify.
    return Err((
      Some(Alert {
        alert_level: AlertLevel::Fatal,
        alert_description: AlertDescription::DecryptError,
      }),
      Some(Error::ErrVerifyDataMismatch),
    ));
  }
  Ok(())
}

/// The alert for a required client certificate the client did not send: `handshake_failure`
/// (RFC 5246 section 7.4.6), or `bad_certificate` where RFC 8122 section 6.2 applies.
fn missing_client_certificate_alert(cfg: &HandshakeConfig) -> AlertDescription {
  if cfg.bad_certificate_for_a_missing_client_certificate {
    AlertDescription::BadCertificate
  } else {
    AlertDescription::HandshakeFailure
  }
}

#[cfg(test)]
mod tests {
  use shared::error::Result;

  use super::*;

  struct MockCipherSuite {}

  impl CipherSuite for MockCipherSuite {
    fn to_string(&self) -> String {
      "MockCipherSuite".into()
    }
    fn id(&self) -> CipherSuiteId {
      unimplemented!();
    }
    fn certificate_type(&self) -> ClientCertificateType {
      unimplemented!();
    }
    fn hash_func(&self) -> CipherSuiteHash {
      unimplemented!();
    }
    fn is_psk(&self) -> bool {
      false
    }
    fn is_initialized(&self) -> bool {
      panic!(
        "is_initialized called with Certificate but not CertificateVerify"
      );
    }
    fn record_expansion(&self) -> usize {
      unimplemented!();
    }

    // Generate the internal encryption state
    fn init(
      &mut self,
      _provider: Arc<dyn crypto::RTCCryptoProvider>,
      _master_secret: &[u8],
      _client_random: &[u8],
      _server_random: &[u8],
      _is_client: bool,
    ) -> Result<()> {
      unimplemented!();
    }

    fn encrypt(
      &mut self,
      _pkt_rlh: &RecordLayerHeader,
      _raw: &[u8],
    ) -> Result<Vec<u8>> {
      unimplemented!();
    }
    fn decrypt(&mut self, _input: &[u8]) -> Result<Vec<u8>> {
      unimplemented!();
    }
  }

  // Assert that if a client sends a certificate they must also send a `CertificateVerify`
  // message. The `Flight4` must not interact with the `cipher_suite` if the `CertificateVerify`
  // is missing.
  #[test]
  fn test_flight4_process_certificateverify() {
    let provider = crypto::default_provider()
      .expect("a built-in crypto provider is enabled for tests");
    let mut state = State {
      cipher_suite: Some(Box::new(MockCipherSuite {})),
      ..State::new(provider, false)
    };

    let raw_certificate = vec![
      0x0b, 0x00, 0x01, 0x9b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x9b,
      0x00, 0x01, 0x98, 0x00, 0x01, 0x95, 0x30, 0x82, 0x01, 0x91, 0x30, 0x82,
      0x01, 0x38, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x11, 0x01, 0x65, 0x03,
      0x3f, 0x4d, 0x0b, 0x9a, 0x62, 0x91, 0xdb, 0x4d, 0x28, 0x2c, 0x1f, 0xd6,
      0x73, 0x32, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
      0x03, 0x02, 0x30, 0x00, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x32, 0x30, 0x35,
      0x31, 0x35, 0x31, 0x38, 0x34, 0x33, 0x35, 0x35, 0x5a, 0x17, 0x0d, 0x32,
      0x32, 0x30, 0x36, 0x31, 0x35, 0x31, 0x38, 0x34, 0x33, 0x35, 0x35, 0x5a,
      0x30, 0x00, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
      0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
      0x07, 0x03, 0x42, 0x00, 0x04, 0xc3, 0xb7, 0x13, 0x1a, 0x0a, 0xfc, 0xd0,
      0x82, 0xf8, 0x94, 0x5e, 0xc0, 0x77, 0x07, 0x81, 0x28, 0xc9, 0xcb, 0x08,
      0x84, 0x50, 0x6b, 0xf0, 0x22, 0xe8, 0x79, 0xb9, 0x15, 0x33, 0xc4, 0x56,
      0xa1, 0xd3, 0x1b, 0x24, 0xe3, 0x61, 0xbd, 0x4d, 0x65, 0x80, 0x6b, 0x5d,
      0x96, 0x48, 0xa2, 0x44, 0x9e, 0xce, 0xe8, 0x65, 0xd6, 0x3c, 0xe0, 0x9b,
      0x6b, 0xa1, 0x36, 0x34, 0xb2, 0x39, 0xe2, 0x03, 0x00, 0xa3, 0x81, 0x92,
      0x30, 0x81, 0x8f, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
      0xff, 0x04, 0x04, 0x03, 0x02, 0x02, 0xa4, 0x30, 0x1d, 0x06, 0x03, 0x55,
      0x1d, 0x25, 0x04, 0x16, 0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05,
      0x05, 0x07, 0x03, 0x02, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
      0x03, 0x01, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff,
      0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x1d, 0x06, 0x03, 0x55,
      0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb1, 0x1a, 0xe3, 0xeb, 0x6f, 0x7c,
      0xc3, 0x8f, 0xba, 0x6f, 0x1c, 0xe8, 0xf0, 0x23, 0x08, 0x50, 0x8d, 0x3c,
      0xea, 0x31, 0x30, 0x2e, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff,
      0x04, 0x24, 0x30, 0x22, 0x82, 0x20, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
      0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
      0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
      0x30, 0x30, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
      0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x06, 0x31, 0x43,
      0xac, 0x03, 0x45, 0x79, 0x3c, 0xd7, 0x5f, 0x6e, 0x6a, 0xf8, 0x0e, 0xfd,
      0x35, 0x49, 0xee, 0x1b, 0xbc, 0x47, 0xce, 0xe3, 0x39, 0xec, 0xe4, 0x62,
      0xe1, 0x30, 0x1a, 0xa1, 0x89, 0x02, 0x20, 0x35, 0xcd, 0x7a, 0x15, 0x68,
      0x09, 0x50, 0x49, 0x9e, 0x3e, 0x05, 0xd7, 0xc2, 0x69, 0x3f, 0x9c, 0x0c,
      0x98, 0x92, 0x65, 0xec, 0xae, 0x44, 0xfe, 0xe5, 0x68, 0xb8, 0x09, 0x78,
      0x7f, 0x6b, 0x77,
    ];

    let raw_client_key_exchange = vec![
      0x10, 0x00, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21,
      0x20, 0x96, 0xed, 0x0c, 0xee, 0xf3, 0x11, 0xb1, 0x9d, 0x8b, 0x1c, 0x02,
      0x7f, 0x06, 0x7c, 0x57, 0x7a, 0x14, 0xa6, 0x41, 0xde, 0x63, 0x57, 0x9e,
      0xcd, 0x34, 0x54, 0xba, 0x37, 0x4d, 0x34, 0x15, 0x18,
    ];

    let mut cache = HandshakeCache::new();
    cache.push(raw_certificate, 0, 0, HandshakeType::Certificate, true);
    cache.push(
      raw_client_key_exchange,
      0,
      1,
      HandshakeType::ClientKeyExchange,
      true,
    );

    let cfg = HandshakeConfig::new(
      crypto::default_provider()
        .expect("a built-in crypto provider is enabled for tests"),
    );

    let f = Flight4 {};
    let res = f.parse(&mut state, &cache, &cfg);
    assert!(res.is_err());
  }

  /// The client's Certificate, ClientKeyExchange and CertificateVerify (signed over the
  /// first two, the only transcript messages in this cache) as message sequences 0 to 2.
  fn client_flight_cache(
    certificate: &Certificate,
    algorithm: SignatureHashAlgorithm,
    valid_signature: bool,
  ) -> HandshakeCache {
    use crate::handshake::handshake_message_certificate_verify::HandshakeMessageCertificateVerify;
    use crate::handshake::handshake_message_client_key_exchange::HandshakeMessageClientKeyExchange;

    fn marshal(message: HandshakeMessage, message_sequence: u16) -> Vec<u8> {
      let mut handshake = Handshake::new(message);
      handshake.handshake_header.message_sequence = message_sequence;
      let mut data = vec![];
      handshake.marshal(&mut data).unwrap();
      data
    }

    let raw_certificate = marshal(
      HandshakeMessage::Certificate(HandshakeMessageCertificate {
        certificate: certificate
          .certificate
          .iter()
          .map(|c| c.as_ref().to_vec())
          .collect(),
      }),
      0,
    );
    let raw_client_key_exchange = marshal(
      HandshakeMessage::ClientKeyExchange(HandshakeMessageClientKeyExchange {
        identity_hint: vec![],
        public_key: vec![0x42; 32],
      }),
      1,
    );
    let signature = if valid_signature {
      let mut plain_text = raw_certificate.clone();
      plain_text.extend_from_slice(&raw_client_key_exchange);
      generate_certificate_verify(
        &plain_text,
        &algorithm,
        &certificate.private_key,
      )
      .unwrap()
    } else {
      vec![0x30; 70]
    };
    let raw_certificate_verify = marshal(
      HandshakeMessage::CertificateVerify(HandshakeMessageCertificateVerify {
        algorithm,
        signature,
      }),
      2,
    );

    let mut cache = HandshakeCache::new();
    assert!(cache.push(
      raw_certificate,
      0,
      0,
      HandshakeType::Certificate,
      true
    ));
    assert!(cache.push(
      raw_client_key_exchange,
      0,
      1,
      HandshakeType::ClientKeyExchange,
      true,
    ));
    assert!(cache.push(
      raw_certificate_verify,
      0,
      2,
      HandshakeType::CertificateVerify,
      true,
    ));
    cache
  }

  fn config_counting_peer_checks(
    algorithm: SignatureHashAlgorithm,
    peer_check: Result<()>,
  ) -> (HandshakeConfig, Arc<std::sync::atomic::AtomicUsize>) {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut cfg = HandshakeConfig::new(
      crypto::default_provider()
        .expect("a built-in crypto provider is enabled for tests"),
    );
    cfg.local_signature_schemes = vec![algorithm];
    cfg.client_auth = ClientAuthType::RequireAnyClientCert;
    let counter = Arc::clone(&calls);
    let peer_check = peer_check.map_err(|err| err.to_string());
    let check: VerifyPeerCertificateFn = Arc::new(
      move |_certificates: &[Vec<u8>],
            _chains: &[rustls::pki_types::CertificateDer<'static>]| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        peer_check.clone().map_err(Error::Other)
      },
    );
    cfg.verify_peer_certificate = Some(check);
    (cfg, calls)
  }

  const ECDSA_SHA256: SignatureHashAlgorithm = SignatureHashAlgorithm {
    hash: HashAlgorithm::Sha256,
    signature: SignatureAlgorithm::Ecdsa,
  };

  /// Until Finished arrives this flight is parsed again on every handshake record. A
  /// CertificateVerify whose check passed is not verified again for the same transcript.
  #[test]
  fn test_flight4_verifies_a_certificate_verify_once() {
    let provider = crypto::default_provider()
      .expect("a built-in crypto provider is enabled for tests");
    let certificate = Certificate::generate_self_signed(
      vec!["localhost".to_owned()],
      provider.crypto(),
    )
    .unwrap();
    let cache = client_flight_cache(&certificate, ECDSA_SHA256, true);
    let (cfg, calls) = config_counting_peer_checks(ECDSA_SHA256, Ok(()));
    let mut state = State::new(provider, false);

    for _ in 0..5 {
      // No Finished yet: keep reading.
      let res = Flight4 {}.parse(&mut state, &cache, &cfg);
      assert!(matches!(res, Err((None, None))));
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
      state
        .v12_hs()
        .is_some_and(|hs| hs.verified_certificate_verify.is_some())
    );
  }

  /// Without chain verification the peer-certificate callback (the WebRTC fingerprint check)
  /// runs before the signature check, so a rejected certificate costs no signature check.
  #[test]
  fn test_flight4_checks_the_peer_certificate_before_the_signature() {
    let provider = crypto::default_provider()
      .expect("a built-in crypto provider is enabled for tests");
    let certificate = Certificate::generate_self_signed(
      vec!["localhost".to_owned()],
      provider.crypto(),
    )
    .unwrap();
    let cache = client_flight_cache(&certificate, ECDSA_SHA256, false);
    let (cfg, calls) = config_counting_peer_checks(
      ECDSA_SHA256,
      Err(Error::Other("fingerprint mismatch".to_owned())),
    );
    let mut state = State::new(provider, false);

    let res = Flight4 {}.parse(&mut state, &cache, &cfg);
    match res {
      Err((Some(alert), Some(Error::Other(message)))) => {
        assert_eq!(alert.alert_level, AlertLevel::Fatal);
        assert_eq!(message, "fingerprint mismatch");
      }
      Err((alert, err)) => panic!("unexpected result: {alert:?} {err:?}"),
      Ok(next) => panic!("unexpected flight {next}"),
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
      state
        .v12_hs()
        .is_none_or(|hs| hs.verified_certificate_verify.is_none())
    );
  }

  /// A junk CertificateVerify fails the flight, and is never remembered as verified.
  #[test]
  fn test_flight4_bad_certificate_verify_fails() {
    let provider = crypto::default_provider()
      .expect("a built-in crypto provider is enabled for tests");
    let certificate = Certificate::generate_self_signed(
      vec!["localhost".to_owned()],
      provider.crypto(),
    )
    .unwrap();
    let cache = client_flight_cache(&certificate, ECDSA_SHA256, false);
    let (cfg, _calls) = config_counting_peer_checks(ECDSA_SHA256, Ok(()));
    let mut state = State::new(provider, false);

    let res = Flight4 {}.parse(&mut state, &cache, &cfg);
    assert!(matches!(res, Err((Some(_), Some(_)))));
    assert!(
      state
        .v12_hs()
        .is_none_or(|hs| hs.verified_certificate_verify.is_none())
    );
  }
}
