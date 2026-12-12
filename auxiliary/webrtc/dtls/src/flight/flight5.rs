use std::fmt;
use std::io::BufReader;
use std::io::BufWriter;

use shared::error::Error;

use super::flight3::*;
use super::*;
use crate::change_cipher_spec::ChangeCipherSpec;
use crate::client_certificate_type::ClientCertificateType;
use crate::config::HandshakeConfig;
use crate::content::*;
use crate::crypto::*;
use crate::curve::named_curve::*;
use crate::curve::*;
use crate::handshake::handshake_message_certificate::*;
use crate::handshake::handshake_message_certificate_verify::*;
use crate::handshake::handshake_message_client_key_exchange::*;
use crate::handshake::handshake_message_finished::*;
use crate::handshake::handshake_message_server_key_exchange::*;
use crate::handshake::*;
use crate::prf::*;
use crate::record_layer::record_layer_header::*;
use crate::record_layer::*;
use crate::signature_hash_algorithm::*;

#[derive(Debug, PartialEq)]
pub(crate) struct Flight5;

impl fmt::Display for Flight5 {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Flight 5")
  }
}

impl Flight for Flight5 {
  fn is_last_recv_flight(&self) -> bool {
    true
  }

  fn parse(
    &self,
    //_tx: &mut mpsc::Sender<mpsc::Sender<()>>,
    state: &mut State,
    cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Box<dyn Flight>, (Option<Alert>, Option<Error>)> {
    // RFC 5077 section 3.3: a NewSessionTicket, when the ServerHello announced one,
    // comes ahead of the server's ChangeCipherSpec and Finished.
    let (_seq, msgs) = match cache.full_pull_map(
      state.handshake_recv_sequence,
      &[
        HandshakeCachePullRule {
          typ: HandshakeType::NewSessionTicket,
          epoch: cfg.initial_epoch,
          is_client: false,
          optional: true,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::Finished,
          epoch: cfg.initial_epoch + 1,
          is_client: false,
          optional: false,
        },
      ],
    ) {
      Ok((seq, msgs)) => (seq, msgs),
      Err(err) => return Err(pull_failure(err)),
    };
    take_new_session_ticket(state, &msgs)?;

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
      HandshakeCachePullRule {
        typ: HandshakeType::CertificateVerify,
        epoch: cfg.initial_epoch,
        is_client: true,
        optional: false,
      },
      HandshakeCachePullRule {
        typ: HandshakeType::Finished,
        epoch: cfg.initial_epoch + 1,
        is_client: true,
        optional: false,
      },
      HandshakeCachePullRule {
        typ: HandshakeType::NewSessionTicket,
        epoch: cfg.initial_epoch,
        is_client: false,
        optional: false,
      },
    ]);

    {
      if let Some(cipher_suite) = &state.cipher_suite {
        let expected_verify_data = match prf_verify_data_server(
          cfg.provider().crypto(),
          state.master_secret.as_ref(),
          &plain_text,
          cipher_suite.hash_func(),
        ) {
          Ok(d) => d,
          Err(err) => {
            return Err((
              Some(Alert {
                alert_level: AlertLevel::Fatal,
                alert_description: AlertDescription::InsufficientSecurity,
              }),
              Some(err),
            ));
          }
        };

        // RFC 5246 7.4.9, 7.2.2: decrypt_error for a Finished that does not verify.
        if !crypto::constant_time_eq(
          &expected_verify_data,
          &finished.verify_data,
        ) {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::DecryptError,
            }),
            Some(Error::ErrVerifyDataMismatch),
          ));
        }
      }
    }

    Ok(Box::new(Flight5 {}))
  }

  fn generate(
    &self,
    state: &mut State,
    cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Vec<Packet>, (Option<Alert>, Option<Error>)> {
    // RFC 5246 7.4.4, 7.4.6, 7.4.8: the certificate answers the CertificateRequest only
    // if it is of a type the request lists, is signed with a pair the request lists, and
    // its key can sign the CertificateVerify with such a pair. Otherwise the client has
    // no suitable certificate and sends an empty Certificate.
    let client_certificate = if state.remote_requested_certificate
      && !cfg.local_certificates.is_empty()
    {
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
      let remote_schemes = state
        .v12_hs()
        .map_or(&[][..], |hs| hs.remote_signature_schemes.as_slice());
      let remote_cert_types = state
        .v12_hs()
        .map_or(&[][..], |hs| hs.remote_certificate_types.as_slice());
      let signature_scheme = select_common_signature_scheme(
                    &cfg.local_signature_schemes,
                    remote_schemes,
                    &certificate.private_key,
                )
                .ok()
                .filter(|_| {
                    remote_cert_types.contains(&client_certificate_type(&certificate.private_key))
                        && certificates_signed_within(&certificate.certificate, remote_schemes)
                        // RFC 5246 7.4.6: the certificate is X.509v3.
                        && is_x509_v3(&certificate.certificate)
                });
      signature_scheme.map(|signature_scheme| (certificate, signature_scheme))
    } else {
      None
    };

    let mut pkts = vec![];

    if state.remote_requested_certificate {
      pkts.push(Packet {
        record: RecordLayer::new(
          PROTOCOL_VERSION1_2,
          0,
          Content::Handshake(Handshake::new(HandshakeMessage::Certificate(
            HandshakeMessageCertificate {
              certificate: if let Some((cert, _)) = &client_certificate {
                cert
                  .certificate
                  .iter()
                  .map(|x| x.as_ref().to_owned())
                  .collect()
              } else {
                vec![]
              },
            },
          ))),
        ),
        should_encrypt: false,
        reset_local_sequence_number: false,
      });
    }

    let mut client_key_exchange = HandshakeMessageClientKeyExchange {
      identity_hint: vec![],
      public_key: vec![],
    };
    if cfg.local_psk_callback.is_none() {
      if let Some(local_keypair) =
        state.v12_hs().and_then(|hs| hs.local_keypair.as_ref())
      {
        client_key_exchange
          .public_key
          .clone_from(&local_keypair.public_key);
      }
    } else if let Some(local_psk_identity_hint) = &cfg.local_psk_identity_hint {
      client_key_exchange
        .identity_hint
        .clone_from(local_psk_identity_hint);
    }

    pkts.push(Packet {
      record: RecordLayer::new(
        PROTOCOL_VERSION1_2,
        0,
        Content::Handshake(Handshake::new(
          HandshakeMessage::ClientKeyExchange(client_key_exchange),
        )),
      ),
      should_encrypt: false,
      reset_local_sequence_number: false,
    });

    let server_key_exchange_data =
      cache.pull_and_merge(&[HandshakeCachePullRule {
        typ: HandshakeType::ServerKeyExchange,
        epoch: cfg.initial_epoch,
        is_client: false,
        optional: false,
      }]);

    let mut server_key_exchange = HandshakeMessageServerKeyExchange {
      identity_hint: vec![],
      elliptic_curve_type: EllipticCurveType::Unsupported,
      named_curve: NamedCurve::Unsupported,
      public_key: vec![],
      algorithm: SignatureHashAlgorithm {
        hash: HashAlgorithm::Unsupported,
        signature: SignatureAlgorithm::Unsupported,
      },
      signature: vec![],
    };

    // handshakeMessageServerKeyExchange is optional for PSK
    if server_key_exchange_data.is_empty() {
      if let Err((alert, err)) =
        handle_server_key_exchange(state, cfg, &server_key_exchange)
      {
        return Err((alert, err));
      }
    } else {
      let mut reader = BufReader::new(server_key_exchange_data.as_slice());
      let raw_handshake = match Handshake::unmarshal(&mut reader) {
        Ok(h) => h,
        Err(err) => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::UnexpectedMessage,
            }),
            Some(err),
          ));
        }
      };

      match raw_handshake.handshake_message {
        HandshakeMessage::ServerKeyExchange(h) => server_key_exchange = h,
        _ => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::UnexpectedMessage,
            }),
            Some(Error::ErrInvalidContentType),
          ));
        }
      };
    }

    // Append not-yet-sent packets
    let mut merged = vec![];
    let mut seq_pred = state.handshake_send_sequence as u16;
    for p in &mut pkts {
      let h = match &mut p.record.content {
        Content::Handshake(h) => h,
        _ => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::InternalError,
            }),
            Some(Error::ErrInvalidContentType),
          ));
        }
      };
      h.handshake_header.message_sequence = seq_pred;
      seq_pred += 1;

      let mut raw = vec![];
      {
        let mut writer = BufWriter::<&mut Vec<u8>>::new(raw.as_mut());
        if let Err(err) = h.marshal(&mut writer) {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::InternalError,
            }),
            Some(err),
          ));
        }
      }

      merged.extend_from_slice(&raw);
    }

    if let Err((alert, err)) =
      initalize_cipher_suite(state, cache, cfg, &server_key_exchange, &merged)
    {
      return Err((alert, err));
    }

    // If the client has sent a certificate with signing ability, a digitally-signed
    // CertificateVerify message is sent to explicitly verify possession of the
    // private key in the certificate.
    if let Some((cert_ref, signature_hash_algo)) = &client_certificate {
      let signature_hash_algo = *signature_hash_algo;
      let mut plain_text = cache.pull_and_merge(&[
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

      plain_text.extend_from_slice(&merged);

      let cert_verify = match generate_certificate_verify(
        &plain_text,
        &signature_hash_algo,
        &cert_ref.private_key,
      ) {
        Ok(cert) => cert,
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
      state.v12_hs_mut().local_certificates_verify = cert_verify.clone();

      let mut p = Packet {
        record: RecordLayer::new(
          PROTOCOL_VERSION1_2,
          0,
          Content::Handshake(Handshake::new(
            HandshakeMessage::CertificateVerify(
              HandshakeMessageCertificateVerify {
                algorithm: signature_hash_algo,
                signature: cert_verify,
              },
            ),
          )),
        ),
        should_encrypt: false,
        reset_local_sequence_number: false,
      };

      let h = match &mut p.record.content {
        Content::Handshake(h) => h,
        _ => {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::InternalError,
            }),
            Some(Error::ErrInvalidContentType),
          ));
        }
      };
      h.handshake_header.message_sequence = seq_pred;

      // seqPred++ // this is the last use of seqPred

      let mut raw = vec![];
      {
        let mut writer = BufWriter::<&mut Vec<u8>>::new(raw.as_mut());
        if let Err(err) = h.marshal(&mut writer) {
          return Err((
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::InternalError,
            }),
            Some(err),
          ));
        }
      }
      merged.extend_from_slice(&raw);

      pkts.push(p);
    }

    pkts.push(Packet {
      record: RecordLayer::new(
        PROTOCOL_VERSION1_2,
        0,
        Content::ChangeCipherSpec(ChangeCipherSpec {}),
      ),
      should_encrypt: false,
      reset_local_sequence_number: false,
    });

    if state
      .v12_hs()
      .is_none_or(|hs| hs.local_verify_data.is_empty())
    {
      let mut plain_text = cache.pull_and_merge(&[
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
        HandshakeCachePullRule {
          typ: HandshakeType::CertificateVerify,
          epoch: cfg.initial_epoch,
          is_client: true,
          optional: false,
        },
        HandshakeCachePullRule {
          typ: HandshakeType::Finished,
          epoch: cfg.initial_epoch + 1,
          is_client: true,
          optional: false,
        },
      ]);

      plain_text.extend_from_slice(&merged);

      if let Some(cipher_suite) = &state.cipher_suite {
        let verify_data = match prf_verify_data_client(
          cfg.provider().crypto(),
          state.master_secret.as_ref(),
          &plain_text,
          cipher_suite.hash_func(),
        ) {
          Ok(data) => data,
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
        state.v12_hs_mut().local_verify_data = verify_data;
      }
    }

    pkts.push(Packet {
      record: RecordLayer::new(
        PROTOCOL_VERSION1_2,
        1,
        Content::Handshake(Handshake::new(HandshakeMessage::Finished(
          HandshakeMessageFinished {
            verify_data: state
              .v12_hs()
              .map_or_else(Vec::new, |hs| hs.local_verify_data.clone()),
          },
        ))),
      ),
      should_encrypt: true,
      reset_local_sequence_number: true,
    });

    Ok(pkts)
  }
}

fn initalize_cipher_suite(
  state: &mut State,
  cache: &HandshakeCache,
  cfg: &HandshakeConfig,
  h: &HandshakeMessageServerKeyExchange,
  sending_plain_text: &[u8],
) -> Result<(), (Option<Alert>, Option<Error>)> {
  let cipher_suite = state.cipher_suite.as_ref().map(|cipher_suite| {
    (cipher_suite.is_initialized(), cipher_suite.hash_func())
  });

  if let Some(cipher_suite) = &cipher_suite
    && cipher_suite.0
  {
    return Ok(());
  }

  let mut client_random = vec![];
  {
    let mut writer = BufWriter::<&mut Vec<u8>>::new(client_random.as_mut());
    let _ = state.local_random.marshal(&mut writer);
  }
  let mut server_random = vec![];
  {
    let mut writer = BufWriter::<&mut Vec<u8>>::new(server_random.as_mut());
    let _ = state.remote_random.marshal(&mut writer);
  }

  if let Some((_, cipher_suite_hash_func)) = cipher_suite {
    if state.extended_master_secret {
      let session_hash = match cache.session_hash(
        cfg.provider().crypto(),
        cipher_suite_hash_func,
        cfg.initial_epoch,
        sending_plain_text,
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
        state.pre_master_secret.as_ref(),
        &session_hash,
        cipher_suite_hash_func,
      ) {
        Ok(m) => m,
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
    } else {
      state.master_secret = match prf_master_secret(
        cfg.provider().crypto(),
        state.pre_master_secret.as_ref(),
        &client_random,
        &server_random,
        cipher_suite_hash_func,
      ) {
        Ok(m) => m,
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
  }

  // RFC 5246 8.1: the premaster secret is deleted once the master secret has been computed.
  state.forget_pre_master_secret();

  if cfg.local_psk_callback.is_none() {
    // Verify that the pair of hash algorithm and signiture is listed.
    let mut valid_signature_scheme = false;
    for ss in &cfg.local_signature_schemes {
      if ss.hash == h.algorithm.hash && ss.signature == h.algorithm.signature {
        valid_signature_scheme = true;
        break;
      }
    }
    if !valid_signature_scheme {
      // RFC 5246 7.4.3: the server chose a pair this client did not list.
      return Err((
        Some(Alert {
          alert_level: AlertLevel::Fatal,
          alert_description: AlertDescription::IllegalParameter,
        }),
        Some(Error::ErrNoAvailableSignatureSchemes),
      ));
    }
    // RFC 5246 7.4.2: the key the server signs with is of the kind the negotiated key
    // exchange names: RSA for ECDHE_RSA, ECDSA (or EdDSA, RFC 8422) for ECDHE_ECDSA.
    let suite_signs_with_rsa =
      state.cipher_suite.as_ref().is_some_and(|cipher_suite| {
        cipher_suite.certificate_type() == ClientCertificateType::RsaSign
      });
    if suite_signs_with_rsa != h.algorithm.signature.is_rsa() {
      return Err((
        Some(Alert {
          alert_level: AlertLevel::Fatal,
          alert_description: AlertDescription::IllegalParameter,
        }),
        Some(Error::ErrInvalidSignatureAlgorithm),
      ));
    }

    let expected_msg = value_key_message(
      &client_random,
      &server_random,
      &h.public_key,
      h.named_curve,
    );
    if let Err(err) = verify_key_signature(
      cfg.provider().crypto(),
      &expected_msg,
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

    let mut chains = vec![];
    if !cfg.insecure_skip_verify {
      let cert_verifier =
        cfg.server_cert_verifier.as_ref().ok_or_else(|| {
          (
            Some(Alert {
              alert_level: AlertLevel::Fatal,
              alert_description: AlertDescription::BadCertificate,
            }),
            Some(Error::Crypto(
              "CA-chain verification has no configured verifier adapter"
                .to_owned(),
            )),
          )
        })?;
      chains = match verify_server_cert(
        &state.peer_certificates,
        cert_verifier,
        &cfg.server_name,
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
      }
    }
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

  if let Some(cipher_suite) = &mut state.cipher_suite
    && let Err(err) = cipher_suite.init(
      cfg.provider().clone(),
      state.master_secret.as_ref(),
      &client_random,
      &server_random,
      true,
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

  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::handshake::handshake_cache::HandshakeCache;
  use crate::state::State;

  /// Verify that `Flight5::generate` fails when invoked with an empty
  /// handshake cache and otherwise default state.
  #[test]
  fn generate_with_incomplete_handshake_state_returns_error() {
    let provider =
      crypto::default_provider().expect("a built-in crypto provider for tests");
    let mut state = State::new(provider.clone(), true);
    state.remote_requested_certificate = true;

    let cache = HandshakeCache::new();
    let cfg = HandshakeConfig::new(provider);

    let flight = Flight5;
    let result = flight.generate(&mut state, &cache, &cfg);

    let (alert, error) = result.expect_err(
            "expected error when generate is called without the required handshake state",
        );
    if let Some(alert) = alert {
      assert_eq!(alert.alert_level, AlertLevel::Fatal);
    }
    assert!(error.is_some(), "expected an error value");
  }
}
