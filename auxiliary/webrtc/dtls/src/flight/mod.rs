pub(crate) mod flight0;
pub(crate) mod flight1;
pub(crate) mod flight2;
pub(crate) mod flight3;
pub(crate) mod flight4;
pub(crate) mod flight4b;
pub(crate) mod flight5;
pub(crate) mod flight5b;
pub(crate) mod flight6;

use std::fmt;

use shared::error::Error;

use crate::alert::*;
use crate::config::HandshakeConfig;
use crate::handshake::handshake_cache::*;
use crate::handshaker::*;
use crate::record_layer::*;
use crate::state::*;

/*
  DTLS messages are grouped into a series of message flights, according
  to the diagrams below.  Although each Flight of messages may consist
  of a number of messages, they should be viewed as monolithic for the
  purpose of timeout and retransmission.
  https://tools.ietf.org/html/rfc4347#section-4.2.4
  Client                                          Server
  ------                                          ------
                                      Waiting                 Flight 0

  ClientHello             -------->                           Flight 1

                          <-------    HelloVerifyRequest      Flight 2

  ClientHello              -------->                           Flight 3

                                             ServerHello    \
                                            Certificate*     \
                                      ServerKeyExchange*      Flight 4
                                     CertificateRequest*     /
                          <--------      ServerHelloDone    /

  Certificate*                                              \
  ClientKeyExchange                                          \
  CertificateVerify*                                          Flight 5
  [ChangeCipherSpec]                                         /
  Finished                -------->                         /

                                      [ChangeCipherSpec]    \ Flight 6
                          <--------             Finished    /

*/

/// What a flight parse makes of a flight the cache cannot hand out: one still arriving is
/// waited for, silently; one whose messages are out of order is the peer's fatal error
/// (RFC 5246 7.4), answered with unexpected_message (7.2.2).
pub(crate) fn pull_failure(err: PullError) -> (Option<Alert>, Option<Error>) {
  match err {
    PullError::OutOfOrder => (
      Some(Alert {
        alert_level: AlertLevel::Fatal,
        alert_description: AlertDescription::UnexpectedMessage,
      }),
      Some(Error::ErrHandshakeMessageOutOfOrder),
    ),
    PullError::Incomplete | PullError::Decode(_) => (None, None),
  }
}

#[derive(Clone, Debug)]
pub(crate) struct Packet {
  pub(crate) record: RecordLayer,
  pub(crate) should_encrypt: bool,
  pub(crate) reset_local_sequence_number: bool,
}

pub(crate) trait Flight:
  fmt::Display + fmt::Debug + Send + Sync
{
  fn is_last_send_flight(&self) -> bool {
    false
  }
  fn is_last_recv_flight(&self) -> bool {
    false
  }
  fn has_retransmit(&self) -> bool {
    true
  }
  /// Whether this server flight waits for the client to echo its cookie (RFC 6347 4.2.1).
  /// Leaving it means the client's address is its own, and only then does the server do the
  /// per-association work: its ECDHE key pair.
  fn verifies_cookie(&self) -> bool {
    false
  }

  fn parse(
    &self,
    //tx: &mut mpsc::Sender<mpsc::Sender<()>>,
    state: &mut State,
    cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Box<dyn Flight>, (Option<Alert>, Option<Error>)>;

  fn generate(
    &self,
    state: &mut State,
    cache: &HandshakeCache,
    cfg: &HandshakeConfig,
  ) -> Result<Vec<Packet>, (Option<Alert>, Option<Error>)>;
}
