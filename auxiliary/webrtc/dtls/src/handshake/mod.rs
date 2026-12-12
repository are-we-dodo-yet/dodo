//! DTLS handshake messages.
//!
//! Each message type has its own module; [`HandshakeMessage`] is the parsed union of them and
//! [`Handshake`] pairs one with its [`HandshakeHeader`].
//!
//! Two things distinguish this from a TLS handshake. Messages carry a sequence number and
//! fragment offsets, because a handshake message may be larger than a datagram and must be
//! reassembled. And the server may answer a ClientHello with a
//! [`HelloVerifyRequest`](crate::handshake::handshake_message_hello_verify_request) carrying a cookie, which the
//! client echoes — a cheap defence against using the handshake for amplification.
//!
//! [`handshake_cache`] retains the messages so the hash in `Finished` can be computed over
//! exactly what both sides saw.
/// Buffers handshake messages so their hash can be computed for `Finished` verification.
pub mod handshake_cache;
/// The header prefixing every handshake message, including fragment offsets.
pub mod handshake_header;
/// Certificate: the sender's certificate chain.
pub mod handshake_message_certificate;
/// CertificateRequest: the server asks the client to authenticate.
pub mod handshake_message_certificate_request;
/// CertificateVerify: proves possession of the certificate's private key.
pub mod handshake_message_certificate_verify;
/// ClientHello: opens the handshake with the client's offers.
pub mod handshake_message_client_hello;
/// ClientKeyExchange: the client's half of the key agreement.
pub mod handshake_message_client_key_exchange;
/// Finished: a hash over the handshake, proving both sides saw the same messages.
pub mod handshake_message_finished;
/// HelloVerifyRequest: DTLS's cookie exchange, which resists amplification attacks.
pub mod handshake_message_hello_verify_request;
/// NewSessionTicket (RFC 5077): a ticket the client may resume the session with.
pub mod handshake_message_new_session_ticket;
/// ServerHello: the server's chosen parameters.
pub mod handshake_message_server_hello;
/// ServerHelloDone: the server has finished its first flight.
pub mod handshake_message_server_hello_done;
/// ServerKeyExchange: the server's half of the key agreement.
pub mod handshake_message_server_key_exchange;
/// The 32-byte random each side contributes to key derivation.
pub mod handshake_random;

use std::fmt;
use std::io::Read;
use std::io::Write;

use handshake_header::*;
use handshake_message_certificate::*;
use handshake_message_certificate_request::*;
use handshake_message_certificate_verify::*;
use handshake_message_client_hello::*;
use handshake_message_client_key_exchange::*;
use handshake_message_finished::*;
use handshake_message_hello_verify_request::*;
use handshake_message_new_session_ticket::*;
use handshake_message_server_hello::*;
use handshake_message_server_hello_done::*;
use handshake_message_server_key_exchange::*;
use shared::error::*;

use super::content::*;

/// ## Specifications
///
/// * [RFC 5246 §7.4]
///
/// [RFC 5246 §7.4]: https://tools.ietf.org/html/rfc5246#section-7.4
#[derive(Default, Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandshakeType {
  /// `HELLO_REQUEST` (`0`).
  HelloRequest = 0,
  /// `CLIENT_HELLO` (`1`).
  ClientHello = 1,
  /// `SERVER_HELLO` (`2`).
  ServerHello = 2,
  /// `HELLO_VERIFY_REQUEST` (`3`).
  HelloVerifyRequest = 3,
  /// `NEW_SESSION_TICKET` (`4`, RFC 5077).
  NewSessionTicket = 4,
  /// `CERTIFICATE` (`11`).
  Certificate = 11,
  /// `SERVER_KEY_EXCHANGE` (`12`).
  ServerKeyExchange = 12,
  /// `CERTIFICATE_REQUEST` (`13`).
  CertificateRequest = 13,
  /// `SERVER_HELLO_DONE` (`14`).
  ServerHelloDone = 14,
  /// `CERTIFICATE_VERIFY` (`15`).
  CertificateVerify = 15,
  /// `CLIENT_KEY_EXCHANGE` (`16`).
  ClientKeyExchange = 16,
  /// `FINISHED` (`20`).
  Finished = 20,
  #[default]
  /// A handshake type this crate does not recognise.
  Invalid,
}

impl fmt::Display for HandshakeType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match *self {
      HandshakeType::HelloRequest => write!(f, "HelloRequest"),
      HandshakeType::ClientHello => write!(f, "ClientHello"),
      HandshakeType::ServerHello => write!(f, "ServerHello"),
      HandshakeType::HelloVerifyRequest => write!(f, "HelloVerifyRequest"),
      HandshakeType::NewSessionTicket => write!(f, "NewSessionTicket"),
      HandshakeType::Certificate => write!(f, "Certificate"),
      HandshakeType::ServerKeyExchange => write!(f, "ServerKeyExchange"),
      HandshakeType::CertificateRequest => write!(f, "CertificateRequest"),
      HandshakeType::ServerHelloDone => write!(f, "ServerHelloDone"),
      HandshakeType::CertificateVerify => write!(f, "CertificateVerify"),
      HandshakeType::ClientKeyExchange => write!(f, "ClientKeyExchange"),
      HandshakeType::Finished => write!(f, "Finished"),
      HandshakeType::Invalid => write!(f, "Invalid"),
    }
  }
}

impl From<u8> for HandshakeType {
  fn from(val: u8) -> Self {
    match val {
      0 => HandshakeType::HelloRequest,
      1 => HandshakeType::ClientHello,
      2 => HandshakeType::ServerHello,
      3 => HandshakeType::HelloVerifyRequest,
      4 => HandshakeType::NewSessionTicket,
      11 => HandshakeType::Certificate,
      12 => HandshakeType::ServerKeyExchange,
      13 => HandshakeType::CertificateRequest,
      14 => HandshakeType::ServerHelloDone,
      15 => HandshakeType::CertificateVerify,
      16 => HandshakeType::ClientKeyExchange,
      20 => HandshakeType::Finished,
      _ => HandshakeType::Invalid,
    }
  }
}

#[derive(PartialEq, Debug, Clone)]
/// A parsed handshake message.
#[non_exhaustive]
pub enum HandshakeMessage {
  //HelloRequest(errNotImplemented),
  /// ClientHello, which opens the handshake.
  ClientHello(HandshakeMessageClientHello),
  /// ServerHello, carrying the server's chosen parameters.
  ServerHello(HandshakeMessageServerHello),
  /// HelloVerifyRequest, DTLS's cookie challenge.
  HelloVerifyRequest(HandshakeMessageHelloVerifyRequest),
  /// NewSessionTicket, a ticket for a later resumption (RFC 5077).
  NewSessionTicket(HandshakeMessageNewSessionTicket),
  /// Certificate, carrying a certificate chain.
  Certificate(HandshakeMessageCertificate),
  /// ServerKeyExchange, the server's key-agreement share.
  ServerKeyExchange(HandshakeMessageServerKeyExchange),
  /// CertificateRequest, asking the client to authenticate.
  CertificateRequest(HandshakeMessageCertificateRequest),
  /// ServerHelloDone, ending the server's first flight.
  ServerHelloDone(HandshakeMessageServerHelloDone),
  /// CertificateVerify, proving possession of the certificate key.
  CertificateVerify(HandshakeMessageCertificateVerify),
  /// ClientKeyExchange, the client's key-agreement share.
  ClientKeyExchange(HandshakeMessageClientKeyExchange),
  /// Finished, a hash over the handshake that both sides verify.
  Finished(HandshakeMessageFinished),
}

impl HandshakeMessage {
  /// The handshake type that identifies this message on the wire.
  pub fn handshake_type(&self) -> HandshakeType {
    match self {
      HandshakeMessage::ClientHello(msg) => msg.handshake_type(),
      HandshakeMessage::ServerHello(msg) => msg.handshake_type(),
      HandshakeMessage::HelloVerifyRequest(msg) => msg.handshake_type(),
      HandshakeMessage::NewSessionTicket(msg) => msg.handshake_type(),
      HandshakeMessage::Certificate(msg) => msg.handshake_type(),
      HandshakeMessage::ServerKeyExchange(msg) => msg.handshake_type(),
      HandshakeMessage::CertificateRequest(msg) => msg.handshake_type(),
      HandshakeMessage::ServerHelloDone(msg) => msg.handshake_type(),
      HandshakeMessage::CertificateVerify(msg) => msg.handshake_type(),
      HandshakeMessage::ClientKeyExchange(msg) => msg.handshake_type(),
      HandshakeMessage::Finished(msg) => msg.handshake_type(),
    }
  }

  /// The encoded size of this message in bytes.
  pub fn size(&self) -> usize {
    match self {
      HandshakeMessage::ClientHello(msg) => msg.size(),
      HandshakeMessage::ServerHello(msg) => msg.size(),
      HandshakeMessage::HelloVerifyRequest(msg) => msg.size(),
      HandshakeMessage::NewSessionTicket(msg) => msg.size(),
      HandshakeMessage::Certificate(msg) => msg.size(),
      HandshakeMessage::ServerKeyExchange(msg) => msg.size(),
      HandshakeMessage::CertificateRequest(msg) => msg.size(),
      HandshakeMessage::ServerHelloDone(msg) => msg.size(),
      HandshakeMessage::CertificateVerify(msg) => msg.size(),
      HandshakeMessage::ClientKeyExchange(msg) => msg.size(),
      HandshakeMessage::Finished(msg) => msg.size(),
    }
  }

  /// Encodes this message to `writer`.
  ///
  /// # Errors
  ///
  /// Fails on a write error, or if a field exceeds the length its wire format allows.
  pub fn marshal<W: Write>(&self, writer: &mut W) -> Result<()> {
    match self {
      HandshakeMessage::ClientHello(msg) => msg.marshal(writer)?,
      HandshakeMessage::ServerHello(msg) => msg.marshal(writer)?,
      HandshakeMessage::HelloVerifyRequest(msg) => msg.marshal(writer)?,
      HandshakeMessage::NewSessionTicket(msg) => msg.marshal(writer)?,
      HandshakeMessage::Certificate(msg) => msg.marshal(writer)?,
      HandshakeMessage::ServerKeyExchange(msg) => msg.marshal(writer)?,
      HandshakeMessage::CertificateRequest(msg) => msg.marshal(writer)?,
      HandshakeMessage::ServerHelloDone(msg) => msg.marshal(writer)?,
      HandshakeMessage::CertificateVerify(msg) => msg.marshal(writer)?,
      HandshakeMessage::ClientKeyExchange(msg) => msg.marshal(writer)?,
      HandshakeMessage::Finished(msg) => msg.marshal(writer)?,
    }

    Ok(())
  }
}

// The handshake protocol is responsible for selecting a cipher spec and
// generating a master secret, which together comprise the primary
// cryptographic parameters associated with a secure session.  The
// handshake protocol can also optionally authenticate parties who have
// certificates signed by a trusted certificate authority.
// https://tools.ietf.org/html/rfc5246#section-7.3
#[derive(PartialEq, Debug, Clone)]
/// A handshake record: its header plus the message it carries.
pub struct Handshake {
  pub(crate) handshake_header: HandshakeHeader,
  pub(crate) handshake_message: HandshakeMessage,
}

impl Handshake {
  /// Wraps a message in a handshake record, filling in its header.
  pub fn new(handshake_message: HandshakeMessage) -> Self {
    Handshake {
      handshake_header: HandshakeHeader {
        handshake_type: handshake_message.handshake_type(),
        length: handshake_message.size() as u32,
        message_sequence: 0,
        fragment_offset: 0,
        fragment_length: handshake_message.size() as u32,
      },
      handshake_message,
    }
  }

  /// The record content type this message is carried in.
  pub fn content_type(&self) -> ContentType {
    ContentType::Handshake
  }

  /// The encoded size of this message in bytes.
  pub fn size(&self) -> usize {
    self.handshake_header.size() + self.handshake_message.size()
  }

  /// Encodes this message to `writer`.
  ///
  /// # Errors
  ///
  /// Fails on a write error, or if a field exceeds the length its wire format allows.
  pub fn marshal<W: Write>(&self, writer: &mut W) -> Result<()> {
    self.handshake_header.marshal(writer)?;
    self.handshake_message.marshal(writer)?;
    Ok(())
  }

  /// Decodes one of these messages from `reader`.
  ///
  /// # Errors
  ///
  /// Fails if `reader` is truncated or its contents are not a valid encoding.
  pub fn unmarshal<R: Read>(reader: &mut R) -> Result<Self> {
    let handshake_header = HandshakeHeader::unmarshal(reader)?;
    if matches!(
      handshake_header.handshake_type,
      HandshakeType::HelloRequest | HandshakeType::Invalid
    ) {
      return Err(Error::ErrNotImplemented);
    }

    // Each parser is given exactly the `length` bytes the header announces (a hello may or
    // may not end with an extensions block, RFC 5246 7.4.1.2 and 7.4.1.3, so its parser has
    // to know where the message ends), and bytes a message's own fields leave over are an
    // error: the message is not the one its sender meant, or not well formed (RFC 5246
    // 7.2.2 decode_error: "the length of the message was incorrect").
    let body = read_body(reader, handshake_header.length)?;
    let mut rest = body.as_slice();
    let handshake_message = match handshake_header.handshake_type {
      HandshakeType::ClientHello => HandshakeMessage::ClientHello(
        HandshakeMessageClientHello::unmarshal(&mut rest)?,
      ),
      HandshakeType::ServerHello => HandshakeMessage::ServerHello(
        HandshakeMessageServerHello::unmarshal(&mut rest)?,
      ),
      HandshakeType::HelloVerifyRequest => {
        HandshakeMessage::HelloVerifyRequest(
          HandshakeMessageHelloVerifyRequest::unmarshal(&mut rest)?,
        )
      }
      HandshakeType::NewSessionTicket => HandshakeMessage::NewSessionTicket(
        HandshakeMessageNewSessionTicket::unmarshal(&mut rest)?,
      ),
      HandshakeType::Certificate => HandshakeMessage::Certificate(
        HandshakeMessageCertificate::unmarshal(&mut rest)?,
      ),
      HandshakeType::ServerKeyExchange => HandshakeMessage::ServerKeyExchange(
        HandshakeMessageServerKeyExchange::unmarshal(&mut rest)?,
      ),
      HandshakeType::CertificateRequest => {
        HandshakeMessage::CertificateRequest(
          HandshakeMessageCertificateRequest::unmarshal(&mut rest)?,
        )
      }
      HandshakeType::ServerHelloDone => HandshakeMessage::ServerHelloDone(
        HandshakeMessageServerHelloDone::unmarshal(&mut rest)?,
      ),
      HandshakeType::CertificateVerify => HandshakeMessage::CertificateVerify(
        HandshakeMessageCertificateVerify::unmarshal(&mut rest)?,
      ),
      HandshakeType::ClientKeyExchange => HandshakeMessage::ClientKeyExchange(
        HandshakeMessageClientKeyExchange::unmarshal(&mut rest)?,
      ),
      HandshakeType::Finished => {
        let finished = HandshakeMessageFinished::unmarshal(&mut rest)?;
        // RFC 5246 7.4.9: verify_data[verify_data_length], 12 bytes for every suite
        // that does not say otherwise, which is every DTLS 1.2 suite of this crate.
        if finished.verify_data.len() != FINISHED_VERIFY_DATA_LENGTH {
          return Err(Error::ErrInvalidPacketLength);
        }
        HandshakeMessage::Finished(finished)
      }
      HandshakeType::HelloRequest | HandshakeType::Invalid => {
        return Err(Error::ErrNotImplemented);
      }
    };
    if !rest.is_empty() {
      return Err(Error::ErrInvalidPacketLength);
    }

    Ok(Handshake {
      handshake_header,
      handshake_message,
    })
  }
}

/// The length of a DTLS 1.2 Finished's verify_data (RFC 5246 7.4.9).
pub(crate) const FINISHED_VERIFY_DATA_LENGTH: usize = 12;

/// Reads the `length` bytes of a handshake message body.
fn read_body<R: Read>(reader: &mut R, length: u32) -> Result<Vec<u8>> {
  let mut body = vec![];
  reader.take(length as u64).read_to_end(&mut body)?;
  if body.len() != length as usize {
    return Err(Error::ErrBufferTooSmall);
  }
  Ok(body)
}
