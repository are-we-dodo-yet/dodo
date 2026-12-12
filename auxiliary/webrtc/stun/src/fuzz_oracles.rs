//! The checks the STUN fuzz targets run, one function per target of the same name.
//!
//! They live in the crate so that two callers share them: the cargo-fuzz targets in `fuzz/`
//! (built with `--cfg fuzzing`) and the replay test (`fuzz_regressions_test`), which runs every
//! committed input in `fuzz/regressions/<target>/` through the same function in the ordinary
//! test job. Each function panics when its oracle is violated. Not part of the supported API.
#![allow(missing_docs)]

use crate::addr::AlternateServer;
use crate::addr::MappedAddress;
use crate::addr::OtherAddress;
use crate::addr::ResponseOrigin;
use crate::alternate::TryAlternate;
use crate::attributes::ATTR_ALTERNATE_DOMAIN;
use crate::attributes::ATTR_ALTERNATE_SERVER;
use crate::attributes::ATTR_NONCE;
use crate::attributes::ATTR_OTHER_ADDRESS;
use crate::attributes::ATTR_REALM;
use crate::attributes::ATTR_RESPONSE_ORIGIN;
use crate::attributes::ATTR_SOFTWARE;
use crate::attributes::ATTR_USERNAME;
use crate::attributes::ATTR_XOR_PEER_ADDRESS;
use crate::attributes::ATTR_XOR_RELAYED_ADDRESS;
use crate::attributes::STUN_ATTRIBUTES;
use crate::error_code::ErrorCodeAttribute;
use crate::fingerprint::FingerprintAttr;
use crate::integrity::MessageIntegrity;
use crate::integrity::MessageIntegritySha256;
use crate::long_term::LongTermCredentials;
use crate::message::Getter;
use crate::message::MESSAGE_HEADER_SIZE;
use crate::message::Message;
use crate::nonce_cookie::SecurityFeatures;
use crate::password_algorithm::PasswordAlgorithm;
use crate::password_algorithm::PasswordAlgorithms;
use crate::textattrs::TextAttribute;
use crate::uattrs::UnknownAttributes;
use crate::userhash::Userhash;
use crate::validated::Validator;
use crate::xoraddr::XorMappedAddress;

/// A STUN message parsed into a message that already holds attributes: no panic.
pub fn message_unmarshal_binary(data: &[u8]) {
  let mut m = Message::new();
  m.build(&[
    Box::new(TextAttribute::new(ATTR_SOFTWARE, "software".to_owned())),
    Box::new(XorMappedAddress {
      ip: "213.1.223.5".parse().unwrap(),
      port: 0,
    }),
  ])
  .unwrap();

  let _ = m.unmarshal_binary(data);
}

/// A STUN message (RFC 8489) and every attribute decoder the ICE agent and the TURN client
/// call on what a peer or server sends: MAPPED-ADDRESS and its aliases, XOR-MAPPED-ADDRESS
/// (IPv4 and IPv6 lengths), the text attributes, ERROR-CODE, UNKNOWN-ATTRIBUTES, FINGERPRINT
/// and MESSAGE-INTEGRITY, and what RFC 8489 added: MESSAGE-INTEGRITY-SHA256, USERHASH,
/// PASSWORD-ALGORITHM(S), ALTERNATE-DOMAIN, the nonce cookie, the validator, the long-term
/// challenge and the 300 (Try Alternate) reader. Decoding happens lazily, attribute by
/// attribute, so parsing the message alone never reaches these. Oracle: no panic.
pub fn message_attributes(data: &[u8]) {
  let mut m = Message::new();
  if m.unmarshal_binary(data).is_err() {
    return;
  }

  let _ = XorMappedAddress::default().get_from(&m);
  for t in [ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS] {
    let _ = XorMappedAddress::default().get_from_as(&m, t);
  }
  let _ = MappedAddress::default().get_from(&m);
  for t in [
    ATTR_ALTERNATE_SERVER,
    ATTR_RESPONSE_ORIGIN,
    ATTR_OTHER_ADDRESS,
  ] {
    let _ = MappedAddress::default().get_from_as(&m, t);
  }
  let _ = AlternateServer::default().get_from(&m);
  let _ = ResponseOrigin::default().get_from(&m);
  let _ = OtherAddress::default().get_from(&m);
  for t in [
    ATTR_USERNAME,
    ATTR_REALM,
    ATTR_NONCE,
    ATTR_SOFTWARE,
    ATTR_ALTERNATE_DOMAIN,
  ] {
    let _ = TextAttribute::get_from_as(&m, t);
  }
  if let Ok(nonce) = TextAttribute::get_from_as(&m, ATTR_NONCE) {
    let _ = SecurityFeatures::from_nonce(&nonce.text);
  }
  let _ = PasswordAlgorithm::default().get_from(&m);
  let _ = PasswordAlgorithms::default().get_from(&m);
  let _ = Userhash::default().get_from(&m);
  let _ = m.unknown_required_attributes(&STUN_ATTRIBUTES);
  let _ = ErrorCodeAttribute::default().get_from(&m);
  let _ = UnknownAttributes(Vec::new()).get_from(&m);
  let _ = FingerprintAttr.check(&m);

  if let Ok(provider) = crate::crypto::default_provider() {
    // A short-term key, as ICE uses; TURN's long-term key is a key of the same kind.
    let crypto = provider.crypto();
    let _ = MessageIntegrity::check(&mut m, b"password", crypto);
    let _ =
      MessageIntegritySha256::check_truncated(&m, 16, b"password", crypto);

    // The receive path of a usage: every check, then only the covered attributes.
    let validator = Validator::new()
      .known_attributes(&STUN_ATTRIBUTES)
      .allow_truncated_sha256(16);
    let _ = validator.authenticate(&m, b"password", crypto);
    if let Ok(view) = validator.unauthenticated(&m) {
      let _ = TryAlternate::from_response(&view);
    }
    if let Ok(mut credentials) = LongTermCredentials::new("user", "password") {
      let _ = credentials.challenge(&m, &m, crypto);
      let _ = credentials.check_response(&m, &Validator::new(), crypto);
    }
  }
}

/// Round trip of a STUN message (RFC 8489 sections 5 and 14).
///
/// * The header's length is what was consumed: 20 octets of header plus the length field, and
///   the attributes (each a 4-octet header and its value padded to 4) fill exactly that.
/// * Encoding the parsed message gives bytes that parse to an equal message (type, transaction
///   id, length and every attribute, in order), of the same length as the input; encoding that
///   again gives the same bytes (only attribute padding, which the parser does not keep, may
///   differ from the input).
pub fn message_roundtrip(data: &[u8]) {
  let mut first = Message::new();
  if first.unmarshal_binary(data).is_err() {
    return;
  }
  assert_eq!(
    MESSAGE_HEADER_SIZE + first.length as usize,
    data.len(),
    "the length field accounts for every octet after the header"
  );
  let attributes_len: usize = first
    .attributes
    .0
    .iter()
    .map(|a| 4 + (usize::from(a.length)).div_ceil(4) * 4)
    .sum();
  assert_eq!(
    attributes_len, first.length as usize,
    "the attributes, padded, fill the length the header declares"
  );
  for a in &first.attributes.0 {
    assert_eq!(usize::from(a.length), a.value.len(), "{:?}", a.typ);
  }

  let mut encoded = first.clone();
  encoded.encode();
  assert_eq!(
    encoded.raw.len(),
    data.len(),
    "encoding keeps the message's size"
  );

  let mut second = Message::new();
  second
    .unmarshal_binary(&encoded.raw)
    .expect("an encoded message parses");
  assert_eq!(second, first, "parse(encode(parse(x))) == parse(x)");

  let mut again = second.clone();
  again.encode();
  assert_eq!(again.raw, encoded.raw, "encoding is a fixed point");
}

/// One datagram through the Binding server ([`crate::server`]), without and with short-term
/// credentials, from an IPv4 or IPv6 source (the first byte picks), and through the stream
/// framer (the rate limiter takes time, which an oracle has none of; its unit tests cover it).
/// Oracles: no panic; nothing but a Binding request is answered; an answer is a Binding
/// success or error response of the request's transaction with a valid FINGERPRINT; a success
/// is never larger than header, SOFTWARE, XOR-MAPPED-ADDRESS, integrity and FINGERPRINT (96
/// bytes), an error never larger than the request plus 64 bytes (no reflection
/// amplification); the same input gets the same answer.
pub fn server_handle_datagram(data: &[u8]) {
  use std::net::SocketAddr;

  use crate::message::BINDING_ERROR;
  use crate::message::BINDING_REQUEST;
  use crate::message::BINDING_SUCCESS;
  use crate::message::MESSAGE_HEADER_SIZE;
  use crate::server::BindingServer;
  use crate::server::DEFAULT_MAX_STREAM_MESSAGE;
  use crate::server::stream_message_len;

  let Some((&selector, datagram)) = data.split_first() else {
    return;
  };
  let source: SocketAddr = if selector & 1 == 0 {
    "198.51.100.7:40000".parse().unwrap()
  } else {
    "[2001:db8::7]:40001".parse().unwrap()
  };
  let provider =
    crypto::default_provider().expect("a built-in crypto provider");
  let servers = [
    BindingServer::new(),
    BindingServer::new()
      .with_short_term_credentials("user", "password", provider)
      .unwrap(),
  ];
  let is_request = datagram.len() >= MESSAGE_HEADER_SIZE
    && u16::from_be_bytes([datagram[0], datagram[1]])
      == BINDING_REQUEST.value();
  for server in &servers {
    let Some(response) = server.handle(datagram, source) else {
      continue;
    };
    assert!(is_request, "only a Binding request is answered");
    assert_eq!(server.handle(datagram, source).as_ref(), Some(&response));
    let mut m = Message::new();
    m.unmarshal_binary(&response).expect("the answer decodes");
    assert_eq!(&m.transaction_id.0[..], &datagram[8..MESSAGE_HEADER_SIZE]);
    FingerprintAttr
      .check(&m)
      .expect("the answer's FINGERPRINT is right");
    if m.typ == BINDING_SUCCESS {
      assert!(response.len() <= 96, "success of {} bytes", response.len());
      XorMappedAddress::default()
        .get_from(&m)
        .expect("a success carries XOR-MAPPED-ADDRESS");
    } else {
      assert_eq!(m.typ, BINDING_ERROR);
      assert!(response.len() <= datagram.len() + 64);
    }
  }

  match stream_message_len(datagram, DEFAULT_MAX_STREAM_MESSAGE) {
    Ok(Some(n)) => {
      assert!((MESSAGE_HEADER_SIZE..=DEFAULT_MAX_STREAM_MESSAGE).contains(&n))
    }
    Ok(None) => assert!(datagram.len() < MESSAGE_HEADER_SIZE),
    Err(_) => {}
  }
}
