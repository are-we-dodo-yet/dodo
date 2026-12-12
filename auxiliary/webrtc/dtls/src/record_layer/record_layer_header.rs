//! The DTLS record header.
//!
//! Thirteen bytes: content type, protocol version, a 16-bit epoch, a 48-bit sequence number, and
//! the body length. The epoch is what DTLS adds over TLS here — it increments on every
//! ChangeCipherSpec, so records protected with the old and new keys can be told apart while a
//! rekey is in flight.
//!
//! The sequence number is 48 bits on the wire but held as a `u64`; [`MAX_SEQUENCE_NUMBER`] is the
//! largest value that fits.
use std::io::Read;
use std::io::Write;

use byteorder::BigEndian;
use byteorder::ReadBytesExt;
use byteorder::WriteBytesExt;
use shared::error::*;

use crate::content::*;

/// Length of the DTLS record header in bytes.
pub const RECORD_LAYER_HEADER_SIZE: usize = 13;
/// The largest sequence number the 48-bit field can hold.
pub const MAX_SEQUENCE_NUMBER: u64 = 0x0000FFFFFFFFFFFF;

/// Major version byte for DTLS 1.2.
pub const DTLS1_2MAJOR: u8 = 0xfe;
/// Minor version byte for DTLS 1.2.
pub const DTLS1_2MINOR: u8 = 0xfd;

/// Major version byte for DTLS 1.0.
pub const DTLS1_0MAJOR: u8 = 0xfe;
/// Minor version byte for DTLS 1.0.
pub const DTLS1_0MINOR: u8 = 0xff;

// VERSION_DTLS12 is the DTLS version in the same style as
// VersionTLSXX from crypto/tls
/// DTLS 1.2 as a single 16-bit value.
pub const VERSION_DTLS12: u16 = 0xfefd;

/// The first byte of every DTLS version: {254, 255} is 1.0, {254, 253} is 1.2, and the second
/// byte goes down as the version goes up.
pub(crate) const DTLS_VERSION_MAJOR: u8 = 0xfe;

impl ProtocolVersion {
  /// Whether this is DTLS 1.2 or a later version of DTLS. A ClientHello with a later version
  /// than the server speaks is answered with the server's highest, 1.2 (RFC 5246 E.1).
  pub(crate) fn is_dtls1_2_or_later(&self) -> bool {
    self.major == DTLS_VERSION_MAJOR && self.minor <= PROTOCOL_VERSION1_2.minor
  }
}

/// DTLS 1.0 as a [`ProtocolVersion`].
pub const PROTOCOL_VERSION1_0: ProtocolVersion = ProtocolVersion {
  major: DTLS1_0MAJOR,
  minor: DTLS1_0MINOR,
};
/// DTLS 1.2 as a [`ProtocolVersion`].
pub const PROTOCOL_VERSION1_2: ProtocolVersion = ProtocolVersion {
  major: DTLS1_2MAJOR,
  minor: DTLS1_2MINOR,
};

/// ## Specifications
///
/// * [RFC 4346 §6.2.1]
///
/// [RFC 4346 §6.2.1]: https://tools.ietf.org/html/rfc4346#section-6.2.1
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct ProtocolVersion {
  /// The major version byte.
  pub major: u8,
  /// The minor version byte.
  pub minor: u8,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
/// The header on every DTLS record.
pub struct RecordLayerHeader {
  /// What the record body holds.
  pub content_type: ContentType,
  /// The record's protocol version.
  pub protocol_version: ProtocolVersion,
  /// The key epoch, incremented on each ChangeCipherSpec so old and new keys can coexist.
  pub epoch: u16,
  /// The record sequence number — a 48-bit field on the wire.
  pub sequence_number: u64, // uint48 in spec
  /// The body length in bytes.
  pub content_len: u16,
}

impl RecordLayerHeader {
  /// Encodes this message to `writer`.
  ///
  /// # Errors
  ///
  /// Fails on a write error, or if a field exceeds the length its wire format allows.
  pub fn marshal<W: Write>(&self, writer: &mut W) -> Result<()> {
    if self.sequence_number > MAX_SEQUENCE_NUMBER {
      return Err(Error::ErrSequenceNumberOverflow);
    }

    writer.write_u8(self.content_type as u8)?;
    writer.write_u8(self.protocol_version.major)?;
    writer.write_u8(self.protocol_version.minor)?;
    writer.write_u16::<BigEndian>(self.epoch)?;

    let be: [u8; 8] = self.sequence_number.to_be_bytes();
    writer.write_all(&be[2..])?; // uint48 in spec

    writer.write_u16::<BigEndian>(self.content_len)?;

    Ok(writer.flush()?)
  }

  /// Decodes one of these messages from `reader`.
  ///
  /// # Errors
  ///
  /// Fails if `reader` is truncated or its contents are not a valid encoding.
  pub fn unmarshal<R: Read>(reader: &mut R) -> Result<Self> {
    let content_type = reader.read_u8()?.into();
    let major = reader.read_u8()?;
    let minor = reader.read_u8()?;
    let epoch = reader.read_u16::<BigEndian>()?;

    // SequenceNumber is stored as uint48, make into uint64
    let mut be: [u8; 8] = [0u8; 8];
    reader.read_exact(&mut be[2..])?;
    let sequence_number = u64::from_be_bytes(be);

    let protocol_version = ProtocolVersion { major, minor };
    // RFC 5246 E.1: a ClientHello may come under any record-layer version of the protocol
    // family ({254, xx}), so every epoch-0 record is taken; which version is spoken is
    // settled by the hellos. Protected records carry the negotiated version (the AEAD
    // additional data covers the field).
    let known = protocol_version == PROTOCOL_VERSION1_0
      || protocol_version == PROTOCOL_VERSION1_2;
    if !known && !(major == DTLS_VERSION_MAJOR && epoch == 0) {
      return Err(Error::ErrUnsupportedProtocolVersion);
    }
    let content_len = reader.read_u16::<BigEndian>()?;

    Ok(RecordLayerHeader {
      content_type,
      protocol_version,
      epoch,
      sequence_number,
      content_len,
    })
  }
}
