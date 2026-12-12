use std::any::Any;
use std::fmt;
use std::ops::Index;

use bytes::Buf;
use bytes::BufMut;
use bytes::Bytes;
use bytes::BytesMut;
use shared::error::Error;
use shared::error::Result;

use crate::chunk::Chunk;
use crate::chunk::chunk_abort::ChunkAbort;
use crate::chunk::chunk_cookie_ack::ChunkCookieAck;
use crate::chunk::chunk_cookie_echo::ChunkCookieEcho;
use crate::chunk::chunk_error::ChunkError;
use crate::chunk::chunk_forward_tsn::ChunkForwardTsn;
use crate::chunk::chunk_header::*;
use crate::chunk::chunk_heartbeat::ChunkHeartbeat;
use crate::chunk::chunk_heartbeat_ack::ChunkHeartbeatAck;
use crate::chunk::chunk_i_forward_tsn::ChunkIForwardTsn;
use crate::chunk::chunk_init::ChunkInit;
use crate::chunk::chunk_padding::ChunkPadding;
use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_reconfig::ChunkReconfig;
use crate::chunk::chunk_selective_ack::ChunkSelectiveAck;
use crate::chunk::chunk_shutdown::ChunkShutdown;
use crate::chunk::chunk_shutdown_ack::ChunkShutdownAck;
use crate::chunk::chunk_shutdown_complete::ChunkShutdownComplete;
use crate::chunk::chunk_type::*;
use crate::chunk::chunk_unknown::ChunkUnknown;
use crate::util::*;

/// Concrete SCTP chunk enum stored inline inside [`Packet`], avoiding per-chunk heap
/// allocations (`Box<dyn Chunk>`) and dynamic `Any` downcasting on the hot DATA/SACK paths.
/// Only the two rare, large control chunks (`Init` and `Reconfig`) are boxed so the enum
/// stays compact.
#[derive(Debug)]
pub(crate) enum PacketChunk {
  PayloadData(ChunkPayloadData),
  SelectiveAck(ChunkSelectiveAck),
  Init(Box<ChunkInit>),
  Abort(ChunkAbort),
  CookieEcho(ChunkCookieEcho),
  CookieAck(ChunkCookieAck),
  Heartbeat(ChunkHeartbeat),
  HeartbeatAck(ChunkHeartbeatAck),
  Reconfig(Box<ChunkReconfig>),
  Padding(ChunkPadding),
  ForwardTsn(ChunkForwardTsn),
  IForwardTsn(ChunkIForwardTsn),
  Error(ChunkError),
  Shutdown(ChunkShutdown),
  ShutdownAck(ChunkShutdownAck),
  ShutdownComplete(ChunkShutdownComplete),
  Unknown(ChunkUnknown),
}

impl PacketChunk {
  pub(crate) fn header(&self) -> ChunkHeader {
    match self {
      Self::PayloadData(c) => c.header(),
      Self::SelectiveAck(c) => c.header(),
      Self::Init(c) => c.header(),
      Self::Abort(c) => c.header(),
      Self::CookieEcho(c) => c.header(),
      Self::CookieAck(c) => c.header(),
      Self::Heartbeat(c) => c.header(),
      Self::HeartbeatAck(c) => c.header(),
      Self::Reconfig(c) => c.header(),
      Self::Padding(c) => c.header(),
      Self::ForwardTsn(c) => c.header(),
      Self::IForwardTsn(c) => c.header(),
      Self::Error(c) => c.header(),
      Self::Shutdown(c) => c.header(),
      Self::ShutdownAck(c) => c.header(),
      Self::ShutdownComplete(c) => c.header(),
      Self::Unknown(c) => c.header(),
    }
  }

  pub(crate) fn marshal_to(&self, buf: &mut BytesMut) -> Result<usize> {
    match self {
      Self::PayloadData(c) => c.marshal_to(buf),
      Self::SelectiveAck(c) => c.marshal_to(buf),
      Self::Init(c) => c.marshal_to(buf),
      Self::Abort(c) => c.marshal_to(buf),
      Self::CookieEcho(c) => c.marshal_to(buf),
      Self::CookieAck(c) => c.marshal_to(buf),
      Self::Heartbeat(c) => c.marshal_to(buf),
      Self::HeartbeatAck(c) => c.marshal_to(buf),
      Self::Reconfig(c) => c.marshal_to(buf),
      Self::Padding(c) => c.marshal_to(buf),
      Self::ForwardTsn(c) => c.marshal_to(buf),
      Self::IForwardTsn(c) => c.marshal_to(buf),
      Self::Error(c) => c.marshal_to(buf),
      Self::Shutdown(c) => c.marshal_to(buf),
      Self::ShutdownAck(c) => c.marshal_to(buf),
      Self::ShutdownComplete(c) => c.marshal_to(buf),
      Self::Unknown(c) => c.marshal_to(buf),
    }
  }

  #[cfg(any(fuzzing, test))]
  pub(crate) fn marshal(&self) -> Result<Bytes> {
    let capacity = CHUNK_HEADER_SIZE + self.value_length();
    let mut buf = BytesMut::with_capacity(capacity);
    self.marshal_to(&mut buf)?;
    Ok(buf.freeze())
  }

  pub(crate) fn check(&self) -> Result<()> {
    match self {
      Self::PayloadData(c) => c.check(),
      Self::SelectiveAck(c) => c.check(),
      Self::Init(c) => c.check(),
      Self::Abort(c) => c.check(),
      Self::CookieEcho(c) => c.check(),
      Self::CookieAck(c) => c.check(),
      Self::Heartbeat(c) => c.check(),
      Self::HeartbeatAck(c) => c.check(),
      Self::Reconfig(c) => c.check(),
      Self::Padding(c) => c.check(),
      Self::ForwardTsn(c) => c.check(),
      Self::IForwardTsn(c) => c.check(),
      Self::Error(c) => c.check(),
      Self::Shutdown(c) => c.check(),
      Self::ShutdownAck(c) => c.check(),
      Self::ShutdownComplete(c) => c.check(),
      Self::Unknown(c) => c.check(),
    }
  }

  pub(crate) fn value_length(&self) -> usize {
    match self {
      Self::PayloadData(c) => c.value_length(),
      Self::SelectiveAck(c) => c.value_length(),
      Self::Init(c) => c.value_length(),
      Self::Abort(c) => c.value_length(),
      Self::CookieEcho(c) => c.value_length(),
      Self::CookieAck(c) => c.value_length(),
      Self::Heartbeat(c) => c.value_length(),
      Self::HeartbeatAck(c) => c.value_length(),
      Self::Reconfig(c) => c.value_length(),
      Self::Padding(c) => c.value_length(),
      Self::ForwardTsn(c) => c.value_length(),
      Self::IForwardTsn(c) => c.value_length(),
      Self::Error(c) => c.value_length(),
      Self::Shutdown(c) => c.value_length(),
      Self::ShutdownAck(c) => c.value_length(),
      Self::ShutdownComplete(c) => c.value_length(),
      Self::Unknown(c) => c.value_length(),
    }
  }

  /// Borrow the underlying concrete chunk as `&dyn Any` (used by unit tests and diagnostic
  /// helpers; production hot paths match on [`PacketChunk`] directly).
  pub(crate) fn as_any(&self) -> &dyn Any {
    match self {
      Self::PayloadData(c) => c,
      Self::SelectiveAck(c) => c,
      Self::Init(c) => c.as_ref(),
      Self::Abort(c) => c,
      Self::CookieEcho(c) => c,
      Self::CookieAck(c) => c,
      Self::Heartbeat(c) => c,
      Self::HeartbeatAck(c) => c,
      Self::Reconfig(c) => c.as_ref(),
      Self::Padding(c) => c,
      Self::ForwardTsn(c) => c,
      Self::IForwardTsn(c) => c,
      Self::Error(c) => c,
      Self::Shutdown(c) => c,
      Self::ShutdownAck(c) => c,
      Self::ShutdownComplete(c) => c,
      Self::Unknown(c) => c,
    }
  }
}

impl fmt::Display for PacketChunk {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::PayloadData(c) => write!(f, "{c}"),
      Self::SelectiveAck(c) => write!(f, "{c}"),
      Self::Init(c) => write!(f, "{c}"),
      Self::Abort(c) => write!(f, "{c}"),
      Self::CookieEcho(c) => write!(f, "{c}"),
      Self::CookieAck(c) => write!(f, "{c}"),
      Self::Heartbeat(c) => write!(f, "{c}"),
      Self::HeartbeatAck(c) => write!(f, "{c}"),
      Self::Reconfig(c) => write!(f, "{c}"),
      Self::Padding(c) => write!(f, "{c}"),
      Self::ForwardTsn(c) => write!(f, "{c}"),
      Self::IForwardTsn(c) => write!(f, "{c}"),
      Self::Error(c) => write!(f, "{c}"),
      Self::Shutdown(c) => write!(f, "{c}"),
      Self::ShutdownAck(c) => write!(f, "{c}"),
      Self::ShutdownComplete(c) => write!(f, "{c}"),
      Self::Unknown(c) => write!(f, "{c}"),
    }
  }
}

impl From<ChunkPayloadData> for PacketChunk {
  fn from(c: ChunkPayloadData) -> Self {
    Self::PayloadData(c)
  }
}
impl From<ChunkSelectiveAck> for PacketChunk {
  fn from(c: ChunkSelectiveAck) -> Self {
    Self::SelectiveAck(c)
  }
}
impl From<ChunkInit> for PacketChunk {
  fn from(c: ChunkInit) -> Self {
    Self::Init(Box::new(c))
  }
}
impl From<ChunkAbort> for PacketChunk {
  fn from(c: ChunkAbort) -> Self {
    Self::Abort(c)
  }
}
impl From<ChunkCookieEcho> for PacketChunk {
  fn from(c: ChunkCookieEcho) -> Self {
    Self::CookieEcho(c)
  }
}
impl From<ChunkCookieAck> for PacketChunk {
  fn from(c: ChunkCookieAck) -> Self {
    Self::CookieAck(c)
  }
}
impl From<ChunkHeartbeat> for PacketChunk {
  fn from(c: ChunkHeartbeat) -> Self {
    Self::Heartbeat(c)
  }
}
impl From<ChunkHeartbeatAck> for PacketChunk {
  fn from(c: ChunkHeartbeatAck) -> Self {
    Self::HeartbeatAck(c)
  }
}
impl From<ChunkReconfig> for PacketChunk {
  fn from(c: ChunkReconfig) -> Self {
    Self::Reconfig(Box::new(c))
  }
}
impl From<ChunkPadding> for PacketChunk {
  fn from(c: ChunkPadding) -> Self {
    Self::Padding(c)
  }
}
impl From<ChunkForwardTsn> for PacketChunk {
  fn from(c: ChunkForwardTsn) -> Self {
    Self::ForwardTsn(c)
  }
}
impl From<ChunkIForwardTsn> for PacketChunk {
  fn from(c: ChunkIForwardTsn) -> Self {
    Self::IForwardTsn(c)
  }
}
impl From<ChunkError> for PacketChunk {
  fn from(c: ChunkError) -> Self {
    Self::Error(c)
  }
}
impl From<ChunkShutdown> for PacketChunk {
  fn from(c: ChunkShutdown) -> Self {
    Self::Shutdown(c)
  }
}
impl From<ChunkShutdownAck> for PacketChunk {
  fn from(c: ChunkShutdownAck) -> Self {
    Self::ShutdownAck(c)
  }
}
impl From<ChunkShutdownComplete> for PacketChunk {
  fn from(c: ChunkShutdownComplete) -> Self {
    Self::ShutdownComplete(c)
  }
}
impl From<ChunkUnknown> for PacketChunk {
  fn from(c: ChunkUnknown) -> Self {
    Self::Unknown(c)
  }
}

/// Inline storage for the chunks of an SCTP [`Packet`]: avoids heap allocation for the
/// common 1-chunk (DATA, SACK) and 2-chunk (DATA+SACK) packets, spilling to `Vec` for 3+.
#[derive(Default, Debug)]
pub(crate) enum PacketChunks {
  #[default]
  Empty,
  One(PacketChunk),
  Two(PacketChunk, PacketChunk),
  Many(Vec<PacketChunk>),
}

impl PacketChunks {
  pub(crate) fn new() -> Self {
    Self::Empty
  }

  pub(crate) fn single(chunk: impl Into<PacketChunk>) -> Self {
    Self::One(chunk.into())
  }

  pub(crate) fn push(&mut self, chunk: impl Into<PacketChunk>) {
    let chunk = chunk.into();
    match std::mem::take(self) {
      Self::Empty => *self = Self::One(chunk),
      Self::One(a) => *self = Self::Two(a, chunk),
      Self::Two(a, b) => *self = Self::Many(vec![a, b, chunk]),
      Self::Many(mut v) => {
        v.push(chunk);
        *self = Self::Many(v);
      }
    }
  }

  pub(crate) fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::One(_) => 1,
      Self::Two(_, _) => 2,
      Self::Many(v) => v.len(),
    }
  }

  pub(crate) fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }

  pub(crate) fn first(&self) -> Option<&PacketChunk> {
    match self {
      Self::Empty => None,
      Self::One(a) | Self::Two(a, _) => Some(a),
      Self::Many(v) => v.first(),
    }
  }

  pub(crate) fn iter(&self) -> PacketChunksIter<'_> {
    PacketChunksIter {
      chunks: self,
      index: 0,
    }
  }
}

impl Index<usize> for PacketChunks {
  type Output = PacketChunk;

  fn index(&self, idx: usize) -> &Self::Output {
    match (self, idx) {
      (Self::One(a), 0) => a,
      (Self::Two(a, _), 0) => a,
      (Self::Two(_, b), 1) => b,
      (Self::Many(v), i) => &v[i],
      _ => panic!("PacketChunks index out of bounds: {idx} >= {}", self.len()),
    }
  }
}

pub(crate) struct PacketChunksIter<'a> {
  chunks: &'a PacketChunks,
  index: usize,
}

impl<'a> Iterator for PacketChunksIter<'a> {
  type Item = &'a PacketChunk;

  fn next(&mut self) -> Option<Self::Item> {
    let len = self.chunks.len();
    if self.index >= len {
      return None;
    }
    let item = &self.chunks[self.index];
    self.index += 1;
    Some(item)
  }

  fn size_hint(&self) -> (usize, Option<usize>) {
    let rem = self.chunks.len().saturating_sub(self.index);
    (rem, Some(rem))
  }
}

impl ExactSizeIterator for PacketChunksIter<'_> {}

impl<'a> IntoIterator for &'a PacketChunks {
  type Item = &'a PacketChunk;
  type IntoIter = PacketChunksIter<'a>;

  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

pub(crate) enum PacketChunksIntoIter {
  Empty,
  One(Option<PacketChunk>),
  Two(Option<PacketChunk>, Option<PacketChunk>),
  Many(std::vec::IntoIter<PacketChunk>),
}

impl Iterator for PacketChunksIntoIter {
  type Item = PacketChunk;

  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Empty => None,
      Self::One(a) => a.take(),
      Self::Two(a, b) => a.take().or_else(|| b.take()),
      Self::Many(it) => it.next(),
    }
  }
}

impl IntoIterator for PacketChunks {
  type Item = PacketChunk;
  type IntoIter = PacketChunksIntoIter;

  fn into_iter(self) -> Self::IntoIter {
    match self {
      Self::Empty => PacketChunksIntoIter::Empty,
      Self::One(a) => PacketChunksIntoIter::One(Some(a)),
      Self::Two(a, b) => PacketChunksIntoIter::Two(Some(a), Some(b)),
      Self::Many(v) => PacketChunksIntoIter::Many(v.into_iter()),
    }
  }
}

impl Extend<PacketChunk> for PacketChunks {
  fn extend<T: IntoIterator<Item = PacketChunk>>(&mut self, iter: T) {
    for c in iter {
      self.push(c);
    }
  }
}

impl FromIterator<PacketChunk> for PacketChunks {
  fn from_iter<T: IntoIterator<Item = PacketChunk>>(iter: T) -> Self {
    let mut out = Self::Empty;
    out.extend(iter);
    out
  }
}

impl From<Vec<PacketChunk>> for PacketChunks {
  fn from(mut v: Vec<PacketChunk>) -> Self {
    match v.len() {
      0 => Self::Empty,
      1 => Self::One(v.pop().unwrap()),
      2 => {
        let b = v.pop().unwrap();
        let a = v.pop().unwrap();
        Self::Two(a, b)
      }
      _ => Self::Many(v),
    }
  }
}

///Packet represents an SCTP packet, defined in https://tools.ietf.org/html/rfc4960#section-3
///An SCTP packet is composed of a common header and chunks.  A chunk
///contains either control information or user data.
///
///
///SCTP Packet Format
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|                        Common Header                          |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|                          Chunk #1                             |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|                           ...                                 |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|                          Chunk #n                             |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///
///
///SCTP Common Header Format
///
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|     Source Value Number        |     Destination Value Number |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|                      Verification Tag                         |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///|                           Checksum                            |
///+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
pub(crate) const PACKET_HEADER_SIZE: usize = 12;

#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct CommonHeader {
  pub(crate) source_port: u16,
  pub(crate) destination_port: u16,
  pub(crate) verification_tag: u32,
}

#[derive(Default, Debug)]
pub struct PartialDecode {
  pub(crate) common_header: CommonHeader,
  pub(crate) remaining: Bytes,
  pub(crate) first_chunk_type: ChunkType,
  pub(crate) initiate_tag: Option<u32>,
  pub(crate) cookie: Option<Bytes>,
  /// The packet's checksum field is zero and its CRC32c has not been computed: the whole
  /// packet, for whoever will not take a zero checksum on trust (RFC 9653 5.3).
  pub(crate) unverified: Option<Bytes>,
}

impl PartialDecode {
  /// Whether the packet may be processed. A packet whose checksum field is zero is taken
  /// as it is by an endpoint that announced "Zero Checksum Acceptable" (RFC 9653 5.3);
  /// for any other, zero has to be the packet's CRC32c.
  pub(crate) fn checksum_ok(&self, zero_acceptable: bool) -> bool {
    match &self.unverified {
      None => true,
      Some(_) if zero_acceptable => true,
      Some(raw) => generate_packet_checksum(raw) == 0,
    }
  }

  pub(crate) fn unmarshal(raw: &Bytes) -> Result<Self> {
    if raw.len() < PACKET_HEADER_SIZE {
      return Err(Error::ErrPacketRawTooSmall);
    }

    let reader = &mut raw.clone();

    let source_port = reader.get_u16();
    let destination_port = reader.get_u16();
    let verification_tag = reader.get_u32();
    let their_checksum = reader.get_u32_le();
    // RFC 9653: a checksum of zero is left for the association the packet is for to
    // judge, which may have said that it takes zero; the CRC32c is then not computed.
    let unverified = (their_checksum == 0).then(|| raw.clone());
    if unverified.is_none() && their_checksum != generate_packet_checksum(raw) {
      return Err(Error::ErrChecksumMismatch);
    }

    if reader.remaining() < CHUNK_HEADER_SIZE {
      return Err(Error::ErrParseSctpChunkNotEnoughData);
    }

    let header = ChunkHeader::unmarshal(reader)?;
    reader.advance(CHUNK_HEADER_SIZE);

    let mut initiate_tag = None;
    let mut cookie = None;
    match header.typ {
      CT_INIT | CT_INIT_ACK => {
        if header.value_length() < 4 {
          return Err(Error::ErrChunkValueNotLongEnough);
        }
        initiate_tag = Some(reader.get_u32());
      }
      CT_COOKIE_ECHO => {
        cookie = Some(raw.slice(
          PACKET_HEADER_SIZE + CHUNK_HEADER_SIZE
            ..PACKET_HEADER_SIZE + CHUNK_HEADER_SIZE + header.value_length(),
        ));
      }
      _ => {}
    }

    Ok(PartialDecode {
      common_header: CommonHeader {
        source_port,
        destination_port,
        verification_tag,
      },
      remaining: raw.slice(PACKET_HEADER_SIZE..),
      first_chunk_type: header.typ,
      initiate_tag,
      cookie,
      unverified,
    })
  }

  /// The type and value of each chunk in the packet, as far as their headers are sound.
  /// For a packet no association will parse (RFC 9260 8.4).
  pub(crate) fn chunk_headers(&self) -> Vec<(ChunkType, Bytes)> {
    let raw = &self.remaining;
    let mut out = vec![];
    let mut offset = 0;
    while offset + CHUNK_HEADER_SIZE <= raw.len() {
      let length =
        u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
      if length < CHUNK_HEADER_SIZE || offset + length > raw.len() {
        break;
      }
      out.push((
        ChunkType(raw[offset]),
        raw.slice(offset + CHUNK_HEADER_SIZE..offset + length),
      ));
      offset += length + get_padding_size(length);
    }
    out
  }

  pub(crate) fn finish(self) -> Result<Packet> {
    Ok(Packet {
      chunks: parse_chunks(&self.remaining, 0)?,
      common_header: self.common_header,
    })
  }
}

/// Parses the chunks of a packet, from `offset` in `raw` to its end.
///
/// A chunk of a type the engine has no parser for becomes a [`ChunkUnknown`]: RFC 9260 3.2
/// has the receiver act on the upper two bits of its type, which is the association's work.
/// A partial chunk at the end (one the packet is too short to hold) is dropped and the chunks
/// before it stand (RFC 9260 6.10). A chunk of a known type that does not parse fails the
/// packet.
fn parse_chunks(raw: &Bytes, mut offset: usize) -> Result<PacketChunks> {
  let mut chunks = PacketChunks::new();
  while offset + CHUNK_HEADER_SIZE <= raw.len() {
    let chunk_length =
      u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
    if chunk_length < CHUNK_HEADER_SIZE {
      return Err(Error::ErrChunkHeaderInvalidLength);
    }
    if offset + chunk_length > raw.len() {
      // A partial chunk: with nothing before it the packet holds no chunk at all.
      if chunks.is_empty() {
        return Err(Error::ErrChunkHeaderNotEnoughSpace);
      }
      break;
    }
    let c = match ChunkType(raw[offset]) {
      CT_SACK => PacketChunk::SelectiveAck(ChunkSelectiveAck::unmarshal_slice(
        &raw[offset..offset + chunk_length],
      )?),
      typ => {
        let chunk_buf = raw.slice(offset..offset + chunk_length);
        match typ {
          CT_PAYLOAD_DATA | CT_I_DATA => {
            PacketChunk::PayloadData(ChunkPayloadData::unmarshal(&chunk_buf)?)
          }
          CT_INIT | CT_INIT_ACK => {
            PacketChunk::Init(Box::new(ChunkInit::unmarshal(&chunk_buf)?))
          }
          CT_ABORT => PacketChunk::Abort(ChunkAbort::unmarshal(&chunk_buf)?),
          CT_COOKIE_ECHO => {
            PacketChunk::CookieEcho(ChunkCookieEcho::unmarshal(&chunk_buf)?)
          }
          CT_COOKIE_ACK => {
            PacketChunk::CookieAck(ChunkCookieAck::unmarshal(&chunk_buf)?)
          }
          CT_HEARTBEAT => {
            PacketChunk::Heartbeat(ChunkHeartbeat::unmarshal(&chunk_buf)?)
          }
          CT_HEARTBEAT_ACK => {
            PacketChunk::HeartbeatAck(ChunkHeartbeatAck::unmarshal(&chunk_buf)?)
          }
          CT_RECONFIG => PacketChunk::Reconfig(Box::new(
            ChunkReconfig::unmarshal(&chunk_buf)?,
          )),
          CT_PAD => PacketChunk::Padding(ChunkPadding::unmarshal(&chunk_buf)?),
          CT_FORWARD_TSN => {
            PacketChunk::ForwardTsn(ChunkForwardTsn::unmarshal(&chunk_buf)?)
          }
          CT_I_FORWARD_TSN => {
            PacketChunk::IForwardTsn(ChunkIForwardTsn::unmarshal(&chunk_buf)?)
          }
          CT_ERROR => PacketChunk::Error(ChunkError::unmarshal(&chunk_buf)?),
          CT_SHUTDOWN => {
            PacketChunk::Shutdown(ChunkShutdown::unmarshal(&chunk_buf)?)
          }
          CT_SHUTDOWN_ACK => {
            PacketChunk::ShutdownAck(ChunkShutdownAck::unmarshal(&chunk_buf)?)
          }
          CT_SHUTDOWN_COMPLETE => PacketChunk::ShutdownComplete(
            ChunkShutdownComplete::unmarshal(&chunk_buf)?,
          ),
          _ => PacketChunk::Unknown(ChunkUnknown::unmarshal(&chunk_buf)?),
        }
      }
    };
    // By the length on the wire, not the one the parsed chunk would be written with.
    offset += chunk_length + get_padding_size(chunk_length);
    chunks.push(c);
  }
  Ok(chunks)
}

#[derive(Default, Debug)]
pub(crate) struct Packet {
  pub(crate) common_header: CommonHeader,
  pub(crate) chunks: PacketChunks,
}

/// makes packet printable
impl fmt::Display for Packet {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut res = format!(
      "Packet:
        source_port: {}
        destination_port: {}
        verification_tag: {}
        ",
      self.common_header.source_port,
      self.common_header.destination_port,
      self.common_header.verification_tag,
    );
    for chunk in &self.chunks {
      res += format!("Chunk: {}", chunk).as_str();
    }
    write!(f, "{}", res)
  }
}

impl Packet {
  pub(crate) fn unmarshal(raw: &Bytes) -> Result<Self> {
    if raw.len() < PACKET_HEADER_SIZE {
      return Err(Error::ErrPacketRawTooSmall);
    }

    let reader = &mut raw.clone();

    let source_port = reader.get_u16();
    let destination_port = reader.get_u16();
    let verification_tag = reader.get_u32();
    let their_checksum = reader.get_u32_le();
    let our_checksum = generate_packet_checksum(raw);

    if their_checksum != our_checksum {
      return Err(Error::ErrChecksumMismatch);
    }

    let chunks = parse_chunks(raw, PACKET_HEADER_SIZE)?;

    Ok(Packet {
      common_header: CommonHeader {
        source_port,
        destination_port,
        verification_tag,
      },
      chunks,
    })
  }

  /// Exact number of bytes `marshal_to` will append: common header plus every
  /// chunk with its trailing padding. Lets callers size the output buffer in a
  /// single allocation instead of allocating small and reallocating.
  pub(crate) fn marshaled_len(&self) -> usize {
    let body_len: usize = self
      .chunks
      .iter()
      .map(|c| {
        let n = CHUNK_HEADER_SIZE + c.value_length();
        n + get_padding_size(n)
      })
      .sum();
    PACKET_HEADER_SIZE + body_len
  }

  pub(crate) fn marshal_to(&self, writer: &mut BytesMut) -> Result<usize> {
    // Grow the buffer once so appending chunks never reallocates. A direct
    // caller that passed an undersized buffer gets its single growth here;
    // `marshal` pre-sizes, so it skips this path entirely.
    writer.reserve(self.marshaled_len());
    Self::write_framed_packet_chunks(
      &self.common_header,
      self.chunks.iter(),
      writer,
      false,
    )
  }

  /// As [`marshal`](Self::marshal), with the checksum field left zero when `zero_checksum`
  /// is set (RFC 9653 5.2: for a peer that announced it takes that).
  pub(crate) fn marshal_with(&self, zero_checksum: bool) -> Result<Bytes> {
    let mut buf = BytesMut::with_capacity(self.marshaled_len());
    Self::write_framed_packet_chunks(
      &self.common_header,
      self.chunks.iter(),
      &mut buf,
      zero_checksum,
    )
    .map(|_| buf.freeze())
  }

  pub(crate) fn marshal(&self) -> Result<Bytes> {
    // Allocate the exact packet length once, up front. `with_capacity` is a
    // cheaper direct allocation than growing an empty `BytesMut` via
    // `reserve`, and `write_framed_packet_chunks` needs no further sizing.
    let mut buf = BytesMut::with_capacity(self.marshaled_len());
    Self::write_framed_packet_chunks(
      &self.common_header,
      self.chunks.iter(),
      &mut buf,
      false,
    )
    .map(|_| buf.freeze())
  }

  fn write_framed_packet_chunks<'a>(
    common_header: &CommonHeader,
    chunks: impl Iterator<Item = &'a PacketChunk>,
    writer: &mut BytesMut,
    zero_checksum: bool,
  ) -> Result<usize> {
    let start = writer.len();
    writer.put_u16(common_header.source_port);
    writer.put_u16(common_header.destination_port);
    writer.put_u32(common_header.verification_tag);
    let checksum_offset = writer.len();
    writer.put_u32(0);

    let chunks_start = writer.len();
    for c in chunks {
      c.marshal_to(writer)?;
      let padding_needed = get_padding_size(writer.len() - chunks_start);
      if padding_needed != 0 {
        writer.put_bytes(0, padding_needed);
      }
    }
    if !zero_checksum {
      let checksum = crc32c::crc32c(&writer[start..]);
      writer[checksum_offset..checksum_offset + 4]
        .copy_from_slice(&checksum.to_le_bytes());
    }
    Ok(writer.len())
  }

  /// Serialize the common header, every chunk (with trailing padding) and the
  /// CRC-32C into `writer`, appended at its current end. This is the single
  /// home of the SCTP on-wire packet framing: `marshal`/`marshal_to` feed it
  /// boxed chunks, and the DATA send path feeds it borrowed `ChunkPayloadData`
  /// directly (no `Box`). The caller sizes the buffer.
  pub(crate) fn write_framed<'a>(
    common_header: &CommonHeader,
    chunks: impl Iterator<Item = &'a dyn Chunk>,
    writer: &mut BytesMut,
  ) -> Result<usize> {
    Self::write_framed_with(common_header, chunks, writer, false)
  }

  /// As [`write_framed`](Self::write_framed); with `zero_checksum` the CRC32c is not
  /// computed and the checksum field stays zero (RFC 9653).
  pub(crate) fn write_framed_with<'a>(
    common_header: &CommonHeader,
    chunks: impl Iterator<Item = &'a dyn Chunk>,
    writer: &mut BytesMut,
    zero_checksum: bool,
  ) -> Result<usize> {
    let start = writer.len();

    // Populate static headers
    writer.put_u16(common_header.source_port);
    writer.put_u16(common_header.destination_port);
    writer.put_u32(common_header.verification_tag);

    // Checksum placeholder (bytes 8..12). Kept zero while marshalling so the
    // CRC below is computed over exactly the bytes the receiver validates;
    // patched in place once the packet is complete.
    let checksum_offset = writer.len();
    writer.put_u32(0);

    // Marshal each chunk straight into the output buffer — no per-chunk
    // intermediate allocation, no byte-by-byte `extend`, no final re-copy.
    let chunks_start = writer.len();
    for c in chunks {
      c.marshal_to(writer)?;

      let padding_needed = get_padding_size(writer.len() - chunks_start);
      if padding_needed != 0 {
        writer.put_bytes(0, padding_needed);
      }
    }

    if zero_checksum {
      return Ok(writer.len());
    }

    // CRC-32C over the whole packet, checksum field still zero.
    let checksum = crc32c::crc32c(&writer[start..]);

    // Checksum is already in BigEndian; store little-endian so it isn't flipped.
    writer[checksum_offset..checksum_offset + 4]
      .copy_from_slice(&checksum.to_le_bytes());

    Ok(writer.len())
  }
}

impl Packet {
  pub(crate) fn check_packet(&self) -> Result<()> {
    // All packets must adhere to these rules

    // This is the SCTP sender's port number.  It can be used by the
    // receiver in combination with the source IP address, the SCTP
    // destination port, and possibly the destination IP address to
    // identify the association to which this packet belongs.  The port
    // number 0 MUST NOT be used.
    if self.common_header.source_port == 0 {
      return Err(Error::ErrSctpPacketSourcePortZero);
    }

    // This is the SCTP port number to which this packet is destined.
    // The receiving host will use this port number to de-multiplex the
    // SCTP packet to the correct receiving endpoint/application.  The
    // port number 0 MUST NOT be used.
    if self.common_header.destination_port == 0 {
      return Err(Error::ErrSctpPacketDestinationPortZero);
    }

    // Check values on the packet that are specific to a particular chunk type
    for c in &self.chunks {
      // RFC 9260 3.1, 6.10: "INIT, INIT ACK, and SHUTDOWN COMPLETE chunks MUST NOT be
      // bundled with any other chunk into an SCTP packet." A packet that bundles a
      // SHUTDOWN COMPLETE is discarded like one that bundles an INIT (ETSI TS 102 369
      // bdc-i-7-3); it ended the association and dropped what came with it.
      if c.as_any().is::<ChunkShutdownComplete>() && self.chunks.len() != 1 {
        return Err(Error::ErrShutdownCompleteChunkBundled);
      }
      if let Some(ci) = c.as_any().downcast_ref::<ChunkInit>() {
        // An INIT or INIT ACK chunk MUST NOT be bundled with any other chunk.
        // They MUST be the only chunks present in the SCTP packets that carry
        // them.
        if self.chunks.len() != 1 {
          return Err(Error::ErrInitChunkBundled);
        }
        if ci.is_ack {
          continue;
        }

        // A packet containing an INIT chunk MUST have a zero Verification
        // Tag.
        if self.common_header.verification_tag != 0 {
          return Err(Error::ErrInitChunkVerifyTagNotZero);
        }
      }
    }

    Ok(())
  }
}

#[cfg(test)]
mod test {
  use super::*;

  #[test]
  fn test_packet_unmarshal() -> Result<()> {
    let result = Packet::unmarshal(&Bytes::new());
    assert!(
      result.is_err(),
      "Unmarshal should fail when a packet is too small to be SCTP"
    );

    let header_only = Bytes::from_static(&[
      0x13, 0x88, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x06, 0xa9, 0x00, 0xe1,
    ]);
    let pkt = Packet::unmarshal(&header_only)?;
    //assert!(result.o(), "Unmarshal failed for SCTP packet with no chunks: {}", result);
    assert_eq!(
      pkt.common_header.source_port, 5000,
      "Unmarshal passed for SCTP packet, but got incorrect source port exp: {} act: {}",
      5000, pkt.common_header.source_port
    );
    assert_eq!(
      pkt.common_header.destination_port, 5000,
      "Unmarshal passed for SCTP packet, but got incorrect destination port exp: {} act: {}",
      5000, pkt.common_header.destination_port
    );
    assert_eq!(
      pkt.common_header.verification_tag, 0,
      "Unmarshal passed for SCTP packet, but got incorrect verification tag exp: {} act: {}",
      0, pkt.common_header.verification_tag
    );

    let raw_chunk = Bytes::from_static(&[
      0x13, 0x88, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x81, 0x46, 0x9d, 0xfc,
      0x01, 0x00, 0x00, 0x56, 0x55, 0xb9, 0x64, 0xa5, 0x00, 0x02, 0x00, 0x00,
      0x04, 0x00, 0x08, 0x00, 0xe8, 0x6d, 0x10, 0x30, 0xc0, 0x00, 0x00, 0x04,
      0x80, 0x08, 0x00, 0x09, 0xc0, 0x0f, 0xc1, 0x80, 0x82, 0x00, 0x00, 0x00,
      0x80, 0x02, 0x00, 0x24, 0x9f, 0xeb, 0xbb, 0x5c, 0x50, 0xc9, 0xbf, 0x75,
      0x9c, 0xb1, 0x2c, 0x57, 0x4f, 0xa4, 0x5a, 0x51, 0xba, 0x60, 0x17, 0x78,
      0x27, 0x94, 0x5c, 0x31, 0xe6, 0x5d, 0x5b, 0x09, 0x47, 0xe2, 0x22, 0x06,
      0x80, 0x04, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x80, 0x03, 0x00, 0x06,
      0x80, 0xc1, 0x00, 0x00,
    ]);

    Packet::unmarshal(&raw_chunk)?;

    Ok(())
  }

  #[test]
  fn test_packet_marshal() -> Result<()> {
    let header_only = Bytes::from_static(&[
      0x13, 0x88, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x06, 0xa9, 0x00, 0xe1,
    ]);
    let pkt = Packet::unmarshal(&header_only)?;
    let header_only_marshaled = pkt.marshal()?;
    assert_eq!(
      header_only, header_only_marshaled,
      "Unmarshal/Marshaled header only packet did not match \nheaderOnly: {:?} \nheader_only_marshaled {:?}",
      header_only, header_only_marshaled
    );

    Ok(())
  }

  // The boxing-free DATA send path marshals borrowed `ChunkPayloadData` straight
  // into a shared buffer via `write_framed`; it must produce exactly the same
  // bytes as building a `Packet` of boxed chunks and calling `marshal` -- both go
  // through `write_framed`. Also exercises `marshal_to`.
  #[test]
  fn test_marshal_data_chunks_matches_packet_marshal() -> Result<()> {
    use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;

    let mk_common = || CommonHeader {
      source_port: 5000,
      destination_port: 5000,
      verification_tag: 0xdeadbeef,
    };
    let mk_chunk = |tsn: u32, ssn: u16, data: &'static [u8]| ChunkPayloadData {
      stream_identifier: 1,
      payload_type: PayloadProtocolIdentifier::Binary,
      user_data: Bytes::from_static(data),
      beginning_fragment: true,
      ending_fragment: true,
      tsn,
      stream_sequence_number: ssn,
      ..Default::default()
    };

    // A single chunk, and a two-chunk bundle whose first payload length (5)
    // forces inter-chunk padding -- so the padding path is covered too.
    let cases = [
      vec![mk_chunk(1, 0, b"hello")],
      vec![mk_chunk(1, 0, b"hello"), mk_chunk(2, 1, b"world!!")],
    ];
    for chunks in cases {
      let direct = {
        let mut buf = BytesMut::new();
        Packet::write_framed(
          &mk_common(),
          chunks.iter().map(|c| c as &dyn Chunk),
          &mut buf,
        )?;
        buf.freeze()
      };

      let pkt = Packet {
        common_header: mk_common(),
        chunks: chunks.iter().cloned().map(PacketChunk::from).collect(),
      };
      assert_eq!(
        direct,
        pkt.marshal()?,
        "write_framed DATA path must equal Packet::marshal"
      );

      let mut buf = BytesMut::new();
      pkt.marshal_to(&mut buf)?;
      assert_eq!(
        direct,
        buf.freeze(),
        "marshal_to must equal the write_framed DATA path"
      );
    }

    Ok(())
  }

  /*fn BenchmarkPacketGenerateChecksum(b *testing.B) {
      var data [1024]byte

      for i := 0; i < b.N; i++ {
          _ = generatePacketChecksum(data[:])
      }
  }*/

  #[test]
  fn test_partial_decode_init_chunk() -> Result<()> {
    let raw_pkt = Bytes::from_static(&[
      0x13, 0x88, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x81, 0x46, 0x9d, 0xfc,
      0x01, 0x00, 0x00, 0x56, 0x55, 0xb9, 0x64, 0xa5, 0x00, 0x02, 0x00, 0x00,
      0x04, 0x00, 0x08, 0x00, 0xe8, 0x6d, 0x10, 0x30, 0xc0, 0x00, 0x00, 0x04,
      0x80, 0x08, 0x00, 0x09, 0xc0, 0x0f, 0xc1, 0x80, 0x82, 0x00, 0x00, 0x00,
      0x80, 0x02, 0x00, 0x24, 0x9f, 0xeb, 0xbb, 0x5c, 0x50, 0xc9, 0xbf, 0x75,
      0x9c, 0xb1, 0x2c, 0x57, 0x4f, 0xa4, 0x5a, 0x51, 0xba, 0x60, 0x17, 0x78,
      0x27, 0x94, 0x5c, 0x31, 0xe6, 0x5d, 0x5b, 0x09, 0x47, 0xe2, 0x22, 0x06,
      0x80, 0x04, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x80, 0x03, 0x00, 0x06,
      0x80, 0xc1, 0x00, 0x00,
    ]);
    let pkt = PartialDecode::unmarshal(&raw_pkt)?;

    assert_eq!(pkt.first_chunk_type, CT_INIT);
    if let Some(initiate_tag) = pkt.initiate_tag {
      assert_eq!(
        initiate_tag, 1438213285,
        "Unmarshal passed for SCTP packet, but got incorrect initiate tag exp: {} act: {}",
        1438213285, initiate_tag
      );
    }

    Ok(())
  }

  #[test]
  fn test_partial_decode_init_ack() -> Result<()> {
    let raw_pkt = Bytes::from_static(&[
      0x13, 0x88, 0x13, 0x88, 0xce, 0x15, 0x79, 0xa2, 0x96, 0x19, 0xe8, 0xb2,
      0x02, 0x00, 0x00, 0x1c, 0xeb, 0x81, 0x4e, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x04, 0x00, 0x08, 0x00, 0x50, 0xdf, 0x90, 0xd9, 0x00, 0x07, 0x00, 0x08,
      0x94, 0x06, 0x2f, 0x93,
    ]);
    let pkt = PartialDecode::unmarshal(&raw_pkt)?;

    assert_eq!(pkt.first_chunk_type, CT_INIT_ACK);
    if let Some(initiate_tag) = pkt.initiate_tag {
      assert_eq!(
        initiate_tag, 3951119873u32,
        "Unmarshal passed for SCTP packet, but got incorrect initiate tag exp: {} act: {}",
        3951119873u32, initiate_tag
      );
    }

    Ok(())
  }

  #[test]
  fn test_partial_decode_truncated_init() {
    // INIT chunk header with length 4: no room for the initiate tag.
    let mut raw = vec![
      0x13, 0x88, 0x13, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 4,
    ];
    let checksum = generate_packet_checksum(&Bytes::from(raw.clone()));
    raw[8..12].copy_from_slice(&checksum.to_le_bytes());
    assert!(PartialDecode::unmarshal(&Bytes::from(raw)).is_err());
  }

  #[test]
  fn test_unmarshal_variable_length_chunks_followed_by_other_chunks()
  -> Result<()> {
    use crate::chunk::ErrorCause;
    use crate::chunk::PROTOCOL_VIOLATION;
    use crate::chunk::UNRECOGNIZED_CHUNK_TYPE;
    use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;

    let original = Packet {
      common_header: CommonHeader {
        source_port: 5000,
        destination_port: 5000,
        verification_tag: 0xdeadbeef,
      },
      chunks: PacketChunks::from(vec![
        PacketChunk::from(ChunkForwardTsn {
          new_cumulative_tsn: 3,
          streams: vec![],
        }),
        PacketChunk::from(ChunkAbort {
          error_causes: vec![ErrorCause {
            code: PROTOCOL_VIOLATION,
            ..Default::default()
          }],
          tag_reflected: false,
        }),
        PacketChunk::from(ChunkError {
          error_causes: vec![ErrorCause {
            code: UNRECOGNIZED_CHUNK_TYPE,
            raw: Bytes::from_static(&[
              0xc0, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x03,
            ]),
          }],
        }),
        PacketChunk::from(ChunkShutdown {
          cumulative_tsn_ack: 0x12345678,
        }),
        PacketChunk::from(ChunkPayloadData {
          unordered: true,
          beginning_fragment: true,
          ending_fragment: true,
          tsn: 4,
          stream_identifier: 1,
          payload_type: PayloadProtocolIdentifier::Binary,
          user_data: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
          ..Default::default()
        }),
      ]),
    };
    let raw = original.marshal()?;
    let parsed = Packet::unmarshal(&raw)?;

    assert_eq!(parsed.chunks.len(), 5);

    let fwd = parsed.chunks[0]
      .as_any()
      .downcast_ref::<ChunkForwardTsn>()
      .expect("chunks[0] should be FORWARD-TSN");
    assert_eq!(fwd.new_cumulative_tsn, 3);
    assert!(fwd.streams.is_empty());

    let abort = parsed.chunks[1]
      .as_any()
      .downcast_ref::<ChunkAbort>()
      .expect("chunks[1] should be ABORT");
    assert_eq!(abort.error_causes.len(), 1);
    assert_eq!(abort.error_causes[0].error_cause_code(), PROTOCOL_VIOLATION);

    let err = parsed.chunks[2]
      .as_any()
      .downcast_ref::<ChunkError>()
      .expect("chunks[2] should be ERROR");
    assert_eq!(err.error_causes.len(), 1);
    assert_eq!(
      err.error_causes[0].error_cause_code(),
      UNRECOGNIZED_CHUNK_TYPE
    );

    let shutdown = parsed.chunks[3]
      .as_any()
      .downcast_ref::<ChunkShutdown>()
      .expect("chunks[3] should be SHUTDOWN");
    assert_eq!(shutdown.cumulative_tsn_ack, 0x12345678);

    let data = parsed.chunks[4]
      .as_any()
      .downcast_ref::<ChunkPayloadData>()
      .expect("chunks[4] should be DATA");
    assert_eq!(data.tsn, 4);
    assert_eq!(data.stream_identifier, 1);
    assert_eq!(data.payload_type, PayloadProtocolIdentifier::Binary);
    assert_eq!(&data.user_data[..], &[0xaa, 0xbb, 0xcc, 0xdd]);
    Ok(())
  }
}
