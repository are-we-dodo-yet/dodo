use std::any::Any;
use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;

use bytes::Bytes;
use bytes::BytesMut;
use shared::error::Result;

use crate::param::Param;
use crate::param::param_header::PARAM_HEADER_LENGTH;
use crate::param::param_header::ParamHeader;
use crate::param::param_type::ParamType;

/// This type is meant to represent ANY parameter for un/remarshaling purposes, where we do not have a more specific type for it.
/// This means we do not really understand the semantics of the param but can represent it.
///
/// This is useful for usage in e.g.`ParamUnrecognized` where we want to report some unrecognized params back to the sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamUnknown {
  typ: u16,
  value: Bytes,
}

impl ParamUnknown {
  pub(crate) fn new(typ: u16, value: Bytes) -> Self {
    Self { typ, value }
  }

  /// The parameter type as it is on the wire.
  pub(crate) fn typ(&self) -> u16 {
    self.typ
  }

  pub(crate) fn value(&self) -> &Bytes {
    &self.value
  }

  /// RFC 9260 3.2.1, upper bits 00 and 01: stop processing the parameters of the chunk.
  pub(crate) fn stops_processing(&self) -> bool {
    self.typ & 0x8000 == 0
  }

  /// RFC 9260 3.2.1, upper bits 01 and 11: report the parameter as unrecognized.
  pub(crate) fn is_reported(&self) -> bool {
    self.typ & 0x4000 != 0
  }
}

impl Display for ParamUnknown {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "ParamUnknown( {} {:?} )", self.header(), self.value)
  }
}

impl Param for ParamUnknown {
  fn header(&self) -> ParamHeader {
    ParamHeader {
      typ: ParamType::Unknown {
        param_type: self.typ,
      },
      value_length: self.value.len() as u16,
    }
  }

  fn as_any(&self) -> &dyn Any {
    self
  }

  fn unmarshal(raw: &Bytes) -> Result<Self>
  where
    Self: Sized,
  {
    let header = ParamHeader::unmarshal(raw)?;
    let value = raw
      .slice(PARAM_HEADER_LENGTH..PARAM_HEADER_LENGTH + header.value_length());
    Ok(Self {
      typ: header.typ.into(),
      value,
    })
  }

  fn marshal_to(&self, buf: &mut BytesMut) -> Result<usize> {
    self.header().marshal_to(buf)?;
    buf.extend_from_slice(&self.value);
    Ok(buf.len())
  }

  fn value_length(&self) -> usize {
    self.value.len()
  }

  fn clone_to(&self) -> Box<dyn Param> {
    Box::new(self.clone())
  }
}
