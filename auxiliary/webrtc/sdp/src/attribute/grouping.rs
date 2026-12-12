//! `a=group`, `a=mid` (RFC 5888, RFC 9143) and `a=msid`, `a=msid-semantic` (RFC 8830).

use std::fmt;

use shared::error::Result;

use super::TypedAttribute;
use super::string_attribute;
use crate::description::session::SEMANTIC_TOKEN_BUNDLE;
use crate::grammar::syntax;
use crate::grammar::{self};

/// `a=group:<semantics> *(SP <identification-tag>)` (RFC 5888 section 5).
///
/// The semantics is a token: `LS` and `FID` (RFC 5888), `BUNDLE` (RFC 9143), `SRF`
/// (RFC 3524), `ANAT` (RFC 4091), `FEC` (RFC 4756), `FEC-FR` (RFC 5956), `CS` (RFC 5432),
/// `DDP` (RFC 5583), `DUP` (RFC 7104), or any other registered one. A group may be empty:
/// RFC 9143 section 7.3.1 has an answerer write `a=group:BUNDLE` with no tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
  /// The semantics token, as written (it is case-sensitive).
  pub semantics: String,
  /// The identification tags (the `a=mid` values) of the grouped m= sections, in order.
  pub mids: Vec<String>,
}

impl Group {
  /// Whether this is a `BUNDLE` group (RFC 9143).
  pub fn is_bundle(&self) -> bool {
    self.semantics == SEMANTIC_TOKEN_BUNDLE
  }

  /// Whether `mid` is in the group.
  pub fn contains(&self, mid: &str) -> bool {
    self.mids.iter().any(|m| m == mid)
  }
}

impl TypedAttribute for Group {
  const NAME: &'static str = "group";

  fn parse(value: &str) -> Result<Self> {
    let mut fields = grammar::fields("a=group", value)?.into_iter();
    // `fields` never returns an empty list.
    let semantics = fields.next().unwrap_or_default();
    let mids: Vec<String> = fields.map(str::to_owned).collect();
    if !grammar::is_token(semantics)
      || !mids.iter().all(|m| grammar::is_token(m))
    {
      return Err(syntax("a=group", value));
    }
    Ok(Group {
      semantics: semantics.to_owned(),
      mids,
    })
  }
}

impl fmt::Display for Group {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.semantics)?;
    for mid in &self.mids {
      write!(f, " {mid}")?;
    }
    Ok(())
  }
}

string_attribute!(
  /// `a=mid:<identification-tag>` (RFC 5888 section 4): a token.
  Mid,
  "mid",
  "a=mid",
  |v| grammar::is_token(v)
);

/// `1*64token-char`.
fn is_msid_token(value: &str) -> bool {
  value.len() <= 64 && grammar::is_token(value)
}

/// `a=msid:<msid-id> [SP <msid-appdata>]` (RFC 8830 section 2).
///
/// The id names a MediaStream, or is `-` for a track that is in none (RFC 9429 section
/// 5.2.1); the application data, when present, is the track id. A media section has one
/// line per MediaStream its track is in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Msid {
  /// The MediaStream id: 1 to 64 token characters.
  pub id: String,
  /// The application data: 1 to 64 token characters.
  pub appdata: Option<String>,
}

impl TypedAttribute for Msid {
  const NAME: &'static str = "msid";

  fn parse(value: &str) -> Result<Self> {
    let (id, appdata) = match value.split_once(' ') {
      Some((id, appdata)) => (id, Some(appdata)),
      None => (value, None),
    };
    if !is_msid_token(id) || !appdata.is_none_or(is_msid_token) {
      return Err(syntax("a=msid", value));
    }
    Ok(Msid {
      id: id.to_owned(),
      appdata: appdata.map(str::to_owned),
    })
  }
}

impl fmt::Display for Msid {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.id)?;
    if let Some(appdata) = &self.appdata {
      write!(f, " {appdata}")?;
    }
    Ok(())
  }
}

/// `a=msid-semantic:<semantic> *(SP <msid-id>)`.
///
/// draft-ietf-mmusic-msid defined it and RFC 8830 dropped it, but browsers still write
/// `a=msid-semantic: WMS` (Chrome, with a space after the colon) or
/// `a=msid-semantic:WMS *` (Firefox). One leading space is accepted for that reason; the
/// ids are tokens, or `*` for "all".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsidSemantic {
  /// The semantic token: `WMS` for WebRTC MediaStreams.
  pub semantic: String,
  /// The MediaStream ids the semantic applies to; `*` stands for all of them.
  pub ids: Vec<String>,
}

impl TypedAttribute for MsidSemantic {
  const NAME: &'static str = "msid-semantic";

  fn parse(value: &str) -> Result<Self> {
    let mut fields = grammar::fields(
      "a=msid-semantic",
      value.strip_prefix(' ').unwrap_or(value),
    )?
    .into_iter();
    let semantic = fields.next().unwrap_or_default();
    let ids: Vec<String> = fields.map(str::to_owned).collect();
    if !grammar::is_token(semantic) || !ids.iter().all(|id| is_msid_token(id)) {
      return Err(syntax("a=msid-semantic", value));
    }
    Ok(MsidSemantic {
      semantic: semantic.to_owned(),
      ids,
    })
  }
}

impl fmt::Display for MsidSemantic {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.semantic)?;
    for id in &self.ids {
      write!(f, " {id}")?;
    }
    Ok(())
  }
}

/// A dependency type of `a=depend` (RFC 5583 section 5.2.2): `lay` (layered), `mdc`
/// (multiple description), or another token ("dependency types MUST be defined in a
/// Standards-Track document").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyType {
  /// `lay`: Media Partitions of a layered Media Bitstream.
  Lay,
  /// `mdc`: part of a multi-description Media Bitstream.
  Mdc,
  /// Any other token.
  Other(String),
}

impl fmt::Display for DependencyType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Lay => f.write_str("lay"),
      Self::Mdc => f.write_str("mdc"),
      Self::Other(token) => f.write_str(token),
    }
  }
}

/// One `dependent-fmt SP dependency-tag` of `a=depend` (RFC 5583 section 5.2.2): the format
/// of this media description, its dependency type, and at most one identification tag with
/// the formats of that media description it depends on (any of them suffices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
  /// `dependent-fmt`.
  pub fmt: String,
  /// `dependency-type`.
  pub typ: DependencyType,
  /// `identification-tag ":" fmt-dependency *("," fmt-dependency)`, when present.
  pub on: Option<(String, Vec<String>)>,
}

/// `a=depend:<dependent-fmt> <dependency-tag> *(";" SP <dependent-fmt> <dependency-tag>)`
/// (RFC 5583 section 5.2.2, the ABNF of the section's code block). "There MUST be exactly one
/// dependency-tag indicated per dependent-fmt": a value naming a format twice is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Depend {
  /// The dependencies, in order.
  pub dependencies: Vec<Dependency>,
}

impl Depend {
  /// The dependency of `fmt`, if the attribute names it.
  pub fn of(&self, fmt: &str) -> Option<&Dependency> {
    self.dependencies.iter().find(|d| d.fmt == fmt)
  }
}

impl TypedAttribute for Depend {
  const NAME: &'static str = "depend";

  fn parse(value: &str) -> Result<Self> {
    let mut dependencies: Vec<Dependency> = vec![];
    for part in value.split("; ") {
      let fields = grammar::fields("a=depend", part)?;
      let (fmt, typ, on) = match fields.as_slice() {
        [fmt, typ] => (*fmt, *typ, None),
        [fmt, typ, on] => (*fmt, *typ, Some(*on)),
        _ => return Err(syntax("a=depend", value)),
      };
      if !grammar::is_token(fmt) || !grammar::is_token(typ) {
        return Err(syntax("a=depend", value));
      }
      let on = match on {
        None => None,
        Some(on) => {
          let (mid, fmts) = on
            .split_once(':')
            .ok_or_else(|| syntax("a=depend", value))?;
          let fmts: Vec<String> = fmts.split(',').map(str::to_owned).collect();
          if !grammar::is_token(mid)
            || !fmts.iter().all(|f| grammar::is_token(f))
          {
            return Err(syntax("a=depend", value));
          }
          Some((mid.to_owned(), fmts))
        }
      };
      if dependencies.iter().any(|d| d.fmt == fmt) {
        return Err(syntax("a=depend", value));
      }
      dependencies.push(Dependency {
        fmt: fmt.to_owned(),
        typ: match typ {
          "lay" => DependencyType::Lay,
          "mdc" => DependencyType::Mdc,
          other => DependencyType::Other(other.to_owned()),
        },
        on,
      });
    }
    Ok(Depend { dependencies })
  }
}

impl fmt::Display for Depend {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for (i, d) in self.dependencies.iter().enumerate() {
      if i > 0 {
        f.write_str("; ")?;
      }
      write!(f, "{} {}", d.fmt, d.typ)?;
      if let Some((mid, fmts)) = &d.on {
        write!(f, " {mid}:{}", fmts.join(","))?;
      }
    }
    Ok(())
  }
}
