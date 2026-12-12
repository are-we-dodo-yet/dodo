//! The session-description attributes that identify the DTLS association and its owner, on
//! top of `a=setup` and `a=fingerprint`: `a=tls-id` (RFC 8842 section 4) and `a=identity`
//! (RFC 8827 section 5).

use sdp::description::common::Attribute;
use sdp::description::session::ATTR_KEY_IDENTITY;
use sdp::description::session::SessionDescription;
use shared::error::Error;
use shared::error::Result;

use crate::peer_connection::RTCPeerConnection;
use crate::peer_connection::sdp::ATTR_KEY_TLS_ID;
use crate::peer_connection::sdp::extract_tls_id;
use crate::peer_connection::sdp::get_mid_value;
use crate::peer_connection::sdp::has_rtp_media;
use crate::peer_connection::sdp::is_rejected_media;
use crate::peer_connection::transport_layout::description_for;

/// RFC 8827 section 5:
///
/// ```text
/// identity-assertion       = identity-assertion-value *(SP identity-extension)
/// identity-assertion-value = base64
/// identity-extension       = extension-name [ "=" extension-value ]
/// extension-name           = token
/// extension-value          = 1*(%x01-09 / %x0b-0c / %x0e-3a / %x3c-ff)
/// ```
fn is_valid_identity_assertion(assertion: &str) -> bool {
  let mut parts = assertion.split(' ');
  let is_base64 = |value: &str| {
    let body = value.trim_end_matches('=');
    !body.is_empty()
      && value.len() - body.len() <= 2
      && value.len().is_multiple_of(4)
      && body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
  };
  let is_token = |value: &str| {
    !value.is_empty()
      && value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`{|}~".contains(&b))
  };
  let is_extension = |extension: &str| match extension.split_once('=') {
    None => is_token(extension),
    Some((name, value)) => {
      is_token(name)
        && !value.is_empty()
        && value
          .bytes()
          .all(|b| !matches!(b, 0x00 | 0x0a | 0x0d | 0x3b))
    }
  };
  parts.next().is_some_and(is_base64) && parts.all(is_extension)
}

impl RTCPeerConnection {
  /// Sets, or with `None` clears, the identity assertion this endpoint sends: the value of
  /// the session-level `a=identity` attribute (RFC 8827 section 5) of every offer and answer
  /// created from now on.
  ///
  /// The engine carries the assertion; it does not make or verify one. The application
  /// obtains it from its identity provider, bound to the fingerprints of this connection's
  /// certificates ([`RTCCertificate::get_fingerprints`](crate::peer_connection::certificate::RTCCertificate::get_fingerprints)):
  /// RFC 8827 section 5.1.1 requires the assertion to cover every `a=fingerprint` of the
  /// description, and the certificates of a connection never change, so one assertion holds
  /// for its whole life (section 5.1.4). At most one attribute is written (section 5).
  ///
  /// # Errors
  ///
  /// [`Error::ErrInvalidIdentityAssertion`] if the value is not a base64 string, optionally
  /// followed by space-separated extensions, as the attribute's syntax requires.
  pub fn set_identity_assertion(
    &mut self,
    assertion: Option<String>,
  ) -> Result<()> {
    if assertion
      .as_deref()
      .is_some_and(|assertion| !is_valid_identity_assertion(assertion))
    {
      return Err(Error::ErrInvalidIdentityAssertion);
    }
    if assertion.is_some() || self.cold.is_some() {
      self
        .cold
        .get_or_insert_with(Box::default)
        .identity_assertion = assertion;
    }
    Ok(())
  }

  /// The identity assertion of the remote description: the value of its first session-level
  /// `a=identity` attribute (RFC 8827 section 5; a relying party may ignore all but the
  /// first), or `None`.
  ///
  /// Verifying it is the application's (it needs the identity provider): an application
  /// that requires an identity checks the assertion of a description before it applies it,
  /// and does not apply one whose verification fails (section 5.1.3).
  pub fn remote_identity_assertion(&self) -> Option<&str> {
    let desc = self.remote_description()?;
    if let Some(parsed) = desc.parsed.as_deref() {
      return parsed
        .attributes
        .iter()
        .find(|attribute| attribute.key == ATTR_KEY_IDENTITY)?
        .value
        .as_deref();
    }
    // Fallback when the cached parsed AST was evicted on an idle connection: scan the
    // session-level lines before the first `m=` section for `a=identity:<value>`.
    for raw_line in desc.sdp.lines() {
      let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
      if line.starts_with("m=") {
        break;
      }
      if let Some(rest) = line.strip_prefix("a=identity") {
        return rest.strip_prefix(':');
      }
    }
    None
  }

  /// Adds `a=identity` and `a=tls-id` to an offer or answer being generated.
  ///
  /// `a=tls-id` (RFC 8842): an offer carries the association's value, or a new one when it
  /// asks for a new association (sections 5.2 and 5.5); an answer carries one only when the
  /// offer did (section 5.3), the association's, which `set_remote_description` replaced if
  /// the offer led to a new association. Its multiplexing category is IDENTICAL, so it is
  /// written once, on the first m-section that is not rejected: the BUNDLE tag (section 4).
  pub(crate) fn add_dtls_association_attributes(
    &mut self,
    mut d: SessionDescription,
    is_offer: bool,
  ) -> Result<SessionDescription> {
    if let Some(assertion) = self
      .cold
      .as_ref()
      .and_then(|c| c.identity_assertion.as_ref())
    {
      d.attributes.push(Attribute::new(
        ATTR_KEY_IDENTITY.to_owned(),
        Some(assertion.clone()),
      ));
    }

    if self.setting_engine.disable_sdp_tls_id {
      return Ok(d);
    }
    let tls_id = if is_offer {
      // The offer asks for a new association when it has a media section on an
      // association that cannot key SRTP (one set up for data channels only, RFC 5764
      // section 4.1). (A transport set up after the last one was closed is a new one,
      // with a `tls-id` of its own.)
      let new_association = has_rtp_media(&d)
        && self.dtls_transport().is_started()
        && !self.dtls_transport().can_key_srtp();
      // Every other transport stages the `tls-id` of the new association it was asked
      // for (`renew_dtls_association`), which `write_transport_attributes` writes in its
      // sections (RFC 8842 section 5.5, per transport).
      let default = self.pipeline_context.transports.default_id();
      for id in self.pipeline_context.transports.ids() {
        if id != default {
          self.with_transport(id, |pc| {
            pc.dtls_transport_mut().offer_tls_id(false)
          })?;
        }
      }
      self.dtls_transport_mut().offer_tls_id(new_association)?
    } else {
      let offered = self
        .remote_description()
        .and_then(|remote| remote.parsed_cow())
        // The default transport's: each transport of the offer has its own.
        .and_then(|parsed| {
          extract_tls_id(&self.default_transport_view(&parsed))
            .ok()
            .flatten()
        });
      if offered.is_none() {
        return Ok(d);
      }
      // The new association the offer asks for has the `tls-id` staged for it
      // (`defer_remote_transport`).
      match self.dtls_transport().staged_local_tls_id() {
        Some(staged)
          if self
            .pending_remote_transport
            .as_ref()
            .is_some_and(|pending| pending.new_dtls_role.is_some()) =>
        {
          staged.to_owned()
        }
        _ => self.dtls_transport().local_tls_id.clone(),
      }
    };
    // Each transport is a DTLS association of its own (RFC 8842 section 5: a `tls-id` per
    // association), written on the first section it carries.
    let mut values =
      vec![(self.pipeline_context.transports.default_id(), tls_id)];
    if self.pipeline_context.transports.len() > 1 {
      let default = self.pipeline_context.transports.default_id();
      let remote = self.remote_description().and_then(|r| r.parsed_owned());
      for id in self.pipeline_context.transports.ids() {
        if id == default {
          continue;
        }
        let mids = self.pipeline_context.transports.mids_on(id);
        let value = if is_offer {
          let part = description_for(&d, &mids);
          self.with_transport(id, |pc| {
            let new_association = has_rtp_media(&part)
              && pc.dtls_transport().is_started()
              && !pc.dtls_transport().can_key_srtp();
            pc.dtls_transport_mut().offer_tls_id(new_association)
          })?
        } else {
          let offered = remote.as_ref().and_then(|parsed| {
            extract_tls_id(&description_for(parsed, &mids))
              .ok()
              .flatten()
          });
          if offered.is_none() {
            continue;
          }
          self.dtls_transport_of(id).local_tls_id.clone()
        };
        values.push((id, value));
      }
    }
    for (id, value) in values {
      let transports = &self.pipeline_context.transports;
      let single = transports.len() == 1;
      if let Some(tagged) = d.media_descriptions.iter_mut().find(|m| {
        !is_rejected_media(m)
          && (single
            || get_mid_value(m)
              .is_some_and(|mid| transports.transport_id_for(mid) == id))
      }) {
        tagged
          .attributes
          .push(Attribute::new(ATTR_KEY_TLS_ID.to_owned(), Some(value)));
      }
    }
    // The other transports' sections, each with its association's `tls-id` (RFC 8842
    // section 5: one per transport).
    self.write_transport_attributes(&mut d, Some(is_offer));
    Ok(d)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// RFC 8827 section 5: a base64 value, then optional extensions.
  #[test]
  fn identity_assertion_syntax() {
    for valid in [
      "eyJpZHAiOnsiZG9tYWluIjoiZXhhbXBsZS5vcmciLCJwcm90b2NvbCI6ImJvZ3VzIn19",
      "YWJj",
      "YWI=",
      "YQ==",
      "YWJj ext",
      "YWJj ext=value other=a=b",
    ] {
      assert!(is_valid_identity_assertion(valid), "{valid:?}");
    }
    for invalid in [
      "",
      " ",
      "YWJ",
      "YQ===",
      "====",
      "YW Jj!",
      "YWJj\r\na=setup:active",
      "YWJj ext=",
      "YWJj =value",
      "YWJj  ext",
      "YWJj ext=a;b",
      "not base64",
    ] {
      assert!(!is_valid_identity_assertion(invalid), "{invalid:?}");
    }
  }
}
