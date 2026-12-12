//! The checks the SDP fuzz targets run, one function per target of the same name.
//!
//! They live in the crate so that two callers share them: the cargo-fuzz targets in `fuzz/`
//! (built with `--cfg fuzzing`) and the replay test (`fuzz_regressions_test`), which runs every
//! committed input in `fuzz/regressions/<target>/` through the same function in the ordinary
//! test job. Each function panics when its oracle is violated. Not part of the supported API.
#![allow(missing_docs)]

use crate::ParseOptions;
use crate::SessionDescription;

/// A session description parsed by the strict parser: no panic.
pub fn description_session_unmarshal(data: &[u8]) {
  let mut cursor = std::io::Cursor::new(data);
  let _session = SessionDescription::unmarshal(&mut cursor);
}

fn read_everything(session: &SessionDescription) {
  for key in [
    "group",
    "fingerprint",
    "ice-ufrag",
    "ice-pwd",
    "ice-options",
    "extmap-allow-mixed",
  ] {
    let _ = session.has_attribute(key);
    let _ = session.attribute(key);
  }
  let _ = session.groups();
  let _ = session.bundle_groups();
  let _ = session.ice_lite();
  let _ = session.ice_pacing();
  let _ = session.identity();
  let _ = session.msid_semantic();
  let _ = session.tool();
  let _ = session.conference_type();
  let _ = session.direction();
  let _ = session.extmaps();
  let _ = session.extmap_allow_mixed();
  let _ = session.ice_ufrag();
  let _ = session.ice_pwd();
  let _ = session.ice_options();
  let _ = session.fingerprints();
  let _ = session.setup();
  let _ = session.tls_id();
  let _ = session.rtcp_xr();
  let _ = session.cryptex();
  let _ = session.validate();

  for media in &session.media_descriptions {
    for key in [
      "mid",
      "rtcp-mux",
      "setup",
      "sctp-port",
      "max-message-size",
      "ssrc-group",
      "rid",
      "simulcast",
      "cryptex",
    ] {
      let _ = media.has_attribute(key);
      let _ = media.attribute(key);
    }
    for (payload_type, codec) in media.codecs() {
      let _ = session.get_codec_for_payload_type(payload_type);
      let _ = session.get_payload_type_for_codec(&codec);
    }
    let _ = media.mid();
    let _ = media.msids();
    if let Ok(ssrcs) = media.ssrcs() {
      for ssrc in &ssrcs {
        let _ = ssrc.cname();
        let _ = ssrc.previous_ssrcs();
        let _ = ssrc.fmtp();
        let _ = ssrc.msid();
      }
    }
    let _ = media.ssrc_groups();
    if let Ok(rids) = media.rids() {
      for rid in &rids {
        let _ = (
          rid.max_width(),
          rid.max_height(),
          rid.max_fps(),
          rid.max_fs(),
        );
        let _ = (rid.max_br(), rid.max_pps(), rid.max_bpp(), rid.depend());
      }
    }
    let _ = media.simulcast();
    let _ = media.rtcp();
    let _ = media.rtcp_mux();
    let _ = media.rtcp_mux_only();
    let _ = media.rtcp_rsize();
    if let Ok(feedback) = media.rtcp_fbs() {
      for fb in &feedback {
        let _ = fb.kind();
        let _ = fb.feedback();
        let _ = crate::attribute::mux::rtcp_fb(fb);
      }
    }
    let _ = media.rtpmaps();
    if let Ok(fmtps) = media.fmtps() {
      for fmtp in &fmtps {
        let _ = fmtp.parameter_list();
        let _ = fmtp.payload_type();
      }
    }
    let _ = media.ptime();
    let _ = media.maxptime();
    let _ = media.framerate();
    let _ = media.orient();
    let _ = media.quality();
    let _ = media.imageattrs();
    let _ = media.content();
    let _ = media.candidates();
    let _ = media.end_of_candidates();
    let _ = media.remote_candidates();
    let _ = media.sctp_port();
    let _ = media.max_message_size();
    let _ = media.sctpmap();
    let _ = media.bundle_only();
    let _ = media.direction();
    let _ = media.extmaps();
    let _ = media.fingerprints();
    let _ = media.setup();
    let _ = media.tls_id();
    for attribute in &media.attributes {
      let _ = crate::attribute::mux::attribute(&attribute.key);
    }
  }
}

/// An SDP session description (RFC 8866), then everything the engine reads from a parsed one:
/// its attributes, each media section's attributes and codecs (`rtpmap`, `fmtp`, `rtcp-fb`),
/// the payload type lookups both ways, every typed accessor, `validate`, and a marshal and
/// second parse of the result. Beyond "no panic", it checks two properties:
///
/// * what the strict parser accepted from bytes is written, in the character set the
///   description names (`marshal_bytes`), as octets the strict parser accepts again, and
///   writing that again changes nothing (parse and marshal are a fixed point);
/// * the same for the lenient parser, with itself.
pub fn description_roundtrip(data: &[u8]) {
  let mut cursor = std::io::Cursor::new(data);
  if let Ok(session) = SessionDescription::unmarshal(&mut cursor) {
    read_everything(&session);
    let text = session.marshal();
    // Bytes in, bytes out: written in the character set the description names
    // (`a=charset`), as `unmarshal` read them.
    let bytes = session
      .marshal_bytes()
      .expect("a description read from bytes is written in the set it names");
    let again =
      SessionDescription::unmarshal(&mut std::io::Cursor::new(&bytes))
        .expect("what the strict parser accepted is written as valid SDP");
    assert_eq!(again.marshal(), text);
    assert_eq!(
      again.marshal_bytes().ok(),
      Some(bytes),
      "and as the same octets"
    );
  }

  let lenient = ParseOptions::lenient();
  let mut cursor = std::io::Cursor::new(data);
  if let Ok(session) =
    SessionDescription::unmarshal_with_options(&mut cursor, &lenient)
  {
    read_everything(&session);
    let text = session.marshal();
    let again = SessionDescription::parse_with_options(&text, &lenient)
      .expect("what the lenient parser accepted is written as text it accepts");
    assert_eq!(again.marshal(), text);
  }
}
