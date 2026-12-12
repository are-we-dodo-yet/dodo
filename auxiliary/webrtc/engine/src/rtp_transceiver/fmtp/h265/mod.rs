use super::*;

/// `level-id` of a format without one: level 3.1 (RFC 7798 section 7.1: "When not present,
/// the value of level-id is inferred to be equal to 93").
pub(crate) const DEFAULT_LEVEL_ID: u8 = 93;

/// Every media type parameter of H.265 (RFC 7798 section 7.1) with its role and use, as RFC
/// 7798 section 7.2.2 Table 1 gives them ("A receiver SHOULD understand all media type
/// parameters"). What the engine does with each:
///
/// - `profile-space`, `profile-id`, `tier-flag`, `interop-constraints`,
///   `profile-compatibility-indicator`, `tx-mode` (C) and `level-id` (D): the format's
///   identity ([`H265Fmtp`] `match_fmtp`, `level-id` aside); the answer states a `level-id`
///   no higher than the offer's (`h265_answer_fmtp`); a `tx-mode` other than SRST has no
///   depacketizer (`RTCRtpCodec::h265_depacketizer`).
/// - `max-lsr`, `max-lps`, `max-br`, `max-fps` (R): the peer's are send limits
///   (`RTCRtpSender::send_restrictions`). `depack-buf-cap` (R): this endpoint states its own
///   (`h265_generated_fmtp`). `max-recv-level-id`, `max-cpb`, `max-dpb`, `max-tr`, `max-tc`,
///   `dec-parallel-cap`, `include-dph` (R): limits and abilities of the decoder the encoder
///   is to respect, the application's; they reach it in the remote description's fmtp line.
/// - `sprop-max-don-diff`, `sprop-depack-buf-nalus` (P): the peer's configure the
///   de-packetization buffer (`RTCRtpCodec::h265_depacketizer`). `sprop-depack-buf-bytes`
///   (P): the buffer holds `MAX_DEPACKETIZATION_BYTES`, the `depack-buf-cap` this endpoint
///   states. `sprop-segmentation-id`, `sprop-spatial-segmentation-idc`, `sprop-sub-layer-id`
///   (P): properties of the bitstream for the decoder, the application's.
/// - `sprop-vps`, `sprop-sps`, `sprop-pps` (P, parameter sets) and `sprop-sei` (section 7.1;
///   Table 1 does not list it: used as the parameter sets it travels with,
///   `docs/conformance/spec-issues.md`): the peer's are decoded for the application's decoder
///   (`RTCRtpCodec::sprop_parameter_sets`).
/// - `recv-sub-layer-id` (O / X): the engine selects no operation point; an application's
///   value is never written in an offer.
///
/// [`written_parameters`] leaves out of a description what its direction cannot use.
pub(crate) const PARAMETERS: &[ParameterUse] = &[
  row("profile-space", ParameterRole::Configuration, true, true),
  row("profile-id", ParameterRole::Configuration, true, true),
  row("tier-flag", ParameterRole::Configuration, true, true),
  row("level-id", ParameterRole::Configuration, true, true),
  row(
    "interop-constraints",
    ParameterRole::Configuration,
    true,
    true,
  ),
  row(
    "profile-compatibility-indicator",
    ParameterRole::Configuration,
    true,
    true,
  ),
  row("tx-mode", ParameterRole::Configuration, true, true),
  row(
    "max-recv-level-id",
    ParameterRole::ReceiverCapability,
    true,
    false,
  ),
  row(
    "sprop-max-don-diff",
    ParameterRole::StreamProperty,
    false,
    true,
  ),
  row(
    "sprop-depack-buf-nalus",
    ParameterRole::StreamProperty,
    false,
    true,
  ),
  row(
    "sprop-depack-buf-bytes",
    ParameterRole::StreamProperty,
    false,
    true,
  ),
  row(
    "depack-buf-cap",
    ParameterRole::ReceiverCapability,
    true,
    false,
  ),
  row(
    "sprop-segmentation-id",
    ParameterRole::StreamProperty,
    true,
    true,
  ),
  row(
    "sprop-spatial-segmentation-idc",
    ParameterRole::StreamProperty,
    true,
    true,
  ),
  row("max-br", ParameterRole::ReceiverCapability, true, false),
  row("max-cpb", ParameterRole::ReceiverCapability, true, false),
  row("max-dpb", ParameterRole::ReceiverCapability, true, false),
  row("max-lsr", ParameterRole::ReceiverCapability, true, false),
  row("max-lps", ParameterRole::ReceiverCapability, true, false),
  row("max-tr", ParameterRole::ReceiverCapability, true, false),
  row("max-tc", ParameterRole::ReceiverCapability, true, false),
  row("max-fps", ParameterRole::ReceiverCapability, true, false),
  row("sprop-vps", ParameterRole::ParameterSets, false, true),
  row("sprop-sps", ParameterRole::ParameterSets, false, true),
  row("sprop-pps", ParameterRole::ParameterSets, false, true),
  row("sprop-sei", ParameterRole::ParameterSets, false, true),
  row(
    "sprop-sub-layer-id",
    ParameterRole::StreamProperty,
    false,
    true,
  ),
  row(
    "recv-sub-layer-id",
    ParameterRole::OperationPoint,
    true,
    false,
  ),
  row(
    "dec-parallel-cap",
    ParameterRole::ReceiverCapability,
    true,
    false,
  ),
  row(
    "include-dph",
    ParameterRole::ReceiverCapability,
    true,
    false,
  ),
];

const fn row(
  name: &'static str,
  role: ParameterRole,
  recvonly: bool,
  sendonly: bool,
) -> ParameterUse {
  ParameterUse {
    name,
    role,
    recvonly,
    sendonly,
  }
}

/// The fmtp parameters of H.265 (RFC 7798 section 7.1).
///
/// Two H.265 formats are the same format when the parameters that identify a media format
/// configuration are, except `level-id` (section 7.2.2: "profile-space, profile-id,
/// tier-flag, level-id, interop-constraints, profile-compatibility-indicator, and tx-mode.
/// These media configuration parameters, except level-id, MUST be used symmetrically"), each
/// with its section 7.1 default when absent. The `sprop-*` parameters describe a sender's
/// stream and the others are capabilities: they never make a mismatch.
#[derive(Debug, PartialEq)]
pub(crate) struct H265Fmtp {
  pub(crate) parameters: HashMap<String, String>,
}

impl H265Fmtp {
  fn number(&self, key: &str, absent: u32) -> Option<u32> {
    match self.parameters.get(key) {
      None => Some(absent),
      Some(value) => value.trim().parse().ok(),
    }
  }

  /// `profile-space`, 0 when absent; `profile-id`, 1 (Main) when absent (section 7.1).
  fn profile(&self) -> Option<(u32, u32)> {
    Some((
      self.number("profile-space", 0)?,
      self.number("profile-id", 1)?,
    ))
  }

  /// `tier-flag`, 0 when absent.
  fn tier_flag(&self) -> Option<u32> {
    self.number("tier-flag", 0)
  }

  /// `level-id`, [`DEFAULT_LEVEL_ID`] when absent.
  pub(crate) fn level_id(&self) -> Option<u8> {
    match self.parameters.get("level-id") {
      None => Some(DEFAULT_LEVEL_ID),
      Some(value) => value.trim().parse().ok(),
    }
  }

  /// `interop-constraints`, six bytes; when absent "progressive_source_flag = 1,
  /// interlaced_source_flag = 0, non_packed_constraint_flag = 1, frame_only_constraint_flag
  /// = 1, reserved_zero_44bits = 0" (section 7.1).
  fn interop_constraints(&self) -> Option<u64> {
    match self.parameters.get("interop-constraints") {
      None => Some(0xB000_0000_0000),
      Some(value) => {
        let value = value.trim();
        (value.len() == 12)
          .then(|| u64::from_str_radix(value, 16).ok())
          .flatten()
      }
    }
  }

  /// `profile-compatibility-indicator`, four bytes, bit j the j-th
  /// `general_profile_compatibility_flag` (bit 0 first); when absent only the bit of
  /// `profile-id` is set (section 7.1).
  fn profile_compatibility_indicator(&self) -> Option<u32> {
    match self.parameters.get("profile-compatibility-indicator") {
      None => {
        let (_, profile_id) = self.profile()?;
        (profile_id < 32).then(|| 1u32 << (31 - profile_id))
      }
      Some(value) => {
        let value = value.trim();
        (value.len() == 8)
          .then(|| u32::from_str_radix(value, 16).ok())
          .flatten()
      }
    }
  }

  /// `tx-mode`: `SRST`, `MRST` or `MRMT`, `SRST` when absent (section 7.1); `None` for
  /// another value.
  pub(crate) fn tx_mode(&self) -> Option<&'static str> {
    match self.parameters.get("tx-mode") {
      None => Some("SRST"),
      Some(value) => ["SRST", "MRST", "MRMT"]
        .into_iter()
        .find(|mode| value.trim().eq_ignore_ascii_case(mode)),
    }
  }

  /// The configuration that must be used symmetrically, `None` when a value is malformed.
  #[allow(clippy::type_complexity)]
  fn configuration(&self) -> Option<((u32, u32), u32, u64, u32, &'static str)> {
    Some((
      self.profile()?,
      self.tier_flag()?,
      self.interop_constraints()?,
      self.profile_compatibility_indicator()?,
      self.tx_mode()?,
    ))
  }
}

impl Fmtp for H265Fmtp {
  fn mime_type(&self) -> &str {
    "video/h265"
  }

  /// Match returns true if both describe the same H.265 configuration (section 7.2.2).
  fn match_fmtp(&self, f: &dyn Fmtp) -> bool {
    let Some(c) = f.as_any().downcast_ref::<H265Fmtp>() else {
      return false;
    };
    matches!((self.configuration(), c.configuration()), (Some(a), Some(b)) if a == b)
  }

  fn parameter(&self, key: &str) -> Option<&String> {
    self.parameters.get(key)
  }

  fn equal(&self, other: &dyn Fmtp) -> bool {
    other.as_any().downcast_ref::<H265Fmtp>() == Some(self)
  }

  fn as_any(&self) -> &dyn Any {
    self
  }
}
