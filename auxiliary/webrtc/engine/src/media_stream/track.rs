//! `MediaStreamTrack` implementation.
//!
//! This module is private; the type is re-exported from
//! [`crate::media_stream`]. All user-facing documentation and examples live on
//! [`MediaStreamTrack`] itself, so that rustdoc renders them and their doctests run.
//!
//! # Specification
//!
//! - [W3C MediaStreamTrack](https://www.w3.org/TR/mediacapture-streams/#mediastreamtrack)
//! - [MDN MediaStreamTrack](https://developer.mozilla.org/en-US/docs/Web/API/MediaStreamTrack)

use crate::media_stream::MediaStreamId;
use crate::media_stream::track_capabilities::MediaTrackCapabilities;
use crate::media_stream::track_constraints::MediaTrackConstraints;
use crate::media_stream::track_settings::MediaTrackSettings;
use crate::media_stream::track_state::MediaStreamTrackState;
use crate::rtp_transceiver::RtpStreamId;
use crate::rtp_transceiver::SSRC;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodec;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodingParameters;
use crate::rtp_transceiver::rtp_sender::RTCRtpEncodingParameters;
use crate::rtp_transceiver::rtp_sender::RtpCodecKind;

/// Unique identifier for a media stream track.
///
/// Backed by `Arc<str>` so cloning a track id on every inbound RTP packet is a
/// zero-allocation reference-count increment. Derefs to `&str` and converts
/// from `&str`, `String`, and `Arc<str>`.
///
/// As defined in [MediaStreamTrack.id](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-id).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MediaStreamTrackId(std::sync::Arc<str>);

impl MediaStreamTrackId {
  /// Creates a new track id from any string-like value.
  #[inline]
  pub fn new(id: impl Into<Self>) -> Self {
    id.into()
  }

  /// Returns the track id as a string slice.
  #[inline]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl Default for MediaStreamTrackId {
  #[inline]
  fn default() -> Self {
    static EMPTY: std::sync::OnceLock<std::sync::Arc<str>> =
      std::sync::OnceLock::new();
    Self(std::sync::Arc::clone(
      EMPTY.get_or_init(|| std::sync::Arc::from("")),
    ))
  }
}

impl std::ops::Deref for MediaStreamTrackId {
  type Target = str;

  #[inline]
  fn deref(&self) -> &str {
    &self.0
  }
}

impl AsRef<str> for MediaStreamTrackId {
  #[inline]
  fn as_ref(&self) -> &str {
    &self.0
  }
}

impl std::borrow::Borrow<str> for MediaStreamTrackId {
  #[inline]
  fn borrow(&self) -> &str {
    &self.0
  }
}

impl std::fmt::Debug for MediaStreamTrackId {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    std::fmt::Debug::fmt(&*self.0, f)
  }
}

impl std::fmt::Display for MediaStreamTrackId {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    std::fmt::Display::fmt(&*self.0, f)
  }
}

impl From<String> for MediaStreamTrackId {
  #[inline]
  fn from(s: String) -> Self {
    Self(std::sync::Arc::from(s))
  }
}

impl From<&str> for MediaStreamTrackId {
  #[inline]
  fn from(s: &str) -> Self {
    Self(std::sync::Arc::from(s))
  }
}

impl From<std::sync::Arc<str>> for MediaStreamTrackId {
  #[inline]
  fn from(s: std::sync::Arc<str>) -> Self {
    Self(s)
  }
}

impl From<MediaStreamTrackId> for String {
  #[inline]
  fn from(id: MediaStreamTrackId) -> Self {
    id.0.to_string()
  }
}

impl PartialEq<str> for MediaStreamTrackId {
  #[inline]
  fn eq(&self, other: &str) -> bool {
    &*self.0 == other
  }
}

impl PartialEq<&str> for MediaStreamTrackId {
  #[inline]
  fn eq(&self, other: &&str) -> bool {
    &*self.0 == *other
  }
}

impl PartialEq<String> for MediaStreamTrackId {
  #[inline]
  fn eq(&self, other: &String) -> bool {
    &*self.0 == other.as_str()
  }
}

impl PartialEq<MediaStreamTrackId> for String {
  #[inline]
  fn eq(&self, other: &MediaStreamTrackId) -> bool {
    self.as_str() == &*other.0
  }
}

impl PartialEq<MediaStreamTrackId> for &str {
  #[inline]
  fn eq(&self, other: &MediaStreamTrackId) -> bool {
    *self == &*other.0
  }
}

impl serde::Serialize for MediaStreamTrackId {
  fn serialize<S: serde::Serializer>(
    &self,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&self.0)
  }
}

impl<'de> serde::Deserialize<'de> for MediaStreamTrackId {
  fn deserialize<D: serde::Deserializer<'de>>(
    deserializer: D,
  ) -> Result<Self, D::Error> {
    let s = String::deserialize(deserializer)?;
    Ok(Self::from(s))
  }
}

/// Represents a single media track within a media stream.
///
/// A `MediaStreamTrack` represents an audio or video track from a media source.
/// Each track has a unique identifier, a label (human-readable name), a kind
/// (audio or video), and various state attributes.
///
/// The track can be enabled/disabled, muted/unmuted, and has a lifecycle state
/// that progresses from "live" to "ended". Once ended, a track cannot be restarted.
///
/// # Specification
///
/// See [MediaStreamTrack](https://www.w3.org/TR/mediacapture-streams/#mediastreamtrack)
/// in the W3C Media Capture and Streams specification.
///
/// # Examples
///
/// ```
/// use rtci::media_stream::MediaStreamTrack;
/// use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
/// use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RTCRtpCodingParameters};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let track = MediaStreamTrack::new(
///     "stream-id".to_string(),
///     "track-id".to_string(),
///     "Microphone".to_string(),
///     RtpCodecKind::Audio,
///     vec![RTCRtpEncodingParameters {
///         rtp_coding_parameters: RTCRtpCodingParameters {
///             ssrc: Some(12345),
///             ..Default::default()
///         },
///         codec: RTCRtpCodec::default(),
///         ..Default::default()
///     }],
/// );
///
/// assert_eq!(track.kind(), RtpCodecKind::Audio);
/// assert_eq!(track.label(), "Microphone");
/// assert!(track.enabled());
/// assert!(!track.muted());
/// # Ok(())
/// # }
/// ```
///
/// ## Controlling track state
///
/// ```
/// use rtci::media_stream::MediaStreamTrack;
///
/// # fn example(mut track: MediaStreamTrack) {
/// // Disable the track temporarily
/// track.set_enabled(false);
/// assert!(!track.enabled());
///
/// // Re-enable the track
/// track.set_enabled(true);
/// assert!(track.enabled());
///
/// // Stop the track permanently — a stopped track cannot be restarted
/// track.stop();
/// # }
/// ```
#[derive(Default, Debug, Clone)]
pub struct MediaStreamTrack {
  stream_id: MediaStreamId,
  pub(crate) track_id: MediaStreamTrackId,
  pub(crate) label: String,
  kind: RtpCodecKind,
  codings: Vec<RTCRtpEncodingParameters>,

  muted: bool,
  enabled: bool,
  ready_state: MediaStreamTrackState,
  restrictable: bool,
  capabilities: MediaTrackCapabilities,
  constraints: MediaTrackConstraints,
  settings: MediaTrackSettings,
  /// Whether the track is sourced from a remote source: a receiver's track (webrtc-pc 9.3).
  remote: bool,
}

impl MediaStreamTrack {
  /// Creates a new media stream track.
  ///
  /// # Parameters
  ///
  /// * `stream_id` - The ID of the [`MediaStream`](crate::media_stream::MediaStream) this track belongs to.
  ///   Tracks sent with one stream id are offered as one lip synchronization group
  ///   (`a=group:LS`), which the receiving application must play out in sync (RFC 5888
  ///   section 7); see [`RTCPeerConnection::add_track`](crate::peer_connection::RTCPeerConnection::add_track).
  /// * `track_id` - A unique identifier for this track (typically a UUID)
  /// * `label` - A human-readable label for the track (e.g., "Built-in Microphone")
  /// * `kind` - The kind of media: [`Audio`](RtpCodecKind::Audio) or [`Video`](RtpCodecKind::Video)
  /// * `codings` - Vector of RTP encoding parameters, each containing SSRC, codec, and optional RID.
  ///   For simulcast, provide multiple entries with different SSRCs and RIDs.
  ///
  /// # Returns
  ///
  /// A new `MediaStreamTrack` initialized with the provided parameters. The track
  /// starts in the "live" state, enabled, and unmuted.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack](https://www.w3.org/TR/mediacapture-streams/#mediastreamtrack).
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::media_stream::MediaStreamTrack;
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RTCRtpCodingParameters};
  /// use rtci::peer_connection::configuration::media_engine::MIME_TYPE_OPUS;
  ///
  /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
  /// let codec = RTCRtpCodec {
  ///     mime_type: MIME_TYPE_OPUS.to_string(),
  ///     clock_rate: 48000,
  ///     channels: 2,
  ///     sdp_fmtp_line: String::new(),
  ///     rtcp_feedback: vec![],
  /// };
  ///
  /// let audio_track = MediaStreamTrack::new(
  ///     "my-stream".to_string(),
  ///     "audio-1".to_string(),
  ///     "Built-in Microphone".to_string(),
  ///     RtpCodecKind::Audio,
  ///     vec![RTCRtpEncodingParameters {
  ///         rtp_coding_parameters: RTCRtpCodingParameters {
  ///             ssrc: Some(123456),
  ///             ..Default::default()
  ///         },
  ///         codec,
  ///         ..Default::default()
  ///     }],
  /// );
  ///
  /// assert_eq!(audio_track.track_id(), "audio-1");
  /// assert_eq!(audio_track.label(), "Built-in Microphone");
  /// # Ok(())
  /// # }
  /// ```
  pub fn new(
    stream_id: MediaStreamId,
    track_id: impl Into<MediaStreamTrackId>,
    label: String,
    kind: RtpCodecKind,
    codings: Vec<RTCRtpEncodingParameters>,
  ) -> Self {
    Self {
      stream_id,
      track_id: track_id.into(),
      label,
      kind,
      codings,

      muted: false,
      enabled: true,
      ready_state: MediaStreamTrackState::Live,
      restrictable: false,

      ..Default::default()
    }
  }

  /// mediacapture-main 4.3: a new track with a generated id
  /// ([`generate_id`](crate::media_stream::generate_id)), live, enabled and unmuted; the
  /// other arguments are those of [`new`](Self::new).
  pub fn with_generated_id(
    stream_id: MediaStreamId,
    label: String,
    kind: RtpCodecKind,
    codings: Vec<RTCRtpEncodingParameters>,
  ) -> Self {
    Self::new(
      stream_id,
      crate::media_stream::generate_id(),
      label,
      kind,
      codings,
    )
  }

  /// mediacapture-main 4.3.3 `clone()`: a new track with a new id and the same source
  /// (its codings), kind, label, ready state, enabled flag, muted state, constraints,
  /// capabilities and settings. A clone is a track of its own: a sender that sends this
  /// one does not send it.
  pub fn clone_track(&self) -> Self {
    self.clone_track_into(self.stream_id.clone())
  }

  /// [`clone_track`](Self::clone_track), in the stream `stream_id`.
  pub(crate) fn clone_track_into(&self, stream_id: MediaStreamId) -> Self {
    let mut clone = self.clone();
    clone.track_id = crate::media_stream::generate_id().into();
    clone.stream_id = stream_id;
    clone
  }

  /// Returns the stream ID this track belongs to.
  ///
  /// # Specification
  ///
  /// Related to [MediaStream.id](https://www.w3.org/TR/mediacapture-streams/#dom-mediastream-id).
  pub fn stream_id(&self) -> &MediaStreamId {
    &self.stream_id
  }

  /// Returns the unique identifier of this track.
  ///
  /// The identifier is a 36-character Universally Unique Identifier (UUID)
  /// assigned when the track is created and remains constant throughout
  /// the track's lifetime.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.id](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-id).
  pub fn track_id(&self) -> &MediaStreamTrackId {
    &self.track_id
  }

  /// Returns the human-readable label of this track.
  ///
  /// The label is a user-agent assigned string that identifies the track source.
  /// For example, "Internal Microphone" or "FaceTime HD Camera".
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.label](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-label).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// println!("Track label: {}", track.label());
  /// # }
  /// ```
  pub fn label(&self) -> &String {
    &self.label
  }

  /// Returns the kind of media this track represents.
  ///
  /// Returns either [`RtpCodecKind::Audio`] for audio tracks or
  /// [`RtpCodecKind::Video`] for video tracks.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.kind](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-kind).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// match track.kind() {
  ///     RtpCodecKind::Audio => println!("This is an audio track"),
  ///     RtpCodecKind::Video => println!("This is a video track"),
  ///     _ => {},
  /// }
  /// # }
  /// ```
  pub fn kind(&self) -> RtpCodecKind {
    self.kind
  }

  /// Returns the RTP stream ID (rid) for a given SSRC if this track is part of a simulcast or SVC configuration.
  ///
  /// The rid (restriction identifier) is used to identify different encodings of the
  /// same media source in simulcast scenarios. This method finds the rid associated with
  /// a specific SSRC.
  ///
  /// # Parameters
  ///
  /// * `ssrc` - The Synchronization Source identifier to look up
  ///
  /// # Returns
  ///
  /// Returns `Some(&RtpStreamId)` if a rid is found for the given SSRC, or `None` if:
  /// - No encoding with the given SSRC exists
  /// - The encoding has no rid configured
  /// - This is a non-simulcast track
  ///
  /// # Specification
  ///
  /// See [RFC 8851 - RTP Payload Format Restrictions](https://datatracker.ietf.org/doc/html/rfc8851).
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::media_stream::MediaStreamTrack;
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RTCRtpCodingParameters};
  ///
  /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
  /// let track = MediaStreamTrack::new(
  ///     "stream-id".to_string(),
  ///     "track-id".to_string(),
  ///     "Video Track".to_string(),
  ///     RtpCodecKind::Video,
  ///     vec![RTCRtpEncodingParameters {
  ///         rtp_coding_parameters: RTCRtpCodingParameters {
  ///             rid: "q".to_string(), // quarter resolution
  ///             ssrc: Some(12345),
  ///             ..Default::default()
  ///         },
  ///         codec: RTCRtpCodec::default(),
  ///         ..Default::default()
  ///     }],
  /// );
  ///
  /// // Get the rid for a specific SSRC
  /// if let Some(rid) = track.rid(12345) {
  ///     println!("RID for SSRC 12345: {}", rid);
  /// }
  /// # Ok(())
  /// # }
  /// ```
  pub fn rid(&self, ssrc: SSRC) -> Option<&RtpStreamId> {
    self
      .codings
      .iter()
      .find(|coding| {
        !coding.rtp_coding_parameters.rid.is_empty()
          && coding
            .rtp_coding_parameters
            .ssrc
            .is_some_and(|t_ssrc| t_ssrc == ssrc)
      })
      .map(|coding| &coding.rtp_coding_parameters.rid)
  }

  /// Returns the RTP codec configuration for a specific SSRC.
  ///
  /// For simulcast tracks with multiple encodings, each encoding may have its own
  /// codec configuration. This method retrieves the codec for a specific SSRC.
  ///
  /// # Parameters
  ///
  /// * `ssrc` - The Synchronization Source identifier to look up
  ///
  /// # Returns
  ///
  /// Returns `Some(&RTCRtpCodec)` if a codec is found for the given SSRC, or `None` if:
  /// - No encoding with the given SSRC exists
  /// - The encoding has no codec configured (empty MIME type)
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::media_stream::MediaStreamTrack;
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RTCRtpCodingParameters};
  /// use rtci::peer_connection::configuration::media_engine::MIME_TYPE_VP8;
  ///
  /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
  /// let codec = RTCRtpCodec {
  ///     mime_type: MIME_TYPE_VP8.to_string(),
  ///     clock_rate: 90000,
  ///     channels: 0,
  ///     sdp_fmtp_line: String::new(),
  ///     rtcp_feedback: vec![],
  /// };
  ///
  /// let track = MediaStreamTrack::new(
  ///     "stream-id".to_string(),
  ///     "track-id".to_string(),
  ///     "Video Track".to_string(),
  ///     RtpCodecKind::Video,
  ///     vec![RTCRtpEncodingParameters {
  ///         rtp_coding_parameters: RTCRtpCodingParameters {
  ///             ssrc: Some(12345),
  ///             ..Default::default()
  ///         },
  ///         codec,
  ///         ..Default::default()
  ///     }],
  /// );
  ///
  /// // Get the codec for a specific SSRC
  /// if let Some(codec) = track.codec(12345) {
  ///     println!("Codec for SSRC 12345: {}", codec.mime_type);
  /// }
  /// # Ok(())
  /// # }
  /// ```
  ///
  /// # Specification
  ///
  /// See [RTCRtpCodec](https://www.w3.org/TR/webrtc/#dom-rtcrtpcodecparameters).
  pub fn codec(&self, ssrc: SSRC) -> Option<&RTCRtpCodec> {
    self
      .codings
      .iter()
      .find(|coding| {
        !coding.codec.mime_type.is_empty()
          && coding
            .rtp_coding_parameters
            .ssrc
            .is_some_and(|track_ssrc| track_ssrc == ssrc)
      })
      .map(|coding| &coding.codec)
  }

  /// Returns an iterator over the Synchronization Source (SSRC) identifiers for this track.
  ///
  /// The SSRC is a 32-bit identifier used in RTP to distinguish different
  /// media sources within a session. For simulcast tracks, this returns multiple SSRCs.
  ///
  /// # Returns
  ///
  /// An iterator that yields SSRC values (u32).
  ///
  /// # Specification
  ///
  /// See [RFC 3550 - RTP: A Transport Protocol for Real-Time Applications](https://datatracker.ietf.org/doc/html/rfc3550#section-5.1).
  ///
  /// # Examples
  ///
  /// ```
  /// use rtci::media_stream::MediaStreamTrack;
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RTCRtpCodingParameters};
  ///
  /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
  /// let track = MediaStreamTrack::new(
  ///     "stream-id".to_string(),
  ///     "track-id".to_string(),
  ///     "Video Track".to_string(),
  ///     RtpCodecKind::Video,
  ///     vec![RTCRtpEncodingParameters {
  ///         rtp_coding_parameters: RTCRtpCodingParameters {
  ///             ssrc: Some(12345),
  ///             ..Default::default()
  ///         },
  ///         codec: RTCRtpCodec::default(),
  ///         ..Default::default()
  ///     }],
  /// );
  ///
  /// // Get all SSRCs
  /// let ssrcs: Vec<u32> = track.ssrcs().collect();
  /// println!("Track SSRCs: {:?}", ssrcs);
  /// # Ok(())
  /// # }
  /// ```
  pub fn ssrcs(&self) -> impl Iterator<Item = SSRC> {
    self
      .codings
      .iter()
      .filter(|coding| coding.rtp_coding_parameters.ssrc.is_some())
      .map(|coding| coding.rtp_coding_parameters.ssrc.unwrap_or_default())
  }

  /// Returns whether this track is enabled.
  ///
  /// When a track is disabled, it produces silence (for audio) or black frames (for video),
  /// but remains live and connected. This is useful for temporarily stopping media flow
  /// without tearing down the connection.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.enabled](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-enabled).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// if track.enabled() {
  ///     println!("Track is producing media");
  /// } else {
  ///     println!("Track is disabled");
  /// }
  /// # }
  /// ```
  pub fn enabled(&self) -> bool {
    self.enabled
  }

  /// Sets whether this track is enabled.
  ///
  /// Disabling a track causes it to produce silence (audio) or black frames (video).
  /// This is reversible - enabling the track again resumes normal media flow.
  ///
  /// # Parameters
  ///
  /// * `enabled` - `true` to enable the track, `false` to disable it
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.enabled](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-enabled).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(mut track: MediaStreamTrack) {
  /// // Temporarily disable the track
  /// track.set_enabled(false);
  ///
  /// // Later, re-enable it
  /// track.set_enabled(true);
  /// # }
  /// ```
  pub fn set_enabled(&mut self, enabled: bool) {
    self.enabled = enabled;
  }

  /// Returns whether this track is muted.
  ///
  /// A muted track is unable to provide media data due to technical limitations,
  /// such as hardware issues or permission denials. Unlike [`enabled`](Self::enabled),
  /// which is under application control, muting is controlled by the user agent or system.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.muted](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-muted).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// if track.muted() {
  ///     println!("Track is muted by the system");
  /// }
  /// # }
  /// ```
  pub fn muted(&self) -> bool {
    self.muted
  }

  /// Sets the muted state of the track.
  pub fn set_muted(&mut self, muted: bool) {
    self.muted = muted;
  }

  /// Returns MediaStreamTrackState
  pub fn ready_state(&self) -> MediaStreamTrackState {
    self.ready_state
  }

  /// Permanently stops this track.
  ///
  /// Stopping a track ends its media source and transitions the track to the "ended" state.
  /// Once stopped, a track cannot be restarted. The track will no longer produce media,
  /// and resources associated with it are released.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.stop()](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-stop).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(mut track: MediaStreamTrack) {
  /// // Stop the track when done
  /// track.stop();
  ///
  /// // Track is now permanently ended
  /// # }
  /// ```
  pub fn stop(&mut self) {
    self.ready_state = MediaStreamTrackState::Ended;
  }

  /// Returns the capabilities of this track.
  ///
  /// Capabilities represent the inherent properties of the track's source, such as
  /// supported resolutions, frame rates, sample rates, etc. These are determined by
  /// the underlying hardware or media source.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.getCapabilities()](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-getcapabilities).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// let capabilities = track.get_capabilities();
  /// // Inspect supported capabilities
  /// # }
  /// ```
  pub fn get_capabilities(&self) -> &MediaTrackCapabilities {
    &self.capabilities
  }

  /// Returns the currently applied constraints for this track.
  ///
  /// Constraints define the allowed ranges or exact values for various track properties.
  /// They are applied using [`apply_constraints()`](Self::apply_constraints).
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.getConstraints()](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-getconstraints).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// let constraints = track.get_constraints();
  /// // Examine current constraints
  /// # }
  /// ```
  pub fn get_constraints(&self) -> &MediaTrackConstraints {
    &self.constraints
  }

  /// Returns the actual settings currently in effect for this track.
  ///
  /// Settings represent the current values of track properties like resolution,
  /// frame rate, sample rate, etc. These may differ from requested constraints
  /// based on hardware limitations or system conditions.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.getSettings()](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-getsettings).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(track: MediaStreamTrack) {
  /// let settings = track.get_settings();
  /// // Check actual track settings
  /// # }
  /// ```
  pub fn get_settings(&self) -> &MediaTrackSettings {
    &self.settings
  }

  /// Applies constraints to this track.
  ///
  /// Constraints allow the application to specify desired values or ranges for
  /// track properties like resolution, frame rate, etc. The user agent will
  /// attempt to satisfy these constraints, but may not be able to meet all of them
  /// depending on hardware capabilities and system conditions.
  ///
  /// If the track is in the "ended" state, this method has no effect.
  ///
  /// # Parameters
  ///
  /// * `constraints` - Optional constraints to apply. Pass `None` to remove all constraints.
  ///
  /// # Specification
  ///
  /// See [MediaStreamTrack.applyConstraints()](https://www.w3.org/TR/mediacapture-streams/#dom-mediastreamtrack-applyconstraints).
  ///
  /// # Examples
  ///
  /// ```
  /// # use rtci::media_stream::MediaStreamTrack;
  /// # use rtci::media_stream::MediaTrackConstraints;
  /// # use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
  /// # fn example(mut track: MediaStreamTrack) {
  /// // Apply new constraints
  /// let constraints = MediaTrackConstraints::default();
  /// track.apply_constraints(Some(constraints)).expect("a local track takes them");
  ///
  /// // Remove all constraints
  /// track.apply_constraints(None).expect("a local track takes them");
  /// # }
  /// ```
  ///
  /// # Errors
  ///
  /// [`Error::OverconstrainedError`](shared::error::Error::OverconstrainedError), naming
  /// the property, when the track is a remote one (a receiver's) and the constraints name
  /// `width`, `height`, `frameRate` or `aspectRatio` (webrtc-pc 9.3.1: applyConstraints
  /// "MUST always reject with OverconstrainedError on remote tracks" for them). The
  /// constraints are then left as they were.
  pub fn apply_constraints(
    &mut self,
    constraints: Option<MediaTrackConstraints>,
  ) -> shared::error::Result<()> {
    if self.remote
      && let Some(property) = constraints
        .as_ref()
        .and_then(MediaTrackConstraints::remote_video_property)
    {
      return Err(shared::error::Error::OverconstrainedError(
        property.to_owned(),
      ));
    }
    if self.ready_state == MediaStreamTrackState::Ended {
      return Ok(());
    }
    self.constraints = constraints.unwrap_or_default();
    Ok(())
  }

  /// Whether the track is sourced from a remote source (a receiver's track).
  pub fn is_remote(&self) -> bool {
    self.remote
  }

  /// Marks the track as a receiver's: sourced from a remote source.
  pub(crate) fn set_remote(&mut self) {
    self.remote = true;
  }

  /// A new track made from this one is live (RFC 8830 section 3: a new msid-appdata, a new
  /// track).
  pub(crate) fn renew(&mut self) {
    self.ready_state = MediaStreamTrackState::Live;
  }

  /// Records a received video frame of `width` x `height` and the frame-rate estimate in the
  /// track's settings (webrtc-pc 9.3.1).
  pub(crate) fn record_received_frame(
    &mut self,
    width: u32,
    height: u32,
    frame_rate: Option<f64>,
  ) {
    self.settings.set_received_video(width, height, frame_rate);
  }

  /// The settings, for a receiver that replaces its track with one a description describes.
  pub(crate) fn take_settings_from(&mut self, other: &MediaStreamTrack) {
    self.settings = other.settings.clone();
  }

  /// Sets the codec for this track by ssrc (internal use only).
  ///
  /// # Parameters
  ///
  /// * `codec` - The new RTP codec configuration
  ///
  /// * `ssrc` - The new RTP SSRC
  ///
  /// # Return
  ///
  /// true: insert new entry if not found
  ///
  /// false: update entry when found
  pub(crate) fn set_codec_by_ssrc(
    &mut self,
    codec: RTCRtpCodec,
    ssrc: SSRC,
  ) -> bool {
    if let Some(coding) = self.codings.iter_mut().find(|coding| {
      coding
        .rtp_coding_parameters
        .ssrc
        .is_some_and(|t_ssrc| t_ssrc == ssrc)
    }) {
      coding.codec = codec;
      false
    } else {
      self.codings.push(RTCRtpEncodingParameters {
        rtp_coding_parameters: RTCRtpCodingParameters {
          rid: "".to_string(),
          ssrc: Some(ssrc),
          rtx: None,
          fec: None,
          ..Default::default()
        },
        codec,
        ..Default::default()
      });
      true
    }
  }

  pub(crate) fn set_codec_ssrc_by_rid(
    &mut self,
    codec: RTCRtpCodec,
    ssrc: SSRC,
    rid: &RtpStreamId,
  ) -> bool {
    if let Some(coding) = self
      .codings
      .iter_mut()
      .find(|coding| &coding.rtp_coding_parameters.rid == rid)
    {
      coding.codec = codec;
      coding.rtp_coding_parameters.ssrc = Some(ssrc);
      false
    } else {
      self.codings.push(RTCRtpEncodingParameters {
        rtp_coding_parameters: RTCRtpCodingParameters {
          rid: rid.to_string(),
          ssrc: Some(ssrc),
          rtx: None,
          fec: None,
          ..Default::default()
        },
        codec,
        ..Default::default()
      });
      true
    }
  }

  pub(crate) fn get_codec_by_ssrc(&self, ssrc: SSRC) -> Option<&RTCRtpCodec> {
    self
      .codings
      .iter()
      .find(|coding| {
        coding
          .rtp_coding_parameters
          .ssrc
          .is_some_and(|t_ssrc| t_ssrc == ssrc)
      })
      .map(|coding| &coding.codec)
  }

  /// Replaces the codings: a sender's track carries the sender's encodings, which
  /// negotiation and `setParameters` change.
  pub(crate) fn set_codings(&mut self, codings: Vec<RTCRtpEncodingParameters>) {
    self.codings = codings;
  }

  /// Returns the RTP encoding parameters (codings) configured for this track.
  pub fn codings(&self) -> &[RTCRtpEncodingParameters] {
    &self.codings
  }

  /// Adds an RTP encoding parameter (coding) to the track.
  pub fn add_coding(&mut self, coding: RTCRtpEncodingParameters) {
    self.codings.push(coding);
  }
}
