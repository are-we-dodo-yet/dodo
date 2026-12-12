//! Observability: structured `tracing` spans and events (feature `tracing`), an event log the
//! application drains, and opt-in decrypted packet capture. `docs/observability.md` has the
//! whole picture.
//!
//! All three follow the sans-I/O rules: the engine reads no clock and writes nothing anywhere.
//! Every time in them is an instant the application passed in, and what they produce waits in
//! the connection until the application takes it.
//!
//! - **Event log** ([`event_log`]): [`RTCPeerConnection::enable_event_log`], then
//!   [`RTCPeerConnection::poll_event_log`] for [`RTCEventLogRecord`]s: state changes of the
//!   connection and its ICE, DTLS and SCTP transports, candidate pair selection, descriptions
//!   applied (renegotiation), key frame requests, circuit breaker and pacer decisions. A
//!   documented, versioned binary encoding ([`RTCEventLogRecord::encode`],
//!   [`RTCEventLogReader`]); the `event-log-dump` example prints a log.
//! - **Plaintext capture** ([`capture`]): [`RTCPeerConnection::enable_plaintext_capture`],
//!   then [`RTCPeerConnection::poll_plaintext_capture`] for [`RTCCapturedPacket`]s: RTP and
//!   RTCP after SRTP decryption / before encryption, SCTP as DTLS carries it. **It exposes the
//!   call's plaintext**; off by default and never turned on by a behaviour profile.
//!   `rtci_stream_driver::pcapng` writes the packets as a pcapng file Wireshark opens.
//! - **`tracing`** (feature `tracing`, off by default; without it nothing is compiled in): a
//!   span per connection (`rtci.peer_connection`, entered by every `sansio::Protocol` call)
//!   and per transport (`rtci.transport`), and a `DEBUG` event on target `rtci::event` for
//!   every record the event log would hold (fields `kind`, `transport`, `state`), whether or
//!   not the log is on. The engine's other diagnostics stay on the `log` crate.
//!
//! [`RTCPeerConnection::enable_event_log`]: crate::peer_connection::RTCPeerConnection::enable_event_log
//! [`RTCPeerConnection::poll_event_log`]: crate::peer_connection::RTCPeerConnection::poll_event_log
//! [`RTCPeerConnection::enable_plaintext_capture`]: crate::peer_connection::RTCPeerConnection::enable_plaintext_capture
//! [`RTCPeerConnection::poll_plaintext_capture`]: crate::peer_connection::RTCPeerConnection::poll_plaintext_capture

pub mod capture;
pub mod event_log;

use std::time::Instant;

use capture::CaptureQueue;
pub use capture::RTCCaptureDirection;
pub use capture::RTCCapturedKind;
pub use capture::RTCCapturedPacket;
pub use event_log::EVENT_LOG_HEADER_LEN;
pub use event_log::EVENT_LOG_MAGIC;
pub use event_log::EVENT_LOG_VERSION;
use event_log::EventLogQueue;
pub use event_log::RTCEventLogCandidate;
pub use event_log::RTCEventLogCandidatePair;
pub use event_log::RTCEventLogError;
pub use event_log::RTCEventLogEvent;
pub use event_log::RTCEventLogHeader;
pub use event_log::RTCEventLogKeyFrameOrigin;
pub use event_log::RTCEventLogPairChange;
pub use event_log::RTCEventLogReader;
pub use event_log::RTCEventLogRecord;
pub use event_log::encode_event_log_header;

/// The `tracing` target of the engine's structured events.
pub const TRACING_EVENT_TARGET: &str = "rtci::event";

/// What a connection keeps for observability: nothing but two `None`s unless the application
/// asked (and, with the `tracing` feature, the connection's span).
#[derive(Debug)]
pub(crate) struct ObservabilityState {
  pub(crate) event_log: Option<Box<EventLogQueue>>,
  pub(crate) capture: Option<Box<CaptureQueue>>,
  /// The connection's span (`rtci.peer_connection`).
  #[cfg(feature = "tracing")]
  pub(crate) span: tracing::Span,
}

impl ObservabilityState {
  /// `connection` names the connection in its span: its default ICE transport's id.
  #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
  pub(crate) fn new(connection: u64) -> Self {
    Self {
      event_log: None,
      capture: None,
      #[cfg(feature = "tracing")]
      span: tracing::info_span!(
          target: "rtci",
          "rtci.peer_connection",
          id = %format!("{connection:016x}")
      ),
    }
  }

  /// Whether an event is wanted at all: the log is on, or a `tracing` subscriber listens.
  /// Without either, nothing is built.
  pub(crate) fn wants_events(&self) -> bool {
    self.event_log.is_some() || Self::tracing_wants_events()
  }

  #[cfg(feature = "tracing")]
  fn tracing_wants_events() -> bool {
    tracing::enabled!(target: "rtci::event", tracing::Level::DEBUG)
  }

  #[cfg(not(feature = "tracing"))]
  fn tracing_wants_events() -> bool {
    false
  }

  /// Records `event`, which happened at `now`: in the log if it is on, as a `tracing` event
  /// if the feature is.
  pub(crate) fn record(&mut self, now: Instant, event: RTCEventLogEvent) {
    #[cfg(feature = "tracing")]
    self.trace(&event);
    if let Some(log) = self.event_log.as_mut() {
      log.push(now, event);
    }
  }

  #[cfg(feature = "tracing")]
  fn trace(&self, event: &RTCEventLogEvent) {
    use RTCEventLogEvent as E;
    let transport = match event {
      E::IceTransportState { transport, .. }
      | E::IceGathererState { transport, .. }
      | E::DtlsTransportState { transport, .. }
      | E::DtlsTransportError { transport, .. }
      | E::CandidatePair { transport, .. } => Some(format!("{transport:016x}")),
      _ => None,
    };
    let state = match event {
      E::SignalingState(state) => Some(state.to_string()),
      E::IceGatheringState(state) | E::IceGathererState { state, .. } => {
        Some(state.to_string())
      }
      E::IceConnectionState(state) => Some(state.to_string()),
      E::PeerConnectionState(state) => Some(state.to_string()),
      E::IceTransportState { state, .. } => Some(state.to_string()),
      E::DtlsTransportState { state, .. } => Some(state.to_string()),
      E::SctpTransportState(state) => Some(state.to_string()),
      _ => None,
    };
    tracing::debug!(
        target: "rtci::event",
        parent: &self.span,
        kind = event.name(),
        transport = transport.as_deref(),
        state = state.as_deref(),
        "{event}"
    );
  }

  /// A span for one transport of the connection, inside the connection's.
  #[cfg(feature = "tracing")]
  pub(crate) fn transport_span(&self, transport: u64) -> tracing::Span {
    tracing::debug_span!(
        target: "rtci",
        parent: &self.span,
        "rtci.transport",
        transport = %format!("{transport:016x}")
    )
  }
}

/// Enters the connection's span until the end of the enclosing block (feature `tracing`);
/// nothing without the feature.
macro_rules! enter_connection_span {
  ($pc:expr) => {
    #[cfg(feature = "tracing")]
    let _rtci_connection_span =
      $pc.pipeline_context.observability.span.clone().entered();
  };
}
pub(crate) use enter_connection_span;

/// With the `tracing` feature a subscriber sees the connection's span and an event per record,
/// with its fields, whether or not the event log is on.
#[cfg(all(test, feature = "tracing"))]
mod tracing_tests {
  use std::fmt;
  use std::sync::Arc;
  use std::sync::Mutex;
  use std::sync::atomic::AtomicU64;
  use std::sync::atomic::Ordering;
  use std::time::Instant;

  use sansio::Protocol;
  use tracing::Event;
  use tracing::Metadata;
  use tracing::Subscriber;
  use tracing::field::Field;
  use tracing::field::Visit;
  use tracing::span::Attributes;
  use tracing::span::Id;
  use tracing::span::Record;

  use crate::peer_connection::RTCPeerConnectionBuilder;

  #[derive(Default)]
  struct Seen {
    spans: Vec<&'static str>,
    /// The `kind` and `state` fields of each event on `rtci::event`.
    events: Vec<(String, Option<String>)>,
  }

  struct Recorder {
    seen: Arc<Mutex<Seen>>,
    next: AtomicU64,
  }

  #[derive(Default)]
  struct Fields {
    kind: Option<String>,
    state: Option<String>,
  }

  impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
      match field.name() {
        "kind" => self.kind = Some(value.to_owned()),
        "state" => self.state = Some(value.to_owned()),
        _ => {}
      }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
      self.record_str(field, &format!("{value:?}"));
    }
  }

  impl Subscriber for Recorder {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
      true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
      self.seen.lock().unwrap().spans.push(span.metadata().name());
      Id::from_u64(self.next.fetch_add(1, Ordering::Relaxed) + 1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
      if event.metadata().target() != super::TRACING_EVENT_TARGET {
        return;
      }
      let mut fields = Fields::default();
      event.record(&mut fields);
      self
        .seen
        .lock()
        .unwrap()
        .events
        .push((fields.kind.unwrap_or_default(), fields.state));
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
  }

  #[test]
  fn a_subscriber_sees_the_span_and_an_event_per_record() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let recorder = Recorder {
      seen: seen.clone(),
      next: AtomicU64::new(0),
    };
    tracing::subscriber::with_default(recorder, || {
      let now = Instant::now();
      let mut pc = RTCPeerConnectionBuilder::new().build(now).unwrap();
      pc.create_data_channel("traced", None).unwrap();
      while pc.poll_event().is_some() {}
      let offer = pc.create_offer(None).unwrap();
      pc.set_local_description(now, offer).unwrap();
      while pc.poll_event().is_some() {}
      assert_eq!(pc.poll_event_log(), None, "the log itself is off");
    });
    let seen = seen.lock().unwrap();
    assert!(
      seen.spans.contains(&"rtci.peer_connection"),
      "{:?}",
      seen.spans
    );
    for expected in [
      ("negotiation-needed".to_owned(), None),
      ("description".to_owned(), None),
      (
        "signaling-state".to_owned(),
        Some("have-local-offer".to_owned()),
      ),
    ] {
      assert!(
        seen.events.contains(&expected),
        "{expected:?} in {:?}",
        seen.events
      );
    }
  }
}
