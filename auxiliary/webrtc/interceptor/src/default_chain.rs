//! Concrete, zero-vtable default interceptor chain (`DefaultMediaChain`) and per-transport
//! bundle (`MediaSession`).
//!
//! When a caller configures the standard WebRTC interceptor set via
//! `register_default_interceptors*` without replacing or adding custom slots, [`Registry::build`]
//! compiles the 18-stage default pipeline into [`LazyDefaultChain`] instead of a generic
//! `Vec<Box<dyn Interceptor>>` with 8 nested [`PerRtpSession`](crate::PerRtpSession) wrappers.
//!
//! On the steady-state bundled RTP hot path (both outbound and inbound), packets flow directly
//! through the active concrete stages in place with:
//! - zero virtual dispatch,
//! - zero per-stage `VecDeque` belt moves,
//! - zero `PerRtpSession` attribute-vector allocations or `TypeId` scans,
//! - a single `marshal_size()` computation per packet.
//!
//! RTCP packets, attribute carriers, control messages, and multi-transport (unbundled) calls run
//! the exact same 18-stage walk over the concrete fields in slot order, preserving 100%
//! behavioral parity with [`Chain`](crate::chain::Chain) + [`PerRtpSession`](crate::PerRtpSession).

use std::any::Any;
use std::any::TypeId;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use sansio::Protocol;
use shared::TransportContext;
use shared::marshal::MarshalSize;
use shared::time::SystemInstant;

use crate::Attribute;
use crate::AttributedPacket;
use crate::Interceptor;
use crate::Packet;
use crate::TaggedPacket;
use crate::audio_red::AudioRedundancy;
use crate::audio_red::RedAudioBuilder;
use crate::audio_red::RedAudioInterceptor;
use crate::cc::feedback_cadence::CongestionFeedbackCadence;
use crate::cc::interceptor::CongestionControlBuilder;
use crate::cc::interceptor::CongestionControlHandle;
use crate::cc::interceptor::CongestionControlInterceptor;
use crate::cc::interceptor::WeakCongestionControlHandle;
use crate::cc::probe::AfterDropProbe;
use crate::circuit_breaker::CircuitBreakerBuilder;
use crate::circuit_breaker::CircuitBreakerHandle;
use crate::circuit_breaker::CircuitBreakerInterceptor;
use crate::circuit_breaker::PacketSize as CircuitBreakerPacketSize;
use crate::circuit_breaker::WeakCircuitBreakerHandle;
use crate::error::Error;
use crate::gcc::estimator::Gcc;
use crate::gcc::l4s::EcnReaction;
use crate::gcc::loss_based_v2::LossBasedEstimator;
use crate::gcc::rate_control::ReceivedRateBound;
use crate::gcc::remb::AbsSendTimeInterceptor;
use crate::gcc::remb::RembGeneratorBuilder;
use crate::gcc::remb::RembGeneratorInterceptor;
use crate::gcc::threshold::ThresholdTimeBase;
use crate::gcc::trendline::DelayEstimator;
use crate::keyframe::KeyFrameRequestInterceptor;
use crate::nack::generator::NackGeneratorBuilder;
use crate::nack::generator::NackGeneratorInterceptor;
use crate::nack::responder::NackResponderBuilder;
use crate::nack::responder::NackResponderInterceptor;
use crate::nack::responder::RetransmissionRateLimit;
use crate::noop::NoopInterceptor;
use crate::ntp_timestamp::NtpTimestampBuilder;
use crate::ntp_timestamp::NtpTimestampInterceptor;
use crate::pacing::sender::Backlog as PacerBacklog;
use crate::pacing::sender::PacerBuilder;
use crate::pacing::sender::PacerInterceptor;
use crate::pacing::sender::QueueOverflow as PacerQueueOverflow;
use crate::remote_bitrate_limit::RemoteBitrateLimitInterceptor;
use crate::rfc8888::sender::Rfc8888Builder;
use crate::rfc8888::sender::Rfc8888Interceptor;
use crate::rtcp_session::RtcpSessionBuilder;
use crate::rtcp_session::RtcpSessionInterceptor;
use crate::rtp_session::RtpSession;
use crate::rtp_session::RtpSessionAssignment;
use crate::stream_info::StreamInfo;
use crate::tst::TstnResponderBuilder;
use crate::tst::TstnResponderInterceptor;
use crate::twcc::receiver::TwccReceiverBuilder;
use crate::twcc::receiver::TwccReceiverInterceptor;
use crate::twcc::sender::TwccSenderBuilder;
use crate::twcc::sender::TwccSenderInterceptor;
use crate::xr::XrReportBuilder;
use crate::xr::XrReportInterceptor;

/// Marks a copy of a broadcast control message given to a session other than the first.
#[derive(Debug)]
struct BroadcastCopy;

/// Marks the copy of a broadcast control message given to the first session.
#[derive(Debug)]
struct Passthrough;

const MAX_REPLAYED_CONTROLS: usize = 512;
const MAX_LEARNED_SSRCS: usize = 4096;

/// Kept broadcast control message replayed when a new `MediaSession` starts.
struct KeptControl {
  now: Instant,
  transport: TransportContext,
  attributes: Vec<Attribute>,
}

impl KeptControl {
  fn of(msg: &TaggedPacket) -> Option<Self> {
    matches!(&msg.message.packet, Packet::Rtcp(packets) if packets.is_empty())
      .then(|| Self {
        now: msg.now,
        transport: msg.transport,
        attributes: msg.message.attributes.clone(),
      })
  }

  fn message(&self) -> TaggedPacket {
    let mut message = AttributedPacket::new(Packet::Rtcp(vec![]));
    message.attributes = self.attributes.clone();
    TaggedPacket {
      now: self.now,
      transport: self.transport,
      message,
    }
  }
}

fn duplicate(msg: &TaggedPacket) -> TaggedPacket {
  TaggedPacket {
    now: msg.now,
    transport: msg.transport,
    message: msg.message.clone(),
  }
}

fn rtcp_sender_ssrc(packet: &dyn rtcp::Packet) -> Option<u32> {
  let any = packet.as_any();
  any
    .downcast_ref::<rtcp::receiver_report::ReceiverReport>()
    .map(|rr| rr.ssrc)
    .or_else(|| {
      any
        .downcast_ref::<rtcp::sender_report::SenderReport>()
        .map(|sr| sr.ssrc)
    })
}

/// Optional audio RED settings attached by `RTCPeerConnectionBuilder::build`.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct DefaultRedAudioConfig {
  /// Whether RED is enabled for outgoing audio.
  pub audio_redundancy: AudioRedundancy,
  /// Number of redundant generations.
  pub depth: usize,
  /// Whether redundancy activates only on loss.
  pub on_loss: bool,
}

/// Shared, immutable options for building a [`DefaultMediaChain`] lazily on first media
/// activity. Default configurations are cached once behind an [`Arc`] and shared across all
/// peer connections.
#[doc(hidden)]
pub struct DefaultMediaChainOptions {
  /// Template builder for per-session RTCP sessions (when no custom RNG is attached).
  pub rtcp_session: RtcpSessionBuilder,
  /// Congestion controller initial/min/max bitrates.
  pub cc_start: f64,
  /// Congestion controller min bitrate.
  pub cc_min: f64,
  /// Congestion controller max bitrate.
  pub cc_max: f64,
  /// Initial target bitrate matching the seeded GCC estimator.
  pub initial_target: f64,
  /// GCC threshold time base.
  pub gcc_threshold_time_base: ThresholdTimeBase,
  /// GCC one decrease per RTT flag.
  pub gcc_one_decrease_per_round_trip: bool,
  /// GCC received rate bound mode.
  pub gcc_received_rate_bound: ReceivedRateBound,
  /// GCC loss-based estimator mode.
  pub gcc_loss_based_estimator: LossBasedEstimator,
  /// GCC delay-gradient estimator mode (Kalman vs Trendline).
  pub gcc_delay_estimator: DelayEstimator,
  /// GCC ECN-CE reaction mode (ClassicLoss vs L4sPrague).
  pub gcc_ecn_reaction: EcnReaction,
  /// Congestion controller options.
  pub cc_unnegotiated_tmmbr: bool,
  /// Whether bandwidth probing is enabled.
  pub cc_bandwidth_probing: bool,
  /// After-drop probe behavior.
  pub cc_probe_after_drop: AfterDropProbe,
  /// Recovery probing flag.
  pub cc_recovery_probing: bool,
  /// Whether send rate is reported to RTCP session.
  pub cc_send_rate_told_to_rtcp: bool,
  /// RFC 7164 leap-second window flag.
  pub rfc8888_leap_second_window: bool,
  /// Optional wall clock anchor.
  pub wall_clock: Option<SystemInstant>,
  /// Whether TWCC sender is present.
  pub has_twcc_sender: bool,
  /// Whether circuit breaker is present.
  pub has_circuit_breaker: bool,
  /// Circuit breaker packet size mode.
  pub cb_packet_size: CircuitBreakerPacketSize,
  /// Circuit breaker automatic restart flag.
  pub cb_automatic_restart: bool,
  /// Pacer immediate release flag.
  pub pacer_immediate_release: bool,
  /// Pacer queue overflow behavior.
  pub pacer_queue_overflow: PacerQueueOverflow,
  /// Pacer backlog behavior.
  pub pacer_backlog: PacerBacklog,
  /// Pacer audio-in-share flag.
  pub pacer_audio_in_share: bool,
  /// Whether TWCC receiver is present.
  pub has_twcc_receiver: bool,
  /// TWCC receiver rereport flag.
  pub twcc_rereport_received: bool,
  /// Whether RFC 8888 recorder is present.
  pub has_rfc8888: bool,
  /// Feedback cadence.
  pub feedback_cadence: CongestionFeedbackCadence,
  /// Feedback bandwidth share.
  pub feedback_share: f64,
  /// Feedback max adaptive interval.
  pub feedback_max_interval: Duration,
  /// Feedback stability stretch flag.
  pub feedback_stretch: bool,
  /// Whether NTP timestamp extension interceptor is enabled.
  pub has_ntp_timestamp: bool,
  /// NACK responder rate limit.
  pub nack_rate_limit: RetransmissionRateLimit,
  /// NACK responder max repair age.
  pub nack_max_repair_age: Option<Duration>,
  /// NACK responder repair backlog bound.
  pub nack_repair_backlog_bound: Option<Duration>,
  /// NACK responder probe padding flag.
  pub nack_probe_padding: bool,
  /// NACK generator max NACKs per packet.
  pub nack_max_nacks_per_packet: u16,
  /// NACK generator interval.
  pub nack_interval: Duration,
  /// NACK generator initial RTT.
  pub nack_initial_rtt: Duration,
  /// Minimum interval for key-frame requests.
  pub key_frame_request_min_interval: Duration,
}

/// Optional weak external handles attached when the caller requested
/// `DefaultInterceptorHandles`. Using weak references allows discarded handles to be freed
/// immediately while still wiring into live caller handles on first media activity.
#[doc(hidden)]
pub struct DefaultChainHandles {
  /// Weak handle to session 0's congestion controller.
  pub session0_cc_handle: WeakCongestionControlHandle,
  /// Weak handle to session 0's circuit breaker.
  pub session0_cb_handle: WeakCircuitBreakerHandle,
  /// Callback registering a newly created non-zero session's congestion control handle.
  pub on_session_cc: Box<dyn Fn(usize, CongestionControlHandle) + Send + Sync>,
  /// Callback returning the circuit breaker handle for a session if `TransportHandles` is live.
  pub breaker_for_session:
    Box<dyn Fn(usize) -> Option<CircuitBreakerHandle> + Send + Sync>,
}

/// Configuration for building a [`DefaultMediaChain`] lazily on first media activity.
#[doc(hidden)]
pub struct DefaultMediaChainConfig {
  /// Shared immutable media-chain options.
  pub options: Arc<DefaultMediaChainOptions>,
  /// Override RTCP session builder when a custom RNG is attached.
  pub rtcp_session_override: Option<Box<RtcpSessionBuilder>>,
  /// External handle wiring when the caller requested handles.
  pub handles: Option<Box<DefaultChainHandles>>,
  /// Audio RED settings (installed by `RTCPeerConnectionBuilder`).
  pub red_audio: Option<DefaultRedAudioConfig>,
}

struct SessionFactory {
  rtcp_factory: Box<dyn FnMut() -> RtcpSessionInterceptor + Send + Sync>,
  options: Arc<DefaultMediaChainOptions>,
  handles: Option<Box<DefaultChainHandles>>,
}

impl SessionFactory {
  fn build(&mut self, session: usize) -> MediaSession {
    let opt = &self.options;
    let mut rtcp_session = (self.rtcp_factory)();
    rtcp_session.enable_raw_wire_output();
    let cb_handle = self
      .handles
      .as_ref()
      .and_then(|h| {
        (h.breaker_for_session)(session).or_else(|| {
          if session == 0 {
            h.session0_cb_handle.upgrade()
          } else {
            None
          }
        })
      })
      .unwrap_or_default();
    let estimator = Gcc::new(opt.cc_start, opt.cc_min, opt.cc_max)
      .with_threshold_time_base(opt.gcc_threshold_time_base)
      .with_one_decrease_per_round_trip(opt.gcc_one_decrease_per_round_trip)
      .with_received_rate_bound(opt.gcc_received_rate_bound)
      .with_loss_based_estimator(opt.gcc_loss_based_estimator)
      .with_delay_estimator(opt.gcc_delay_estimator)
      .with_ecn_reaction(opt.gcc_ecn_reaction);
    let cc_builder = CongestionControlBuilder::new(estimator)
      .with_circuit_breaker(cb_handle.clone())
      .with_unnegotiated_tmmbr(opt.cc_unnegotiated_tmmbr)
      .with_bandwidth_probing(opt.cc_bandwidth_probing)
      .with_after_drop_probe(opt.cc_probe_after_drop)
      .with_recovery_probing(opt.cc_recovery_probing)
      .with_send_rate_told_to_rtcp(opt.cc_send_rate_told_to_rtcp)
      .with_leap_second_window(opt.rfc8888_leap_second_window);
    let cc_builder = match opt.wall_clock {
      Some(anchor) => cc_builder.with_wall_clock(anchor),
      None => cc_builder,
    };
    let cc = if session == 0 {
      if let Some(existing) = self
        .handles
        .as_ref()
        .and_then(|h| h.session0_cc_handle.upgrade())
      {
        cc_builder.build_with_existing_handle(&existing)
      } else {
        cc_builder.build_with_handle().0
      }
    } else {
      let (controller, handle) = cc_builder.build_with_handle();
      if let Some(h) = &self.handles {
        (h.on_session_cc)(session, handle);
      }
      controller
    };
    let twcc_sender = opt
      .has_twcc_sender
      .then(|| TwccSenderBuilder::new().build());
    let remote_bitrate_limit =
      RemoteBitrateLimitInterceptor::new(opt.initial_target);
    let circuit_breaker = opt.has_circuit_breaker.then(|| {
      CircuitBreakerBuilder::new()
        .with_packet_size(opt.cb_packet_size)
        .with_automatic_restart(opt.cb_automatic_restart)
        .build_with_handle(&cb_handle)
    });
    let pacer = PacerBuilder::new()
      .with_target_bitrate(opt.initial_target)
      .with_immediate_release(opt.pacer_immediate_release)
      .with_queue_overflow(opt.pacer_queue_overflow)
      .with_backlog(opt.pacer_backlog)
      .with_audio_in_share(opt.pacer_audio_in_share)
      .build();
    let twcc_receiver = opt.has_twcc_receiver.then(|| {
      TwccReceiverBuilder::new()
        .with_rereport_received(opt.twcc_rereport_received)
        .with_cadence(opt.feedback_cadence)
        .with_feedback_share(opt.feedback_share)
        .with_max_adaptive_interval(opt.feedback_max_interval)
        .with_stability_stretch(opt.feedback_stretch)
        .build()
    });
    let rfc8888 = opt.has_rfc8888.then(|| {
      let builder = Rfc8888Builder::new()
        .with_cadence(opt.feedback_cadence)
        .with_feedback_share(opt.feedback_share)
        .with_max_adaptive_interval(opt.feedback_max_interval)
        .with_leap_second_window(opt.rfc8888_leap_second_window)
        .with_stability_stretch(opt.feedback_stretch);
      match opt.wall_clock {
        Some(anchor) => builder.with_wall_clock(anchor),
        None => builder,
      }
      .build()
    });
    MediaSession {
      rtcp_session,
      cc,
      twcc_sender,
      remote_bitrate_limit,
      circuit_breaker,
      pacer,
      twcc_receiver,
      rfc8888,
    }
  }
}

/// All 8 per-transport interceptor stages for one RTP session, stored inline.
struct MediaSession {
  rtcp_session: RtcpSessionInterceptor,
  cc: CongestionControlInterceptor<Gcc>,
  twcc_sender: Option<TwccSenderInterceptor>,
  remote_bitrate_limit: RemoteBitrateLimitInterceptor,
  circuit_breaker: Option<CircuitBreakerInterceptor>,
  pacer: PacerInterceptor,
  twcc_receiver: Option<TwccReceiverInterceptor>,
  rfc8888: Option<Rfc8888Interceptor>,
}

impl MediaSession {
  fn bind_local_stream(&mut self, info: &StreamInfo) {
    self.rtcp_session.bind_local_stream(info);
    self.cc.bind_local_stream(info);
    if let Some(s) = &mut self.twcc_sender {
      s.bind_local_stream(info);
    }
    self.remote_bitrate_limit.bind_local_stream(info);
    if let Some(s) = &mut self.circuit_breaker {
      s.bind_local_stream(info);
    }
    self.pacer.bind_local_stream(info);
    if let Some(s) = &mut self.twcc_receiver {
      s.bind_local_stream(info);
    }
    if let Some(s) = &mut self.rfc8888 {
      s.bind_local_stream(info);
    }
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    self.rtcp_session.unbind_local_stream(info);
    self.cc.unbind_local_stream(info);
    if let Some(s) = &mut self.twcc_sender {
      s.unbind_local_stream(info);
    }
    self.remote_bitrate_limit.unbind_local_stream(info);
    if let Some(s) = &mut self.circuit_breaker {
      s.unbind_local_stream(info);
    }
    self.pacer.unbind_local_stream(info);
    if let Some(s) = &mut self.twcc_receiver {
      s.unbind_local_stream(info);
    }
    if let Some(s) = &mut self.rfc8888 {
      s.unbind_local_stream(info);
    }
  }

  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    self.rtcp_session.move_local_stream_out(info);
    self.cc.move_local_stream_out(info);
    if let Some(s) = &mut self.twcc_sender {
      s.move_local_stream_out(info);
    }
    self.remote_bitrate_limit.move_local_stream_out(info);
    if let Some(s) = &mut self.circuit_breaker {
      s.move_local_stream_out(info);
    }
    self.pacer.move_local_stream_out(info);
    if let Some(s) = &mut self.twcc_receiver {
      s.move_local_stream_out(info);
    }
    if let Some(s) = &mut self.rfc8888 {
      s.move_local_stream_out(info);
    }
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    self.rtcp_session.bind_remote_stream(info);
    self.cc.bind_remote_stream(info);
    if let Some(s) = &mut self.twcc_sender {
      s.bind_remote_stream(info);
    }
    self.remote_bitrate_limit.bind_remote_stream(info);
    if let Some(s) = &mut self.circuit_breaker {
      s.bind_remote_stream(info);
    }
    self.pacer.bind_remote_stream(info);
    if let Some(s) = &mut self.twcc_receiver {
      s.bind_remote_stream(info);
    }
    if let Some(s) = &mut self.rfc8888 {
      s.bind_remote_stream(info);
    }
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    self.rtcp_session.unbind_remote_stream(info);
    self.cc.unbind_remote_stream(info);
    if let Some(s) = &mut self.twcc_sender {
      s.unbind_remote_stream(info);
    }
    self.remote_bitrate_limit.unbind_remote_stream(info);
    if let Some(s) = &mut self.circuit_breaker {
      s.unbind_remote_stream(info);
    }
    self.pacer.unbind_remote_stream(info);
    if let Some(s) = &mut self.twcc_receiver {
      s.unbind_remote_stream(info);
    }
    if let Some(s) = &mut self.rfc8888 {
      s.unbind_remote_stream(info);
    }
  }

  fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
    if self.rtcp_session.poll_timeout().is_some_and(|t| t <= now) {
      self.rtcp_session.handle_timeout(now)?;
    }
    if self.cc.needs_timeout(now) {
      self.cc.handle_timeout(now)?;
      while let Some(pkt) = self.cc.poll_write() {
        self.rtcp_session.handle_write(pkt)?;
      }
    }
    if let Some(s) = &mut self.circuit_breaker
      && s.needs_timeout(now)
    {
      s.handle_timeout(now)?;
    }
    if self.pacer.needs_timeout() {
      self.pacer.handle_timeout(now)?;
    }
    if let Some(s) = &mut self.twcc_receiver
      && s.poll_timeout().is_some_and(|t| t <= now)
    {
      if self.rtcp_session.can_send_raw_congestion_feedback() {
        let rtcp_session = &mut self.rtcp_session;
        s.on_timeout_raw(now, |wire| {
          rtcp_session.send_raw_congestion_feedback(now, wire);
        });
      } else {
        s.handle_timeout(now)?;
        while let Some(pkt) = s.poll_write() {
          self.rtcp_session.handle_write(pkt)?;
        }
      }
    }
    if let Some(s) = &mut self.rfc8888
      && s.poll_timeout().is_some_and(|t| t <= now)
    {
      if self.rtcp_session.can_send_raw_congestion_feedback() {
        let rtcp_session = &mut self.rtcp_session;
        s.on_timeout_raw(now, |wire| {
          rtcp_session.send_raw_congestion_feedback(now, wire);
        });
      } else {
        s.handle_timeout(now)?;
        while let Some(pkt) = s.poll_write() {
          self.rtcp_session.handle_write(pkt)?;
        }
      }
    }
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    let mut min: Option<Instant> = None;
    let mut take = |t: Option<Instant>| {
      if let Some(t) = t {
        min = Some(min.map_or(t, |cur| cur.min(t)));
      }
    };
    take(self.rtcp_session.poll_timeout());
    take(self.cc.poll_timeout());
    if let Some(s) = &mut self.twcc_sender {
      take(s.poll_timeout());
    }
    take(self.remote_bitrate_limit.poll_timeout());
    if let Some(s) = &mut self.circuit_breaker {
      take(s.poll_timeout());
    }
    take(self.pacer.poll_timeout());
    if let Some(s) = &mut self.twcc_receiver {
      take(s.poll_timeout());
    }
    if let Some(s) = &mut self.rfc8888 {
      take(s.poll_timeout());
    }
    min
  }

  fn close(&mut self) -> Result<(), Error> {
    self.rtcp_session.close()?;
    self.cc.close()?;
    if let Some(s) = &mut self.twcc_sender {
      s.close()?;
    }
    self.remote_bitrate_limit.close()?;
    if let Some(s) = &mut self.circuit_breaker {
      s.close()?;
    }
    self.pacer.close()?;
    if let Some(s) = &mut self.twcc_receiver {
      s.close()?;
    }
    if let Some(s) = &mut self.rfc8888 {
      s.close()?;
    }
    Ok(())
  }

  fn read_quiescent(&self) -> bool {
    self.rtcp_session.read_quiescent()
      && self.cc.read_quiescent()
      && self
        .twcc_sender
        .as_ref()
        .is_none_or(Interceptor::read_quiescent)
      && self.remote_bitrate_limit.read_quiescent()
      && self
        .circuit_breaker
        .as_ref()
        .is_none_or(Interceptor::read_quiescent)
      && self.pacer.read_quiescent()
      && self
        .twcc_receiver
        .as_ref()
        .is_none_or(Interceptor::read_quiescent)
      && self
        .rfc8888
        .as_ref()
        .is_none_or(Interceptor::read_quiescent)
  }

  fn write_quiescent(&self) -> bool {
    self.rtcp_session.write_quiescent()
      && self.cc.write_quiescent()
      && self
        .twcc_sender
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self.remote_bitrate_limit.write_quiescent()
      && self
        .circuit_breaker
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self.pacer.write_quiescent()
      && self
        .twcc_receiver
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self
        .rfc8888
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
  }

  fn replay_control(&mut self, control: &KeptControl) {
    let make = || {
      let mut copy = control.message();
      copy.message.add(Attribute::Custom(Arc::new(BroadcastCopy)));
      copy
    };
    if let Some(s) = &mut self.rfc8888 {
      let _ = s.handle_write(make());
    }
    if let Some(s) = &mut self.twcc_receiver {
      let _ = s.handle_write(make());
    }
    let _ = self.pacer.handle_write(make());
    if let Some(s) = &mut self.circuit_breaker {
      let _ = s.handle_write(make());
    }
    let _ = self.remote_bitrate_limit.handle_write(make());
    if let Some(s) = &mut self.twcc_sender {
      let _ = s.handle_write(make());
    }
    let _ = self.cc.handle_write(make());
    let _ = self.rtcp_session.handle_write(make());
  }
}

/// Concrete 18-stage default interceptor chain.
pub(crate) struct DefaultMediaChain {
  session0: Option<Box<MediaSession>>,
  extra_sessions: BTreeMap<usize, Box<MediaSession>>,
  ssrc_sessions: BTreeMap<u32, usize>,
  streams: BTreeMap<(bool, u32), (StreamInfo, usize)>,
  controls: VecDeque<KeptControl>,
  tags: BTreeMap<usize, Attribute>,
  session_factory: SessionFactory,

  // Connection-wide concrete stages (wire-to-application order):
  ntp_timestamp: Option<NtpTimestampInterceptor>, // Stage 2 (1_850)
  abs_send_time: AbsSendTimeInterceptor,          // Stage 3 (1_900)
  nack_responder: NackResponderInterceptor,       // Stage 8 (4_000)
  remb_generator: RembGeneratorInterceptor,       // Stage 11 (9_500)
  xr_report: XrReportInterceptor,                 // Stage 12 (10_100)
  red_audio: Option<RedAudioInterceptor>,         // Stage 13 (10_450)
  nack_generator: NackGeneratorInterceptor,       // Stage 14 (10_600)
  key_frame_requests: KeyFrameRequestInterceptor, // Stage 15 (14_000)
  tstn_responder: TstnResponderInterceptor,       // Stage 16 (14_100)
  noop: NoopInterceptor,                          // Stage 17 (terminus)

  // Output queues: single-slot fast path + spill deque.
  read_out: Option<TaggedPacket>,
  read_spill: VecDeque<TaggedPacket>,
  write_out: Option<TaggedPacket>,
  write_spill: VecDeque<TaggedPacket>,
  /// Reusable belt for slow-path walks (RTCP, controls, multi-session).
  belt: VecDeque<TaggedPacket>,
  /// Reusable per-stage output buffer for slow-path walks.
  stage_out: VecDeque<TaggedPacket>,
  /// Earliest instant a packet generated during a read pass has been waiting in write output.
  read_made_due: Option<Instant>,
  /// Whether any internal stage may have unread packets requiring a read drain walk.
  read_dirty: bool,
  /// Whether any internal stage may have unwritten packets requiring a write drain walk.
  write_dirty: bool,
}

impl DefaultMediaChain {
  fn from_config(config: DefaultMediaChainConfig) -> Self {
    let opt = &config.options;
    let rtcp_builder = match config.rtcp_session_override {
      Some(custom) => *custom,
      None => opt.rtcp_session.clone_template(),
    };
    let rtcp_factory = rtcp_builder
      .with_joins_on_start(true)
      .with_first_report_at_join(true)
      .into_factory();
    let ntp_timestamp = opt.has_ntp_timestamp.then(|| {
      let builder = NtpTimestampBuilder::new();
      match opt.wall_clock {
        Some(anchor) => builder.with_wall_clock(anchor),
        None => builder,
      }
      .build()
    });
    let abs_send_time = AbsSendTimeInterceptor::new();
    let nack_responder = NackResponderBuilder::new()
      .with_rate_limit(opt.nack_rate_limit)
      .with_max_repair_age(opt.nack_max_repair_age)
      .with_repair_backlog_bound(opt.nack_repair_backlog_bound)
      .with_probe_padding(opt.nack_probe_padding)
      .build();
    let remb_generator = RembGeneratorBuilder::new().build();
    let xr_report = XrReportBuilder::new().build();
    let red_audio = config.red_audio.map(|cfg| {
      RedAudioBuilder::new()
        .with_audio_redundancy(cfg.audio_redundancy)
        .with_redundancy(cfg.depth)
        .with_redundancy_on_loss(cfg.on_loss)
        .build()
    });
    let nack_generator = NackGeneratorBuilder::new()
      .with_max_nacks_per_packet(opt.nack_max_nacks_per_packet)
      .with_interval(opt.nack_interval)
      .with_round_trip_time(opt.nack_initial_rtt)
      .build();
    let key_frame_requests = KeyFrameRequestInterceptor::new()
      .with_min_interval(opt.key_frame_request_min_interval);
    let tstn_responder = TstnResponderBuilder::new().build();
    let session_factory = SessionFactory {
      rtcp_factory,
      options: config.options,
      handles: config.handles,
    };
    Self {
      session0: None,
      extra_sessions: BTreeMap::new(),
      ssrc_sessions: BTreeMap::new(),
      streams: BTreeMap::new(),
      controls: VecDeque::new(),
      tags: BTreeMap::new(),
      session_factory,
      ntp_timestamp,
      abs_send_time,
      nack_responder,
      remb_generator,
      xr_report,
      red_audio,
      nack_generator,
      key_frame_requests,
      tstn_responder,
      noop: NoopInterceptor::new(),
      read_out: None,
      read_spill: VecDeque::new(),
      write_out: None,
      write_spill: VecDeque::new(),
      belt: VecDeque::new(),
      stage_out: VecDeque::new(),
      read_made_due: None,
      read_dirty: false,
      write_dirty: false,
    }
  }

  #[inline]
  fn push_read_out(&mut self, pkt: TaggedPacket) {
    if self.read_out.is_none() && self.read_spill.is_empty() {
      self.read_out = Some(pkt);
    } else {
      self.read_spill.push_back(pkt);
    }
  }

  #[inline]
  fn push_write_out(&mut self, pkt: TaggedPacket) {
    if self.write_out.is_none() && self.write_spill.is_empty() {
      self.write_out = Some(pkt);
    } else {
      self.write_spill.push_back(pkt);
    }
  }

  fn unload_read(&mut self) {
    while let Some(pkt) = self.belt.pop_front() {
      self.push_read_out(pkt);
    }
  }

  fn unload_write(&mut self) {
    while let Some(pkt) = self.belt.pop_front() {
      self.push_write_out(pkt);
    }
  }

  fn session_count(&self) -> usize {
    usize::from(self.session0.is_some()) + self.extra_sessions.len()
  }

  fn home(&self) -> usize {
    if self.session0.is_some() {
      0
    } else {
      self.extra_sessions.keys().next().copied().unwrap_or(0)
    }
  }

  fn has_session(&self, session: usize) -> bool {
    if session == 0 {
      self.session0.is_some()
    } else {
      self.extra_sessions.contains_key(&session)
    }
  }

  fn get_session_mut(&mut self, session: usize) -> Option<&mut MediaSession> {
    if session == 0 {
      self.session0.as_deref_mut()
    } else {
      self.extra_sessions.get_mut(&session).map(Box::as_mut)
    }
  }

  fn ensure_session(&mut self, session: usize) -> &mut MediaSession {
    if !self.has_session(session) {
      let mut instance = self.session_factory.build(session);
      for control in &self.controls {
        instance.replay_control(control);
      }
      if session == 0 {
        self.session0 = Some(Box::new(instance));
      } else {
        self.extra_sessions.insert(session, Box::new(instance));
      }
      self.read_dirty = true;
      self.write_dirty = true;
    }
    self
      .get_session_mut(session)
      .expect("session was just created")
  }

  fn session_of_info(&self, info: &StreamInfo) -> usize {
    std::iter::once(info.ssrc)
      .chain(info.ssrc_rtx)
      .chain(info.ssrc_fec)
      .find_map(|ssrc| self.ssrc_sessions.get(&ssrc).copied())
      .unwrap_or_else(|| self.home())
  }

  fn stream_session(&self, ssrc: u32) -> Option<usize> {
    self.streams.values().find_map(|(info, session)| {
      std::iter::once(info.ssrc)
        .chain(info.ssrc_rtx)
        .chain(info.ssrc_fec)
        .any(|s| s == ssrc)
        .then_some(*session)
    })
  }

  fn session_of_packet(&self, packet: &Packet) -> Option<usize> {
    match packet {
      Packet::Rtp(rtp) => Some(
        self
          .ssrc_sessions
          .get(&rtp.header.ssrc)
          .copied()
          .or_else(|| self.stream_session(rtp.header.ssrc))
          .unwrap_or_else(|| self.home()),
      ),
      Packet::Rtcp(packets) if packets.is_empty() => None,
      Packet::Rtcp(packets) => Some(
        packets
          .iter()
          .flat_map(|packet| packet.destination_ssrc())
          .chain(
            packets
              .iter()
              .filter_map(|packet| rtcp_sender_ssrc(packet.as_ref())),
          )
          .find_map(|ssrc| {
            self
              .ssrc_sessions
              .get(&ssrc)
              .copied()
              .or_else(|| self.stream_session(ssrc))
          })
          .unwrap_or_else(|| self.home()),
      ),
    }
  }

  fn drop_session_if_empty(&mut self, session: usize) {
    if self.session_count() > 1
      && !self.streams.values().any(|(_, s)| *s == session)
    {
      let removed = if session == 0 {
        self.session0.take()
      } else {
        self.extra_sessions.remove(&session)
      };
      if let Some(mut sess) = removed {
        // Drain any final outputs (e.g. RTCP BYE) from the retiring session.
        let mut drain_read = |pkt: TaggedPacket| {
          let mut tmp = VecDeque::new();
          Self::emit_per_session(session, pkt, &mut tmp, &mut self.tags);
          for p in tmp {
            self.push_read_out(p);
          }
        };
        while let Some(p) = sess.rtcp_session.poll_read() {
          drain_read(p);
        }
        while let Some(p) = sess.cc.poll_read() {
          drain_read(p);
        }
        if let Some(s) = &mut sess.twcc_sender {
          while let Some(p) = s.poll_read() {
            drain_read(p);
          }
        }
        while let Some(p) = sess.remote_bitrate_limit.poll_read() {
          drain_read(p);
        }
        if let Some(s) = &mut sess.circuit_breaker {
          while let Some(p) = s.poll_read() {
            drain_read(p);
          }
        }
        while let Some(p) = sess.pacer.poll_read() {
          drain_read(p);
        }
        if let Some(s) = &mut sess.twcc_receiver {
          while let Some(p) = s.poll_read() {
            drain_read(p);
          }
        }
        if let Some(s) = &mut sess.rfc8888 {
          while let Some(p) = s.poll_read() {
            drain_read(p);
          }
        }
        let mut drain_write = |pkt: TaggedPacket| {
          let mut tmp = VecDeque::new();
          Self::emit_per_session(session, pkt, &mut tmp, &mut self.tags);
          for p in tmp {
            self.push_write_out(p);
          }
        };
        while let Some(p) = sess.rtcp_session.poll_write() {
          drain_write(p);
        }
        while let Some(p) = sess.cc.poll_write() {
          drain_write(p);
        }
        if let Some(s) = &mut sess.twcc_sender {
          while let Some(p) = s.poll_write() {
            drain_write(p);
          }
        }
        while let Some(p) = sess.remote_bitrate_limit.poll_write() {
          drain_write(p);
        }
        if let Some(s) = &mut sess.circuit_breaker {
          while let Some(p) = s.poll_write() {
            drain_write(p);
          }
        }
        while let Some(p) = sess.pacer.poll_write() {
          drain_write(p);
        }
        if let Some(s) = &mut sess.twcc_receiver {
          while let Some(p) = s.poll_write() {
            drain_write(p);
          }
        }
        if let Some(s) = &mut sess.rfc8888 {
          while let Some(p) = s.poll_write() {
            drain_write(p);
          }
        }
      }
    }
  }

  fn reassign(&mut self, session: usize, ssrcs: &[u32]) {
    self.read_dirty = true;
    self.write_dirty = true;
    for &ssrc in ssrcs {
      self.ssrc_sessions.insert(ssrc, session);
    }
    let moving: Vec<(bool, u32)> = self
      .streams
      .iter()
      .filter(|(_, (info, bound))| {
        *bound != session
          && std::iter::once(info.ssrc)
            .chain(info.ssrc_rtx)
            .chain(info.ssrc_fec)
            .any(|ssrc| ssrcs.contains(&ssrc))
      })
      .map(|(key, _)| *key)
      .collect();
    for (local, ssrc) in moving {
      if let Some((info, from)) = self.streams.get(&(local, ssrc)).cloned() {
        let target = self.ensure_session(session);
        if local {
          target.bind_local_stream(&info);
        } else {
          target.bind_remote_stream(&info);
        }
        self.streams.insert((local, ssrc), (info.clone(), session));
        if let Some(old) = self.get_session_mut(from) {
          if local {
            old.move_local_stream_out(&info);
          } else {
            old.unbind_remote_stream(&info);
          }
        }
        self.drop_session_if_empty(from);
      }
    }
  }

  fn emit_per_session(
    session: usize,
    mut packet: TaggedPacket,
    out: &mut VecDeque<TaggedPacket>,
    tags: &mut BTreeMap<usize, Attribute>,
  ) {
    let mut mark = None;
    let mut tagged = false;
    for (index, attribute) in packet.message.attributes.iter().enumerate() {
      if let Attribute::Custom(value) = attribute {
        let any: &dyn Any = value.as_ref();
        let kind = any.type_id();
        if kind == TypeId::of::<BroadcastCopy>() {
          mark = Some((index, true));
          break;
        } else if kind == TypeId::of::<Passthrough>() {
          mark = Some((index, false));
          break;
        } else if kind == TypeId::of::<RtpSession>() {
          tagged = true;
        }
      }
    }
    let Some((mark, copy)) = mark else {
      if !tagged {
        packet.message.attributes.push(
          tags
            .entry(session)
            .or_insert_with(|| RtpSession(session).attribute())
            .clone(),
        );
      }
      out.push_back(packet);
      return;
    };
    if packet.message.attributes.len() > mark + 1 {
      let added = packet.message.attributes.split_off(mark + 1);
      let mut carrier = AttributedPacket::new(Packet::Rtcp(vec![]));
      for attribute in added {
        carrier.add(attribute);
      }
      carrier.add(RtpSession(session).attribute());
      out.push_back(TaggedPacket {
        now: packet.now,
        transport: packet.transport,
        message: carrier,
      });
    }
    if copy {
      return;
    }
    packet.message.attributes.truncate(mark);
    out.push_back(packet);
  }

  /// Runs one connection-wide stage on `self.belt`.
  fn step_global<I: Interceptor>(
    stage: &mut I,
    belt: &mut VecDeque<TaggedPacket>,
    write: bool,
  ) -> bool {
    let mut moved = false;
    while let Some(next) = belt.pop_front() {
      let res = if write {
        stage.handle_write(next)
      } else {
        stage.handle_read(next)
      };
      if let Err(err) = res {
        log::warn!("interceptor handle failed: {err}");
      }
    }
    loop {
      let polled = if write {
        stage.poll_write()
      } else {
        stage.poll_read()
      };
      match polled {
        Some(next) => {
          moved = true;
          belt.push_back(next);
        }
        None => break,
      }
    }
    moved
  }

  /// Runs one per-session stage across active sessions on `self.belt`.
  fn step_per_session<I: Interceptor>(
    &mut self,
    get: fn(&mut MediaSession) -> Option<&mut I>,
    write: bool,
  ) -> bool {
    let mut moved = false;
    let single_session = self.extra_sessions.is_empty();
    while let Some(msg) = self.belt.pop_front() {
      if single_session
        && !matches!(&msg.message.packet, Packet::Rtcp(packets) if packets.is_empty())
      {
        let sess = self.ensure_session(0);
        if let Some(stage) = get(sess) {
          let res = if write {
            stage.handle_write(msg)
          } else {
            stage.handle_read(msg)
          };
          if let Err(err) = res {
            log::warn!("interceptor handle failed: {err}");
          }
        } else {
          self.stage_out.push_back(msg);
          moved = true;
        }
        continue;
      }
      let mut tag = None;
      let mut assignment = None;
      for attribute in &msg.message.attributes {
        if let Attribute::Custom(value) = attribute {
          let any: &dyn Any = value.as_ref();
          let kind = any.type_id();
          if kind == TypeId::of::<RtpSession>() {
            if tag.is_none() {
              tag = any.downcast_ref::<RtpSession>().map(|s| s.0);
            }
          } else if kind == TypeId::of::<RtpSessionAssignment>()
            && assignment.is_none()
          {
            assignment = any.downcast_ref::<RtpSessionAssignment>();
          }
        }
      }
      if let Some(assignment) = assignment {
        let assignment = assignment.clone();
        self.reassign(assignment.session, &assignment.ssrcs);
        self.stage_out.push_back(msg);
        moved = true;
        continue;
      }
      let session = tag.or_else(|| self.session_of_packet(&msg.message.packet));
      match session {
        Some(s) => {
          if !write
            && tag.is_some()
            && let Packet::Rtp(rtp) = &msg.message.packet
            && self.ssrc_sessions.get(&rtp.header.ssrc) != Some(&s)
          {
            let ssrc = rtp.header.ssrc;
            self.reassign(s, &[ssrc]);
          }
          if !write
            && tag.is_some()
            && let Packet::Rtcp(packets) = &msg.message.packet
          {
            for ssrc in
              packets.iter().filter_map(|p| rtcp_sender_ssrc(p.as_ref()))
            {
              if !self.ssrc_sessions.contains_key(&ssrc)
                && self.ssrc_sessions.len() < MAX_LEARNED_SSRCS
              {
                self.ssrc_sessions.insert(ssrc, s);
              }
            }
          }
          let sess = self.ensure_session(s);
          if let Some(stage) = get(sess) {
            let res = if write {
              stage.handle_write(msg)
            } else {
              stage.handle_read(msg)
            };
            if let Err(err) = res {
              log::warn!("interceptor handle failed: {err}");
            }
          } else {
            self.stage_out.push_back(msg);
            moved = true;
          }
        }
        None => {
          if self.session_count() == 0 {
            self.stage_out.push_back(msg);
            moved = true;
          } else {
            let home = self.home();
            let mut session_ids: Vec<usize> =
              Vec::with_capacity(self.session_count());
            if self.session0.is_some() {
              session_ids.push(0);
            }
            session_ids.extend(self.extra_sessions.keys().copied());
            let mut present = false;
            for s in session_ids {
              let mut copy = duplicate(&msg);
              copy.message.add(Attribute::Custom(if s == home {
                Arc::new(Passthrough) as Arc<dyn Any + Send + Sync>
              } else {
                Arc::new(BroadcastCopy)
              }));
              if let Some(sess) = self.get_session_mut(s)
                && let Some(stage) = get(sess)
              {
                present = true;
                let res = if write {
                  stage.handle_write(copy)
                } else {
                  stage.handle_read(copy)
                };
                if let Err(err) = res {
                  log::warn!("interceptor handle failed: {err}");
                }
              }
            }
            if !present {
              self.stage_out.push_back(msg);
              moved = true;
            }
          }
        }
      }
    }

    // Drain all active sessions for this stage in session-id order.
    if let Some(sess) = self.session0.as_deref_mut()
      && let Some(stage) = get(sess)
    {
      loop {
        let polled = if write {
          stage.poll_write()
        } else {
          stage.poll_read()
        };
        match polled {
          Some(pkt) => {
            moved = true;
            if single_session
              && !matches!(&pkt.message.packet, Packet::Rtcp(p) if p.is_empty())
            {
              self.stage_out.push_back(pkt);
            } else {
              Self::emit_per_session(
                0,
                pkt,
                &mut self.stage_out,
                &mut self.tags,
              );
            }
          }
          None => break,
        }
      }
    }
    for (&s, sess) in self.extra_sessions.iter_mut() {
      if let Some(stage) = get(sess.as_mut()) {
        loop {
          let polled = if write {
            stage.poll_write()
          } else {
            stage.poll_read()
          };
          match polled {
            Some(pkt) => {
              moved = true;
              Self::emit_per_session(
                s,
                pkt,
                &mut self.stage_out,
                &mut self.tags,
              );
            }
            None => break,
          }
        }
      }
    }

    std::mem::swap(&mut self.belt, &mut self.stage_out);
    self.stage_out.clear();
    moved
  }

  /// Runs a single stage `idx` (`0..18`) in direction `write`.
  fn run_stage(&mut self, idx: usize, write: bool) -> bool {
    match idx {
      0 => self.step_per_session(|s| Some(&mut s.rtcp_session), write),
      1 => self.step_per_session(|s| Some(&mut s.cc), write),
      2 => match &mut self.ntp_timestamp {
        Some(s) => Self::step_global(s, &mut self.belt, write),
        None => !self.belt.is_empty(),
      },
      3 => Self::step_global(&mut self.abs_send_time, &mut self.belt, write),
      4 => self.step_per_session(|s| s.twcc_sender.as_mut(), write),
      5 => self.step_per_session(|s| Some(&mut s.remote_bitrate_limit), write),
      6 => self.step_per_session(|s| s.circuit_breaker.as_mut(), write),
      7 => self.step_per_session(|s| Some(&mut s.pacer), write),
      8 => Self::step_global(&mut self.nack_responder, &mut self.belt, write),
      9 => self.step_per_session(|s| s.twcc_receiver.as_mut(), write),
      10 => self.step_per_session(|s| s.rfc8888.as_mut(), write),
      11 => Self::step_global(&mut self.remb_generator, &mut self.belt, write),
      12 => Self::step_global(&mut self.xr_report, &mut self.belt, write),
      13 => match &mut self.red_audio {
        Some(s) => Self::step_global(s, &mut self.belt, write),
        None => !self.belt.is_empty(),
      },
      14 => Self::step_global(&mut self.nack_generator, &mut self.belt, write),
      15 => {
        Self::step_global(&mut self.key_frame_requests, &mut self.belt, write)
      }
      16 => Self::step_global(&mut self.tstn_responder, &mut self.belt, write),
      17 => Self::step_global(&mut self.noop, &mut self.belt, write),
      _ => unreachable!("invalid stage index"),
    }
  }

  fn walk_read_from(&mut self, start: usize) -> bool {
    let mut moved = false;
    for idx in start..18 {
      moved |= self.run_stage(idx, false);
    }
    self.unload_read();
    moved
  }

  fn walk_write_from(&mut self, start_inclusive: usize) -> bool {
    let mut moved = false;
    for idx in (0..=start_inclusive).rev() {
      moved |= self.run_stage(idx, true);
    }
    self.unload_write();
    moved
  }

  fn all_stages_read_quiescent(&self) -> bool {
    let sessions_ok = self
      .session0
      .as_deref()
      .is_none_or(MediaSession::read_quiescent)
      && self.extra_sessions.values().all(|s| s.read_quiescent());
    sessions_ok
      && self
        .ntp_timestamp
        .as_ref()
        .is_none_or(Interceptor::read_quiescent)
      && self.abs_send_time.read_quiescent()
      && self.nack_responder.read_quiescent()
      && self.remb_generator.read_quiescent()
      && self.xr_report.read_quiescent()
      && self
        .red_audio
        .as_ref()
        .is_none_or(Interceptor::read_quiescent)
      && self.nack_generator.read_quiescent()
      && self.key_frame_requests.read_quiescent()
      && self.tstn_responder.read_quiescent()
      && self.noop.read_quiescent()
  }

  fn all_stages_write_quiescent(&self) -> bool {
    let sessions_ok = self
      .session0
      .as_deref()
      .is_none_or(MediaSession::write_quiescent)
      && self.extra_sessions.values().all(|s| s.write_quiescent());
    sessions_ok
      && self
        .ntp_timestamp
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self.abs_send_time.write_quiescent()
      && self.nack_responder.write_quiescent()
      && self.remb_generator.write_quiescent()
      && self.xr_report.write_quiescent()
      && self
        .red_audio
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self.nack_generator.write_quiescent()
      && self.key_frame_requests.write_quiescent()
      && self.tstn_responder.write_quiescent()
      && self.noop.write_quiescent()
  }

  fn collect_read_writes(&mut self) {
    if self.all_stages_write_quiescent() {
      return;
    }
    // Fast path: when only session 0's `RtcpSession` has pending writes (e.g. pre-serialized
    // `RawRtcp` congestion feedback), leave them in `rtcp_session.write_queue` so
    // `poll_write_raw` can pop them zero-copy without walking 18 stages or unmarshaling.
    if self.extra_sessions.is_empty()
      && self.belt.is_empty()
      && self.stages_above_rtcp_write_quiescent()
    {
      if let Some(s0) = self.session0.as_deref()
        && let Some(made) = s0.rtcp_session.earliest_write_time()
      {
        self.read_made_due =
          Some(self.read_made_due.map_or(made, |due| due.min(made)));
        self.write_dirty = true;
      }
      return;
    }
    let mut moved = false;
    for idx in (0..18).rev() {
      moved |= self.run_stage(idx, true);
    }
    if moved {
      if let Some(made) = self.belt.iter().map(|packet| packet.now).min() {
        self.read_made_due =
          Some(self.read_made_due.map_or(made, |due| due.min(made)));
      }
      self.unload_write();
    }
  }

  fn drain_read(&mut self) {
    if self.belt.is_empty() && self.all_stages_read_quiescent() {
      self.read_dirty = false;
      return;
    }
    if self.walk_read_from(0) {
      self.read_dirty = !self.all_stages_read_quiescent();
      self.write_dirty = true;
      self.collect_read_writes();
    } else {
      self.read_dirty = false;
    }
  }

  fn drain_write(&mut self) {
    // Fast path: when only session 0's `RtcpSession` (stage 0, closest to the wire) has
    // pending outbound packets, drain it directly without walking empty stages 17..1.
    let single_empty_belt =
      self.extra_sessions.is_empty() && self.belt.is_empty();
    let above_pacer_quiescent =
      single_empty_belt && self.stages_above_pacer_write_quiescent();
    if above_pacer_quiescent && self.stages_pacer_to_cc_write_quiescent() {
      if let Some(s0) = self.session0.as_deref_mut() {
        while let Some(pkt) = s0.rtcp_session.poll_write() {
          if self.write_out.is_none() && self.write_spill.is_empty() {
            self.write_out = Some(pkt);
          } else {
            self.write_spill.push_back(pkt);
          }
        }
      }
      self.write_dirty = false;
      return;
    }
    // When only stage 7 (`Pacer`) or wire-ward stages (7..=1) have pending writes, skip
    // walking empty stages 17..=8.
    let start = if above_pacer_quiescent { 7 } else { 17 };
    if self.walk_write_from(start) {
      self.read_dirty = true;
      self.write_dirty = true;
    } else {
      self.write_dirty = false;
    }
  }

  fn stages_pacer_to_cc_write_quiescent(&self) -> bool {
    let s0_ok = self.session0.as_deref().is_none_or(|s| {
      s.cc.write_quiescent()
        && s
          .twcc_sender
          .as_ref()
          .is_none_or(Interceptor::write_quiescent)
        && s.remote_bitrate_limit.write_quiescent()
        && s
          .circuit_breaker
          .as_ref()
          .is_none_or(Interceptor::write_quiescent)
        && s.pacer.write_quiescent()
    });
    s0_ok
      && self
        .ntp_timestamp
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self.abs_send_time.write_quiescent()
  }

  fn stages_above_pacer_write_quiescent(&self) -> bool {
    let s0_above_ok = self.session0.as_deref().is_none_or(|s| {
      s.twcc_receiver
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
        && s.rfc8888.as_ref().is_none_or(Interceptor::write_quiescent)
    });
    s0_above_ok
      && self.nack_responder.write_quiescent()
      && self.remb_generator.write_quiescent()
      && self.xr_report.write_quiescent()
      && self
        .red_audio
        .as_ref()
        .is_none_or(Interceptor::write_quiescent)
      && self.nack_generator.write_quiescent()
      && self.key_frame_requests.write_quiescent()
      && self.tstn_responder.write_quiescent()
      && self.noop.write_quiescent()
  }

  fn stages_above_rtcp_write_quiescent(&self) -> bool {
    self.stages_above_pacer_write_quiescent()
      && self.stages_pacer_to_cc_write_quiescent()
  }

  /// Direct in-place outbound RTP fast path for bundled single-session steady state.
  fn handle_write_rtp_fast(
    &mut self,
    mut msg: TaggedPacket,
  ) -> Result<(), Error> {
    let now = msg.now;
    // Ensure session 0 exists.
    if self.session0.is_none() {
      self.ensure_session(0);
    }
    // If audio RED has active sending streams, run the full walk.
    if self
      .red_audio
      .as_ref()
      .is_some_and(|red| !red.senders_is_empty())
    {
      self.read_dirty = true;
      self.write_dirty = true;
      self.belt.push_back(msg);
      self.walk_write_from(17);
      return Ok(());
    }

    let mut wire_len = match &msg.message.packet {
      Packet::Rtp(rtp) => rtp.marshal_size(),
      _ => unreachable!(),
    };

    // Stage 8 (4_000): NackResponder
    let nack_ok = match &msg.message.packet {
      Packet::Rtp(rtp) => {
        self.nack_responder.on_write_rtp_direct(now, rtp, wire_len)
      }
      _ => unreachable!(),
    };
    if !nack_ok {
      self.read_dirty = true;
      self.write_dirty = true;
      self.belt.push_back(msg);
      self.walk_write_from(8);
      return Ok(());
    }

    // Stage 7 (3_000): Pacer
    let pacer_immediate = match &msg.message.packet {
      Packet::Rtp(rtp) => self
        .session0
        .as_deref_mut()
        .expect("session0 exists")
        .pacer
        .try_write_rtp_immediate(now, rtp, wire_len),
      _ => unreachable!(),
    };
    if !pacer_immediate {
      self.read_dirty = true;
      self.write_dirty = true;
      self.belt.push_back(msg);
      self.walk_write_from(7);
      return Ok(());
    }

    let s0 = self.session0.as_deref_mut().expect("session0 exists");

    // Stage 6 (2_500): CircuitBreaker
    if let Some(cb) = &mut s0.circuit_breaker {
      let pass = match &msg.message.packet {
        Packet::Rtp(rtp) => cb.on_write_rtp_direct(now, rtp, wire_len),
        _ => unreachable!(),
      };
      if !pass {
        return Ok(());
      }
    }

    // Stage 5 (2_250): RemoteBitrateLimit — no-op on plain RTP write.

    // Stage 4 (2_000): TwccSender
    let twcc_seq = if let Some(twcc) = &mut s0.twcc_sender {
      if !twcc.streams_is_empty()
        && let Packet::Rtp(rtp) = &mut msg.message.packet
      {
        Some(twcc.on_write_rtp_direct(now, rtp, &mut wire_len))
      } else {
        Some(None)
      }
    } else {
      None
    };

    // Stage 3 (1_900): AbsSendTime
    if let Packet::Rtp(rtp) = &mut msg.message.packet {
      self
        .abs_send_time
        .on_write_rtp_direct(now, rtp, &mut wire_len);
    }

    // Stage 2 (1_850): NtpTimestamp
    if let Some(ntp) = &mut self.ntp_timestamp
      && let Packet::Rtp(rtp) = &mut msg.message.packet
    {
      ntp.on_write_rtp_direct(now, rtp, &mut wire_len);
    }

    // Stage 1 (1_000): CongestionControl
    let s0 = self.session0.as_deref_mut().expect("session0 exists");
    if let Packet::Rtp(rtp) = &msg.message.packet {
      if s0.cc.on_write_rtp_direct(now, rtp, wire_len, twcc_seq) {
        self.read_dirty = true;
      }
      // Stage 0 (500): RtcpSession
      s0.rtcp_session.on_write_rtp_direct(now, rtp, wire_len);
      if s0.rtcp_session.has_pending_read() {
        self.read_dirty = true;
      }
    }

    self.push_write_out(msg);
    Ok(())
  }

  /// Direct in-place inbound RTP fast path for bundled single-session steady state.
  fn handle_read_rtp_fast(
    &mut self,
    mut msg: TaggedPacket,
  ) -> Result<(), Error> {
    let now = msg.now;
    if self.session0.is_none() {
      self.ensure_session(0);
    }
    let wire_len = match &msg.message.packet {
      Packet::Rtp(rtp) => rtp.marshal_size(),
      _ => unreachable!(),
    };
    let ecn = msg.transport.ecn;
    let mut need_collect_writes = false;

    // Stage 0 (500): RtcpSession
    let s0 = self.session0.as_deref_mut().expect("session0 exists");
    let pass = match &msg.message.packet {
      Packet::Rtp(rtp) => {
        s0.rtcp_session.on_read_rtp_direct(now, rtp, wire_len, ecn)
      }
      _ => unreachable!(),
    };
    if s0.rtcp_session.has_pending_write() {
      need_collect_writes = true;
    }
    if s0.rtcp_session.has_pending_read() {
      self.read_dirty = true;
    }
    if !pass {
      if need_collect_writes {
        self.collect_read_writes();
      }
      return Ok(());
    }

    // Stage 1 (1_000): CongestionControl
    let cc_added_attrs = match &msg.message.packet {
      Packet::Rtp(rtp) => s0.cc.on_read_rtp_direct(
        now,
        &msg.transport,
        rtp,
        wire_len,
        &mut msg.message.attributes,
      ),
      _ => unreachable!(),
    };
    if s0.cc.has_pending_write() {
      while let Some(pkt) = s0.cc.poll_write() {
        s0.rtcp_session.handle_write(pkt)?;
      }
      if s0.rtcp_session.has_pending_write() {
        need_collect_writes = true;
      }
    }
    if cc_added_attrs {
      self.read_dirty = true;
      self.belt.push_back(msg);
      self.walk_read_from(2);
      self.collect_read_writes();
      return Ok(());
    }

    // Stages 2..=8 (NtpTimestamp, AbsSendTime, TwccSender, RemoteBitrateLimit,
    // CircuitBreaker, Pacer, NackResponder): all complete no-ops on plain inbound RTP.

    // Stage 9 (8_000): TwccReceiver
    if let Some(twcc_rx) = &mut s0.twcc_receiver
      && let Packet::Rtp(rtp) = &msg.message.packet
    {
      if s0.rtcp_session.can_send_raw_congestion_feedback() {
        let rtcp_session = &mut s0.rtcp_session;
        if twcc_rx.on_read_rtp_direct_raw(now, rtp, wire_len, |wire| {
          rtcp_session.send_raw_congestion_feedback(now, wire);
        }) {
          need_collect_writes = true;
        }
      } else if twcc_rx.on_read_rtp_direct(now, rtp, wire_len) {
        while let Some(pkt) = twcc_rx.poll_write() {
          s0.rtcp_session.handle_write(pkt)?;
        }
        if s0.rtcp_session.has_pending_write() {
          need_collect_writes = true;
        }
      }
    }

    // Stage 10 (9_000): Rfc8888
    if let Some(rfc8888) = &mut s0.rfc8888
      && let Packet::Rtp(rtp) = &msg.message.packet
    {
      if s0.rtcp_session.can_send_raw_congestion_feedback() {
        let rtcp_session = &mut s0.rtcp_session;
        if rfc8888.on_read_rtp_direct_raw(now, rtp, wire_len, ecn, |wire| {
          rtcp_session.send_raw_congestion_feedback(now, wire);
        }) {
          need_collect_writes = true;
        }
      } else if rfc8888.on_read_rtp_direct(now, rtp, wire_len, ecn) {
        while let Some(pkt) = rfc8888.poll_write() {
          s0.rtcp_session.handle_write(pkt)?;
        }
        if s0.rtcp_session.has_pending_write() {
          need_collect_writes = true;
        }
      }
    }

    // Stage 11 (9_500): RembGenerator
    if !self.remb_generator.streams_is_empty()
      && let Packet::Rtp(rtp) = &msg.message.packet
    {
      self.remb_generator.on_read_rtp_direct(now, rtp, wire_len);
    }

    // Stage 12 (9_600): XrReport
    if !self.xr_report.streams_is_empty()
      && let Packet::Rtp(rtp) = &msg.message.packet
    {
      self.xr_report.on_read_rtp_direct(now, rtp);
    }

    // Stage 13 (10_000): RedAudio — only bail out if active RED receivers exist.
    if self
      .red_audio
      .as_ref()
      .is_some_and(|r| !r.receivers_is_empty())
    {
      self.read_dirty = true;
      self.belt.push_back(msg);
      self.walk_read_from(13);
      self.collect_read_writes();
      return Ok(());
    }

    // Stage 14 (10_600): NackGenerator
    if let Packet::Rtp(rtp) = &msg.message.packet
      && self.nack_generator.on_read_rtp_direct(now, rtp)
    {
      need_collect_writes = true;
    }

    // Stages 15..=17 (KeyFrameRequests, TstnResponder, Noop): complete no-ops on inbound RTP.

    if need_collect_writes {
      self.collect_read_writes();
    }
    self.push_read_out(msg);
    Ok(())
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for DefaultMediaChain {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    if self.extra_sessions.is_empty()
      && msg.message.attributes.is_empty()
      && matches!(msg.message.packet, Packet::Rtp(_))
    {
      return self.handle_read_rtp_fast(msg);
    }
    self.read_dirty = true;
    self.write_dirty = true;
    self.belt.push_back(msg);
    self.walk_read_from(0);
    self.collect_read_writes();
    Ok(())
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    if let Some(pkt) = self.read_out.take() {
      if let Some(next) = self.read_spill.pop_front() {
        self.read_out = Some(next);
      }
      return Some(pkt);
    }
    if let Some(pkt) = self.read_spill.pop_front() {
      return Some(pkt);
    }
    if self.read_dirty {
      self.drain_read();
      if let Some(pkt) = self.read_out.take() {
        if let Some(next) = self.read_spill.pop_front() {
          self.read_out = Some(next);
        }
        return Some(pkt);
      }
      return self.read_spill.pop_front();
    }
    None
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    if self.extra_sessions.is_empty()
      && msg.message.attributes.is_empty()
      && matches!(msg.message.packet, Packet::Rtp(_))
    {
      return self.handle_write_rtp_fast(msg);
    }
    // Record broadcast control messages once before any per-session stage consumes them,
    // so any session created later replays them identically to `PerRtpSession`.
    if RtpSession::of(&msg.message).is_none()
      && msg.message.custom::<RtpSessionAssignment>().is_none()
      && let Some(control) = KeptControl::of(&msg)
    {
      if self.controls.len() == MAX_REPLAYED_CONTROLS {
        self.controls.pop_front();
      }
      self.controls.push_back(control);
    }
    self.read_dirty = true;
    self.write_dirty = true;
    self.belt.push_back(msg);
    self.walk_write_from(17);
    Ok(())
  }

  fn poll_write(&mut self) -> Option<Self::Wout> {
    if let Some(pkt) = self.write_out.take() {
      if let Some(next) = self.write_spill.pop_front() {
        self.write_out = Some(next);
      }
      if self.write_out.is_none() && self.write_spill.is_empty() {
        self.read_made_due = None;
      }
      return Some(pkt);
    }
    if let Some(pkt) = self.write_spill.pop_front() {
      if self.write_spill.is_empty() {
        self.read_made_due = None;
      }
      return Some(pkt);
    }
    if self.write_dirty {
      self.drain_write();
      let pkt = if let Some(pkt) = self.write_out.take() {
        if let Some(next) = self.write_spill.pop_front() {
          self.write_out = Some(next);
        }
        Some(pkt)
      } else {
        self.write_spill.pop_front()
      };
      if self.write_out.is_none() && self.write_spill.is_empty() {
        self.read_made_due = None;
      }
      return pkt;
    }
    None
  }

  fn handle_timeout(&mut self, now: Self::Time) -> Result<(), Self::Error> {
    if let Some(s0) = self.session0.as_deref_mut() {
      s0.handle_timeout(now)?;
    }
    for sess in self.extra_sessions.values_mut() {
      sess.handle_timeout(now)?;
    }
    if self.nack_responder.needs_timeout(now) {
      self.nack_responder.handle_timeout(now)?;
    }
    if self.remb_generator.poll_timeout().is_some_and(|t| t <= now) {
      self.remb_generator.handle_timeout(now)?;
    }
    if self.xr_report.poll_timeout().is_some_and(|t| t <= now) {
      self.xr_report.handle_timeout(now)?;
    }
    if self.nack_generator.poll_timeout().is_some_and(|t| t <= now) {
      self.nack_generator.handle_timeout(now)?;
    }
    if !self.all_stages_read_quiescent() {
      self.read_dirty = true;
    }
    if !self.all_stages_write_quiescent() {
      self.write_dirty = true;
    }
    Ok(())
  }

  fn poll_timeout(&mut self) -> Option<Self::Time> {
    let mut min = self.read_made_due;
    let mut take = |t: Option<Instant>| {
      if let Some(t) = t {
        min = Some(min.map_or(t, |cur| cur.min(t)));
      }
    };
    if let Some(s0) = self.session0.as_deref_mut() {
      take(s0.poll_timeout());
    }
    for sess in self.extra_sessions.values_mut() {
      take(sess.poll_timeout());
    }
    if let Some(s) = &mut self.ntp_timestamp {
      take(s.poll_timeout());
    }
    take(self.abs_send_time.poll_timeout());
    take(self.nack_responder.poll_timeout());
    take(self.remb_generator.poll_timeout());
    take(self.xr_report.poll_timeout());
    if let Some(s) = &mut self.red_audio {
      take(s.poll_timeout());
    }
    take(self.nack_generator.poll_timeout());
    take(self.key_frame_requests.poll_timeout());
    take(self.tstn_responder.poll_timeout());
    take(self.noop.poll_timeout());
    min
  }

  fn close(&mut self) -> Result<(), Self::Error> {
    self.read_dirty = true;
    self.write_dirty = true;
    if let Some(s0) = self.session0.as_deref_mut() {
      s0.close()?;
    }
    for sess in self.extra_sessions.values_mut() {
      sess.close()?;
    }
    if let Some(s) = &mut self.ntp_timestamp {
      s.close()?;
    }
    self.abs_send_time.close()?;
    self.nack_responder.close()?;
    self.remb_generator.close()?;
    self.xr_report.close()?;
    if let Some(s) = &mut self.red_audio {
      s.close()?;
    }
    self.nack_generator.close()?;
    self.key_frame_requests.close()?;
    self.tstn_responder.close()?;
    self.noop.close()?;
    Ok(())
  }
}

impl Interceptor for DefaultMediaChain {
  fn bind_local_stream(&mut self, info: &StreamInfo) {
    self.read_dirty = true;
    self.write_dirty = true;
    let session = self.session_of_info(info);
    self.ensure_session(session).bind_local_stream(info);
    self
      .streams
      .insert((true, info.ssrc), (info.clone(), session));
    if let Some(s) = &mut self.ntp_timestamp {
      s.bind_local_stream(info);
    }
    self.abs_send_time.bind_local_stream(info);
    self.nack_responder.bind_local_stream(info);
    self.remb_generator.bind_local_stream(info);
    self.xr_report.bind_local_stream(info);
    if let Some(s) = &mut self.red_audio {
      s.bind_local_stream(info);
    }
    self.nack_generator.bind_local_stream(info);
    self.key_frame_requests.bind_local_stream(info);
    self.tstn_responder.bind_local_stream(info);
    self.noop.bind_local_stream(info);
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    self.read_dirty = true;
    self.write_dirty = true;
    if let Some((stored, session)) = self.streams.remove(&(true, info.ssrc)) {
      if let Some(sess) = self.get_session_mut(session) {
        sess.unbind_local_stream(&stored);
      }
      self.drop_session_if_empty(session);
    }
    if let Some(s) = &mut self.ntp_timestamp {
      s.unbind_local_stream(info);
    }
    self.abs_send_time.unbind_local_stream(info);
    self.nack_responder.unbind_local_stream(info);
    self.remb_generator.unbind_local_stream(info);
    self.xr_report.unbind_local_stream(info);
    if let Some(s) = &mut self.red_audio {
      s.unbind_local_stream(info);
    }
    self.nack_generator.unbind_local_stream(info);
    self.key_frame_requests.unbind_local_stream(info);
    self.tstn_responder.unbind_local_stream(info);
    self.noop.unbind_local_stream(info);
  }

  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    self.read_dirty = true;
    self.write_dirty = true;
    if let Some((stored, session)) = self.streams.remove(&(true, info.ssrc)) {
      if let Some(sess) = self.get_session_mut(session) {
        sess.move_local_stream_out(&stored);
      }
      self.drop_session_if_empty(session);
    }
    if let Some(s) = &mut self.ntp_timestamp {
      s.move_local_stream_out(info);
    }
    self.abs_send_time.move_local_stream_out(info);
    self.nack_responder.move_local_stream_out(info);
    self.remb_generator.move_local_stream_out(info);
    self.xr_report.move_local_stream_out(info);
    if let Some(s) = &mut self.red_audio {
      s.move_local_stream_out(info);
    }
    self.nack_generator.move_local_stream_out(info);
    self.key_frame_requests.move_local_stream_out(info);
    self.tstn_responder.move_local_stream_out(info);
    self.noop.move_local_stream_out(info);
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    self.read_dirty = true;
    self.write_dirty = true;
    let session = self.session_of_info(info);
    self.ensure_session(session).bind_remote_stream(info);
    self
      .streams
      .insert((false, info.ssrc), (info.clone(), session));
    if let Some(s) = &mut self.ntp_timestamp {
      s.bind_remote_stream(info);
    }
    self.abs_send_time.bind_remote_stream(info);
    self.nack_responder.bind_remote_stream(info);
    self.remb_generator.bind_remote_stream(info);
    self.xr_report.bind_remote_stream(info);
    if let Some(s) = &mut self.red_audio {
      s.bind_remote_stream(info);
    }
    self.nack_generator.bind_remote_stream(info);
    self.key_frame_requests.bind_remote_stream(info);
    self.tstn_responder.bind_remote_stream(info);
    self.noop.bind_remote_stream(info);
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    self.read_dirty = true;
    self.write_dirty = true;
    if let Some((stored, session)) = self.streams.remove(&(false, info.ssrc)) {
      if let Some(sess) = self.get_session_mut(session) {
        sess.unbind_remote_stream(&stored);
      }
      self.drop_session_if_empty(session);
    }
    if let Some(s) = &mut self.ntp_timestamp {
      s.unbind_remote_stream(info);
    }
    self.abs_send_time.unbind_remote_stream(info);
    self.nack_responder.unbind_remote_stream(info);
    self.remb_generator.unbind_remote_stream(info);
    self.xr_report.unbind_remote_stream(info);
    if let Some(s) = &mut self.red_audio {
      s.unbind_remote_stream(info);
    }
    self.nack_generator.unbind_remote_stream(info);
    self.key_frame_requests.unbind_remote_stream(info);
    self.tstn_responder.unbind_remote_stream(info);
    self.noop.unbind_remote_stream(info);
  }

  fn idle_until_called(&self) -> bool {
    true
  }

  fn read_quiescent(&self) -> bool {
    self.read_out.is_none() && self.read_spill.is_empty() && !self.read_dirty
  }

  fn write_quiescent(&self) -> bool {
    self.write_out.is_none() && self.write_spill.is_empty() && !self.write_dirty
  }

  fn handle_read_session(
    &mut self,
    session: Option<usize>,
    mut msg: TaggedPacket,
  ) -> Result<(), Error> {
    if matches!(session, None | Some(0))
      && self.extra_sessions.is_empty()
      && msg.message.attributes.is_empty()
      && let Packet::Rtp(rtp) = &msg.message.packet
    {
      if session == Some(0) {
        let ssrc = rtp.header.ssrc;
        if self.ssrc_sessions.get(&ssrc) != Some(&0) {
          self.reassign(0, &[ssrc]);
        }
      }
      return self.handle_read_rtp_fast(msg);
    }
    if let Some(session) = session {
      msg.message.add(RtpSession(session).attribute());
    }
    self.handle_read(msg)
  }

  fn supports_raw_rtcp_read(&self) -> bool {
    self.extra_sessions.is_empty()
  }

  fn handle_read_raw_rtcp(
    &mut self,
    now: Instant,
    transport: TransportContext,
    raw: &[u8],
  ) -> Result<(), Error> {
    if self.session0.is_none() {
      self.ensure_session(0);
    }
    let mut need_collect_writes = false;

    let s0 = self.session0.as_deref_mut().expect("session0 exists");

    // Stage 0 (500): RtcpSession
    let summary = s0.rtcp_session.on_read_raw_rtcp_direct(now, raw);
    if summary.has_read_events {
      self.read_dirty = true;
    }
    if s0.rtcp_session.has_pending_write() {
      need_collect_writes = true;
    }

    // Stage 1 (1_000): CongestionControl
    let cc_update = s0.cc.on_read_raw_rtcp_direct(now, &transport, raw);
    if s0.cc.has_pending_write() {
      while let Some(pkt) = s0.cc.poll_write() {
        s0.rtcp_session.handle_write(pkt)?;
      }
      if s0.rtcp_session.has_pending_write() {
        need_collect_writes = true;
      }
    }

    // Stage 6 (2_500): CircuitBreaker
    let cb_has_reads = if let Some(cb) = &mut s0.circuit_breaker {
      cb.on_read_raw_rtcp_direct(now, summary.reporting_interval, raw);
      !cb.read_quiescent()
    } else {
      false
    };
    if cb_has_reads {
      self.read_dirty = true;
    }

    // Stage 9 (8_000): TwccReceiver
    if let (Some(twcc_rx), Some(share)) =
      (&mut s0.twcc_receiver, summary.bandwidth_share)
    {
      twcc_rx.on_rtcp_share_direct(now, share);
    }

    // Stage 10 (9_000): Rfc8888
    if let (Some(rfc8888), Some(share)) =
      (&mut s0.rfc8888, summary.bandwidth_share)
    {
      rfc8888.on_rtcp_share_direct(now, share);
    }

    // Stages 8, 12, 14: direct RTT delivery (replaces `Arc<RtcpSessionEvent::RoundTripTime>`)
    if let Some(rtt) = summary.latest_rtt {
      self.nack_responder.on_rtt_direct(rtt);
      self.xr_report.on_rtt_direct(rtt);
      self.nack_generator.on_rtt_direct(rtt);
    }

    // Stage 8 (4_000): NackResponder CCFB repair tracking (only when pending RTX repairs exist)
    if self.nack_responder.on_read_raw_ccfb_direct(now, raw) {
      need_collect_writes = true;
    }

    // Stage 13 (10_450): RedAudio (only when on_loss senders exist)
    if let Some(red) = &mut self.red_audio {
      red.on_read_raw_rtcp_direct(raw);
    }

    // If CongestionControl published a target bitrate change, deliver it directly across the
    // stages that inspect `TargetBitrateChanged` / `SendEstimate` / `MinimumTarget` (5, 7, 8,
    // 9, 10, 13) and push one carrier to `read_out` without walking all 16 stages.
    if let Some(update) = cc_update {
      // Stage 5 (2_250): RemoteBitrateLimit
      let target = s0
        .remote_bitrate_limit
        .on_target_bitrate_direct(update.target_bps);
      // Stage 7 (3_000): Pacer
      let (target, pause) =
        s0.pacer
          .on_target_bitrate_direct(now, target, update.minimum_bps);
      let pacer_has_reads = !s0.pacer.read_quiescent();
      let pacer_has_writes = !s0.pacer.write_quiescent();
      if pacer_has_writes {
        need_collect_writes = true;
      }
      // If Pacer::update_pause flushed a collapsed queue, walk its `PacerDiscard` and
      // `RetransmissionsLeft` notices through stages 7..17 before NackResponder and the
      // application see the target carrier.
      if pacer_has_reads {
        self.walk_read_from(7);
        need_collect_writes = true;
      }
      // Stage 8 (4_000): NackResponder
      let (target, nack_wrote) = self.nack_responder.on_target_bitrate_direct(
        now,
        target,
        update.minimum_bps,
        pause,
      );
      if nack_wrote {
        need_collect_writes = true;
      }
      if !self.nack_responder.read_quiescent() {
        self.walk_read_from(8);
        need_collect_writes = true;
      }
      // Stage 9 (8_000): TwccReceiver & Stage 10 (9_000): Rfc8888
      if let Some(s0) = self.session0.as_deref_mut() {
        if let Some(twcc_rx) = &mut s0.twcc_receiver {
          twcc_rx.on_send_estimate_direct(now, update.send_estimate_bps);
        }
        if let Some(rfc8888) = &mut s0.rfc8888 {
          rfc8888.on_send_estimate_direct(now, update.send_estimate_bps);
        }
      }
      // Stage 13 (10_450): RedAudio
      let target = if let Some(red) = &mut self.red_audio {
        red.on_target_bitrate_direct(
          now,
          target,
          update.send_estimate_bps,
          update.minimum_bps,
        )
      } else {
        target
      };

      let mut attrs = Vec::with_capacity(if pause.is_some() { 3 } else { 2 });
      attrs.push(Attribute::TargetBitrateChanged {
        bits_per_second: target,
      });
      if let Some(p) = pause {
        attrs.push(Attribute::Custom(Arc::new(p)));
      }
      attrs.push(
        self
          .tags
          .entry(0)
          .or_insert_with(|| RtpSession(0).attribute())
          .clone(),
      );
      let mut message = AttributedPacket::new(Packet::Rtcp(Vec::new()));
      message.attributes = attrs;
      self.push_read_out(TaggedPacket {
        now,
        transport,
        message,
      });
      if !self.all_stages_read_quiescent() {
        self.read_dirty = true;
      }
    }

    if need_collect_writes {
      self.collect_read_writes();
    }
    Ok(())
  }

  fn poll_write_raw(&mut self) -> Option<crate::WritePoll> {
    if let Some(pkt) = self.write_out.take() {
      if let Some(next) = self.write_spill.pop_front() {
        self.write_out = Some(next);
      }
      if self.write_out.is_none() && self.write_spill.is_empty() {
        self.read_made_due = None;
      }
      return Some(crate::WritePoll::Packet(pkt));
    }
    if let Some(pkt) = self.write_spill.pop_front() {
      if self.write_spill.is_empty() {
        self.read_made_due = None;
      }
      return Some(crate::WritePoll::Packet(pkt));
    }
    if self.write_dirty {
      // Zero-alloc direct pop when only session 0's `RtcpSession` has queued output.
      if self.extra_sessions.is_empty()
        && self.belt.is_empty()
        && self.stages_above_rtcp_write_quiescent()
      {
        if let Some(s0) = self.session0.as_deref_mut()
          && let Some(item) = s0.rtcp_session.poll_write_queued()
        {
          if s0.rtcp_session.write_quiescent() {
            self.write_dirty = false;
            self.read_made_due = None;
          }
          return Some(match item {
            crate::rtcp_session::QueuedWrite::Packet(pkt) => {
              crate::WritePoll::Packet(pkt)
            }
            crate::rtcp_session::QueuedWrite::RawRtcp {
              now,
              transport,
              bytes,
            } => crate::WritePoll::RawRtcp {
              now,
              transport,
              bytes,
            },
          });
        }
        self.write_dirty = false;
        self.read_made_due = None;
        return None;
      }
      return self.poll_write().map(crate::WritePoll::Packet);
    }
    None
  }
}

/// Pending state of [`LazyDefaultChain`] before any media stream or packet arrives.
pub(crate) struct PendingDefaultChain {
  config: DefaultMediaChainConfig,
  controls: VecDeque<TaggedPacket>,
}

/// Lazily materialized [`DefaultMediaChain`]: stays as a compact boxed config on
/// data-channel-only connections until the first media stream bind or RTP/RTCP packet.
pub(crate) enum LazyDefaultChain {
  Pending(Option<Box<PendingDefaultChain>>),
  Built(Box<DefaultMediaChain>),
}

impl LazyDefaultChain {
  pub(crate) fn new(config: DefaultMediaChainConfig) -> Self {
    Self::Pending(Some(Box::new(PendingDefaultChain {
      config,
      controls: VecDeque::new(),
    })))
  }

  fn is_deferrable_control(msg: &TaggedPacket) -> bool {
    matches!(&msg.message.packet, Packet::Rtcp(packets) if packets.is_empty())
      && RtpSession::of(&msg.message).is_none()
      && (msg.message.custom::<crate::RtcpSessionControl>().is_some()
        || msg.message.custom::<crate::RemoteBitrateLimit>().is_some()
        || msg.message.custom::<crate::PacerPriorities>().is_some()
        || msg.message.custom::<crate::StreamsNotSending>().is_some()
        || msg.message.custom::<RtpSessionAssignment>().is_some())
  }

  fn ensure(&mut self) -> &mut DefaultMediaChain {
    if let Self::Pending(slot) = self {
      let pending = slot.take().expect("pending config present");
      let mut chain = Box::new(DefaultMediaChain::from_config(pending.config));
      for control in pending.controls {
        let _ = chain.handle_write(control);
        // Discard empty RTCP pass-throughs from deferred controls before any session existed.
        while let Some(out) = chain.poll_write() {
          if !matches!(&out.message.packet, Packet::Rtcp(p) if p.is_empty()) {
            chain.push_write_out(out);
            break;
          }
        }
      }
      *self = Self::Built(chain);
    }
    match self {
      Self::Built(chain) => chain,
      Self::Pending(_) => unreachable!("just built"),
    }
  }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for LazyDefaultChain {
  type Rout = TaggedPacket;
  type Wout = TaggedPacket;
  type Eout = ();
  type Error = Error;
  type Time = Instant;

  fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    self.ensure().handle_read(msg)
  }

  fn poll_read(&mut self) -> Option<Self::Rout> {
    match self {
      Self::Built(chain) => chain.poll_read(),
      Self::Pending(_) => None,
    }
  }

  fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
    if let Self::Pending(Some(pending)) = self
      && Self::is_deferrable_control(&msg)
    {
      if pending.controls.len() == MAX_REPLAYED_CONTROLS {
        pending.controls.pop_front();
      }
      pending.controls.push_back(msg);
      return Ok(());
    }
    self.ensure().handle_write(msg)
  }

  fn poll_write(&mut self) -> Option<Self::Wout> {
    match self {
      Self::Built(chain) => chain.poll_write(),
      Self::Pending(_) => None,
    }
  }

  fn handle_timeout(&mut self, now: Self::Time) -> Result<(), Self::Error> {
    match self {
      Self::Built(chain) => chain.handle_timeout(now),
      Self::Pending(_) => Ok(()),
    }
  }

  fn poll_timeout(&mut self) -> Option<Self::Time> {
    match self {
      Self::Built(chain) => chain.poll_timeout(),
      Self::Pending(_) => None,
    }
  }

  fn close(&mut self) -> Result<(), Self::Error> {
    match self {
      Self::Built(chain) => chain.close(),
      Self::Pending(_) => Ok(()),
    }
  }
}

impl Interceptor for LazyDefaultChain {
  fn idle_until_called(&self) -> bool {
    true
  }

  fn read_quiescent(&self) -> bool {
    match self {
      Self::Built(chain) => chain.read_quiescent(),
      Self::Pending(_) => true,
    }
  }

  fn write_quiescent(&self) -> bool {
    match self {
      Self::Built(chain) => chain.write_quiescent(),
      Self::Pending(_) => true,
    }
  }

  fn handle_read_session(
    &mut self,
    session: Option<usize>,
    msg: TaggedPacket,
  ) -> Result<(), Error> {
    self.ensure().handle_read_session(session, msg)
  }

  fn supports_raw_rtcp_read(&self) -> bool {
    match self {
      Self::Built(chain) => chain.supports_raw_rtcp_read(),
      Self::Pending(_) => true,
    }
  }

  fn handle_read_raw_rtcp(
    &mut self,
    now: Instant,
    transport: TransportContext,
    raw: &[u8],
  ) -> Result<(), Error> {
    self.ensure().handle_read_raw_rtcp(now, transport, raw)
  }

  fn poll_write_raw(&mut self) -> Option<crate::WritePoll> {
    match self {
      Self::Built(chain) => chain.poll_write_raw(),
      Self::Pending(_) => None,
    }
  }

  fn bind_local_stream(&mut self, info: &StreamInfo) {
    self.ensure().bind_local_stream(info);
  }

  fn unbind_local_stream(&mut self, info: &StreamInfo) {
    if let Self::Built(chain) = self {
      chain.unbind_local_stream(info);
    }
  }

  fn move_local_stream_out(&mut self, info: &StreamInfo) {
    if let Self::Built(chain) = self {
      chain.move_local_stream_out(info);
    }
  }

  fn bind_remote_stream(&mut self, info: &StreamInfo) {
    self.ensure().bind_remote_stream(info);
  }

  fn unbind_remote_stream(&mut self, info: &StreamInfo) {
    if let Self::Built(chain) = self {
      chain.unbind_remote_stream(info);
    }
  }
}
