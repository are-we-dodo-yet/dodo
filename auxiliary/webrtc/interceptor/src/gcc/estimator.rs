//! `Gcc`: the delay half and the loss half, combined.

use std::time::Duration;
use std::time::Instant;

use rtcp::transport_feedbacks::cc_feedback_report::Ecn;

use super::arrival_group::ArrivalGroupAccumulator;
use super::l4s::EcnReaction;
use super::l4s::PragueEcnConfig;
use super::l4s::PragueEcnController;
use super::loss::LossController;
use super::loss_based_v2::LossBasedBweV2;
use super::loss_based_v2::LossBasedBweV2Config;
use super::loss_based_v2::LossBasedEstimator;
use super::loss_based_v2::LossBasedState;
use super::overuse::OveruseDetector;
use super::overuse::Usage;
use super::queue_limit::QueueLimitDetector;
use super::rate_calc::RateCalculator;
use super::rate_control::RateController;
use super::rate_control::ReceivedRateBound;
use super::slope::SlopeEstimator;
use super::threshold::ThresholdTimeBase;
use super::trendline::DelayEstimator;
use super::trendline::TrendlineConfig;
use super::trendline::TrendlineEstimator;
use crate::cc::estimator::BandwidthEstimator;
use crate::cc::estimator::EstimatorStats;
use crate::rtpfb::acknowledgement::PacketReport;

/// The most delay-gradient readings the trend is scaled by before it meets the threshold.
///
/// The detector compares `min(readings, 60) × m(i)` against the adaptive threshold, as pion's
/// `adaptiveThreshold.compare` and libwebrtc's `OveruseDetector::Detect` do: the Kalman estimate
/// `m(i)` is a per-group delay gradient, a few milliseconds when a link is oversubscribed by half
/// again, while the threshold starts at 12.5 ms (draft-ietf-rmcat-gcc-02 5.4). Compared unscaled,
/// a sender at 1.8 times a 600 kbit/s link never reads as overusing.
const MAX_SCALED_DELTAS: u32 = 60;

/// Rate to start from when nothing is known yet.
pub const DEFAULT_INITIAL_BITRATE: f64 = 300_000.0;
/// Floor. Below this a video call is not worth having.
pub const DEFAULT_MIN_BITRATE: f64 = 100_000.0;
/// Ceiling.
pub const DEFAULT_MAX_BITRATE: f64 = 100_000_000.0;

/// How long feedback may be missing, while packets are being sent, before the target is cut.
///
/// RFC 8888 section 5 has the congestion control algorithm specify its response to lost
/// feedback, and asks that several consecutive lost feedback packets rapidly reduce the sending
/// rate; RFC 8836 requirement 10 treats an unexpected lack of backchannel information as
/// possible over-use. Feedback is sent every 100 ms at most (draft-ietf-rmcat-gcc-02
/// section 3), so half a second is five reports in a row.
pub const DEFAULT_FEEDBACK_TIMEOUT: Duration = Duration::from_millis(500);

/// What the target is multiplied by each time [`DEFAULT_FEEDBACK_TIMEOUT`] passes without
/// feedback.
pub const FEEDBACK_TIMEOUT_DECREASE: f64 = 0.5;

/// How long a probe result stands in for the received rate in the bound of the estimate by
/// one and a half times what is received (section 5.5). A sender that follows the target is
/// received at the new rate within a window of the received-rate measurement and the bound
/// is the draft's again. A sender with less to send than the target is probed again every
/// five seconds: the result stands until the next one is due and has had its second to
/// arrive, so the estimate rests on a measurement no older than that instead of falling back
/// to one and a half times what the application happens to send and jumping up again with
/// every probe. A probe that confirms the estimate renews it; over-use lowers it with the
/// estimate.
pub const PROBE_RESULT_HOLD: Duration = Duration::from_secs(6);

/// A probe result at least this share of the estimate confirms it (see
/// [`PROBE_RESULT_HOLD`]): the cluster arrived at about the rate the estimate already is.
pub const PROBE_CONFIRMS_ESTIMATE: f64 = 0.9;

/// A pause in sending up to this long keeps the estimate (RFC 8836 section 2, requirement
/// 5a: the flow regains its share fast).
pub const PAUSE_KEEPS_SHARE: Duration = Duration::from_secs(2);
/// Beyond [`PAUSE_KEEPS_SHARE`], each such stretch of pause halves the estimate the flow resumes
/// at (requirement 5a: less aggressively the longer the interruption).
pub const PAUSE_HALVING: Duration = Duration::from_secs(10);

/// The share of the target below which the sender is application limited, for the
/// loss-based estimator's `in_alr` (libwebrtc's `AlrDetectorConfig::bandwidth_usage_ratio`,
/// `modules/congestion_controller/goog_cc/alr_detector.h:60` at a222406d; the same share
/// rtci's probe controller counts a sender application limited by).
pub const APPLICATION_LIMITED_SHARE: f64 = 0.65;

/// Google Congestion Control.
///
/// # The two halves
///
/// ```text
/// reports ─┬─▶ SlopeEstimator ─▶ OveruseDetector ─▶ RateController ─┐
///          │   group, filter      usage + adaptive   AIMD           ├─▶ min ─▶ target
///          │                      threshold                         │
///          ├─▶ RateCalculator ────────────────────────────────────▶─┘
///          │   what is actually arriving
///          └─▶ LossController ────────────────────────────────────▶─┘
///              or LossBasedBweV2 (bounded by the delay-based estimate)
/// ```
///
/// The two are combined by **`min`**: whichever signal is more pessimistic wins. A path can be
/// congested in either way independently — a deep buffer queues without losing, a shallow or lossy
/// one loses without queueing — so neither half alone is sufficient and taking the lower of the two
/// is the only combination that responds to both.
///
/// # Deliberate divergences from upstream
///
/// - **D3 — one clamp.** Applied once, here, from configuration. Upstream clamps inside the loss
///   controller to a hard-coded 100 kb/s–100 Mb/s *and* again in the rate controller to the
///   configured range, and the two disagree.
/// - **D4 — loss may move the target alone.** See [`LossController`].
///
/// # The loss-based half
///
/// Two loss-based estimators are available ([`with_loss_based_estimator`](Self::with_loss_based_estimator)):
/// the draft's ([`LossController`], section 6, the default) and libwebrtc's `LossBasedBweV2`
/// ([`LossBasedBweV2`], the `Chrome` behaviour profile's). With the second the target is, as in
/// libwebrtc's `SendSideBandwidthEstimation::UpdateEstimate`, the draft's controller's until
/// `LossBasedBweV2` has its first observations, and `min(delay-based, LossBasedBweV2)` from
/// then on (its estimate is itself held at or below the delay-based one). Receiver reports
/// without per-packet feedback and ECN counts run the draft's controller in either case;
/// docs/congestion-control.md maps the two to libwebrtc's GoogCC.
/// - **No hidden headroom.** [`target_bitrate`](Self::target_bitrate) is what the pacer is asked
///   for. Upstream's pacer silently multiplies by 1.5, so its reported target and its wire rate
///   differ by half again.
/// - **No clock.** Every instant is a parameter, which is what makes a bitrate trajectory
///   reproducible.
pub struct Gcc {
  /// The delay-based detection of each codepoint the sent flows carry, by DSCP (RFC 8836
  /// section 2, requirement 9; [`Gcc::on_flow_codepoints`]): one for all of them while they
  /// share one, which is every flow of a connection whose encodings and channels keep the
  /// default priority (`low`: DSCP 0). Each behind a pointer: a B-tree node holds room for
  /// eleven of them (about 800 bytes each) however few there are.
  paths: std::collections::BTreeMap<u8, Box<DelayPath>>,
  /// The DSCP of each sent stream, by SSRC; a stream not named is DSCP 0.
  codepoints: std::collections::BTreeMap<u32, u8>,
  rate: RateCalculator,
  /// What was sent, for whether the sender is application limited.
  sent_rate: RateCalculator,
  delay_control: RateController,
  loss_control: LossController,
  /// libwebrtc's loss-based estimator, when it is the loss-based half.
  loss_v2: Option<LossBasedBweV2>,
  min: f64,
  max: f64,
  target: f64,
  /// One report's arrival on the receiver's clock and the local instant it is placed at, so
  /// later arrivals can be placed on this endpoint's timeline for the received-rate window.
  arrival_anchor: Option<(Duration, Instant)>,
  /// The newest arrival placed so far.
  newest_arrival: Option<Instant>,
  /// The range the application configured; `min` and `max` are this, narrowed by the limits
  /// from outside.
  configured: (f64, f64),
  /// The starting estimate, which a long pause in sending falls back towards.
  initial: f64,
  /// When feedback was last read, once any has been.
  last_feedback: Option<Instant>,
  /// When a packet was last sent.
  last_sent: Option<Instant>,
  /// When a packet that per-packet feedback will report was last sent.
  last_reported_sent: Option<Instant>,
  /// When the missing-feedback cut next applies: set while packets sent after the last
  /// feedback are waiting for theirs.
  feedback_deadline: Option<Instant>,
  feedback_timeout: Duration,
  /// Whether the loss-based estimate is held at or below the delay-based one.
  loss_capped_by_delay: bool,
  /// Smoothed interval between feedback reports, as the receiver actually sends them.
  feedback_interval: Option<Duration>,
  round_trip_time: Option<Duration>,
  /// When the last probe result was taken.
  probed_at: Option<Instant>,
  /// Whether a loss out of a queue at its limit is over-use (see
  /// [`with_loss_at_queue_limit_as_overuse`](Self::with_loss_at_queue_limit_as_overuse)).
  loss_at_queue_limit_is_overuse: bool,
  queue_limit: QueueLimitDetector,
  threshold_time_base: ThresholdTimeBase,
  delay_estimator: DelayEstimator,
  ecn_reaction: EcnReaction,
  prague: PragueEcnController,
  /// How the last feedback read the path (the detector's signal, over-use too for a loss
  /// out of a queue at its limit).
  usage: Usage,
}

/// Delay-gradient filter backing a [`DelayPath`] (which is itself boxed inside `Gcc::paths`).
#[allow(clippy::large_enum_variant)]
enum DelayFilter {
  Kalman {
    slope: SlopeEstimator,
    detector: OveruseDetector,
    /// Delay-gradient readings so far, capped at [`MAX_SCALED_DELTAS`].
    deltas: u32,
  },
  Trendline {
    groups: ArrivalGroupAccumulator,
    estimator: TrendlineEstimator,
  },
}

/// The delay half's grouping, filter and detector over the packets of one DSCP (RFC 8836
/// section 2, requirement 9): flows marked differently may wait in different queues of a
/// bottleneck that honours the marking, and the arrival times of one queue say nothing of the
/// growth of another's. Each codepoint's packets are grouped and filtered on their own, and
/// the path reads over-used when any of its queues grows ([`combine_usage`]). Where the
/// bottleneck does not honour the marking, every codepoint sees the one queue and reads the
/// same.
struct DelayPath {
  filter: DelayFilter,
}

impl DelayPath {
  fn new(
    delay_estimator: DelayEstimator,
    time_base: ThresholdTimeBase,
  ) -> Self {
    let filter = match delay_estimator {
      DelayEstimator::Kalman => DelayFilter::Kalman {
        slope: SlopeEstimator::new(),
        detector: OveruseDetector::new().with_threshold_time_base(time_base),
        deltas: 0,
      },
      DelayEstimator::Trendline => DelayFilter::Trendline {
        groups: ArrivalGroupAccumulator::default(),
        estimator: TrendlineEstimator::new(TrendlineConfig::default()),
      },
    };
    Self { filter }
  }

  fn on_report(&mut self, report: &PacketReport) {
    match &mut self.filter {
      DelayFilter::Kalman {
        slope,
        detector,
        deltas,
      } => {
        if let Some(trend) = slope.accumulate(report) {
          *deltas = (*deltas + 1).min(MAX_SCALED_DELTAS);
          detector.update_with_arrival(
            trend.at,
            trend.arrival,
            trend.estimate_ms * f64::from(*deltas),
          );
        }
      }
      DelayFilter::Trendline { groups, estimator } => {
        if let Some((delay, recv_delta_ms, send_delta_ms)) =
          groups.accumulate_deltas(report)
        {
          let arrival_time_ms = delay.arrival.as_secs_f64() * 1_000.0;
          estimator.update(recv_delta_ms, send_delta_ms, arrival_time_ms);
        }
      }
    }
  }

  fn usage(&self) -> Usage {
    match &self.filter {
      DelayFilter::Kalman { detector, .. } => detector.usage(),
      DelayFilter::Trendline { estimator, .. } => estimator.usage(),
    }
  }

  fn set_threshold_time_base(&mut self, time_base: ThresholdTimeBase) {
    if let DelayFilter::Kalman { detector, .. } = &mut self.filter {
      *detector = detector.with_threshold_time_base(time_base);
    }
  }
}

/// The reading of a path whose codepoints read `usages`: over-used when any queue grows (more
/// is sent than one of them carries), else under-used when any drains (hold: room is being
/// given back somewhere), else normal. With one codepoint, its reading.
fn combine_usage(usages: impl Iterator<Item = Usage>) -> Usage {
  usages.fold(Usage::Normal, |combined, usage| match (combined, usage) {
    (Usage::Over, _) | (_, Usage::Over) => Usage::Over,
    (Usage::Under, _) | (_, Usage::Under) => Usage::Under,
    _ => Usage::Normal,
  })
}

impl Default for Gcc {
  fn default() -> Self {
    Self::new(
      DEFAULT_INITIAL_BITRATE,
      DEFAULT_MIN_BITRATE,
      DEFAULT_MAX_BITRATE,
    )
  }
}

impl Gcc {
  /// RFC 8836 section 2, requirement 5a: after a pause in sending the flow "SHOULD [...]
  /// regain [its previous share] fast, but [...] less aggressively the longer the
  /// interruption". A pause up to [`PAUSE_KEEPS_SHARE`] keeps the estimate; a longer one
  /// halves it for every [`PAUSE_HALVING`] beyond that (the path may have changed meanwhile),
  /// down to the starting estimate at most, from where the controller (and bandwidth probing)
  /// climbs again.
  fn resume_after(&mut self, pause: Duration) {
    let Some(beyond) = pause.checked_sub(PAUSE_KEEPS_SHARE) else {
      return;
    };
    let factor =
      0.5f64.powf(beyond.as_secs_f64() / PAUSE_HALVING.as_secs_f64());
    let floor = self.initial.min(self.target);
    let resumed = (self.target * factor).max(floor).clamp(self.min, self.max);
    if resumed < self.target {
      self.target = resumed;
      self.delay_control.set_target(resumed);
      self.delay_control.reset_convergence();
      self.loss_control.cap(resumed);
    }
  }
  /// An estimator starting at `initial`, held within `min..=max`.
  pub fn new(initial: f64, min: f64, max: f64) -> Self {
    let initial = initial.clamp(min, max);
    Self {
      paths: std::collections::BTreeMap::from([(
        0,
        Box::new(DelayPath::new(
          DelayEstimator::default(),
          ThresholdTimeBase::default(),
        )),
      )]),
      codepoints: std::collections::BTreeMap::new(),
      rate: RateCalculator::default(),
      sent_rate: RateCalculator::default(),
      delay_control: RateController::new(initial, min, max),
      loss_control: LossController::new(initial, min, max),
      loss_v2: None,
      min,
      max,
      target: initial,
      arrival_anchor: None,
      newest_arrival: None,
      configured: (min, max),
      initial,
      last_feedback: None,
      last_sent: None,
      last_reported_sent: None,
      feedback_deadline: None,
      feedback_timeout: DEFAULT_FEEDBACK_TIMEOUT,
      loss_capped_by_delay: true,
      feedback_interval: None,
      round_trip_time: None,
      probed_at: None,
      loss_at_queue_limit_is_overuse: true,
      queue_limit: QueueLimitDetector::new(),
      threshold_time_base: ThresholdTimeBase::default(),
      delay_estimator: DelayEstimator::default(),
      ecn_reaction: EcnReaction::default(),
      prague: PragueEcnController::new(PragueEcnConfig::default()),
      usage: Usage::Normal,
    }
  }

  /// Whether a packet lost out of a queue at its limit counts as over-use for the
  /// delay-based controller (the default), or only for the loss-based one as
  /// draft-ietf-rmcat-gcc-02 has it.
  ///
  /// The draft's over-use signal is the delay *gradient*: a queue that is growing. A
  /// tail-drop queue that has filled to its limit no longer grows, whatever is sent into
  /// it: the gradient is zero, the detector reads normal and the delay-based estimate keeps
  /// climbing, while the loss-based controller holds anywhere between 2% and 10% loss
  /// (section 6). A flow in that state never yields. Measured on a shared FIFO bottleneck
  /// (`rtci-interceptor/tests/rfc8836_multi_flow.rs`): a second flow joining an established
  /// one fell to the floor, and against a Reno-like transfer `Gcc` took 97% of the path,
  /// both against RFC 8836 section 2 (requirements 2a, a MUST, and 3). With the default, a
  /// feedback batch that lost a packet while every packet of it that arrived waited near the
  /// highest queueing delay seen of late ([`QueueLimitDetector`]) is over-use: the
  /// estimate backs off as from a growing queue, and the queue drains. Loss with little or
  /// no queue (a radio link, a policer) is left to the loss-based controller, as before.
  /// `false` is the draft as written.
  pub fn with_loss_at_queue_limit_as_overuse(mut self, enabled: bool) -> Self {
    self.loss_at_queue_limit_is_overuse = enabled;
    self
  }

  /// Whether over-use lowers the estimate at most once per round trip (libwebrtc's form) or
  /// on every update while it lasts, as draft-ietf-rmcat-gcc-02 section 5.5 has it (the
  /// default). See
  /// [`RateController::with_one_decrease_per_round_trip`].
  pub fn with_one_decrease_per_round_trip(mut self, enabled: bool) -> Self {
    self.delay_control =
      self.delay_control.with_one_decrease_per_round_trip(enabled);
    self
  }

  /// What the bound of the estimate by the received rate (draft-ietf-rmcat-gcc-02 section
  /// 5.5, `A_hat(i) < 1.5 * R_hat(i)`) does to an estimate above it: nothing but stop its
  /// increase ([`ReceivedRateBound::LimitsIncrease`], the default), or bring it down to
  /// the bound ([`ReceivedRateBound::Clamps`]). See [`ReceivedRateBound`].
  ///
  /// With the default an application that sends less than the estimate (audio alone, a
  /// camera turned off, the first moments of a call) keeps the estimate it had: it is
  /// lowered by over-use, by loss, and by feedback that stops while packets it covers are
  /// sent, and by nothing else.
  pub fn with_received_rate_bound(
    mut self,
    received_rate_bound: ReceivedRateBound,
  ) -> Self {
    self.delay_control = self
      .delay_control
      .with_received_rate_bound(received_rate_bound);
    self
  }

  /// How long feedback may be missing, while packets are being sent, before the target is
  /// halved (and halved again each time the same period passes).
  pub fn with_feedback_timeout(mut self, feedback_timeout: Duration) -> Self {
    self.feedback_timeout = feedback_timeout;
    self
  }

  /// The time step of the adaptive threshold (draft-ietf-rmcat-gcc-02 section 5.4):
  /// the draft's [`ThresholdTimeBase::Arrival`] (the default), libwebrtc's
  /// [`ThresholdTimeBase::ArrivalCapped`] or [`ThresholdTimeBase::Departure`].
  pub fn with_threshold_time_base(
    mut self,
    time_base: ThresholdTimeBase,
  ) -> Self {
    self.threshold_time_base = time_base;
    for path in self.paths.values_mut() {
      path.set_threshold_time_base(time_base);
    }
    self
  }

  /// Selects the delay-gradient estimator algorithm: the draft Kalman filter
  /// ([`DelayEstimator::Kalman`], default) or libwebrtc's linear-regression Trendline
  /// filter ([`DelayEstimator::Trendline`]).
  pub fn with_delay_estimator(mut self, estimator: DelayEstimator) -> Self {
    if self.delay_estimator != estimator {
      self.delay_estimator = estimator;
      let time_base = self.threshold_time_base;
      for path in self.paths.values_mut() {
        **path = DelayPath::new(estimator, time_base);
      }
    }
    self
  }

  /// Returns the configured [`DelayEstimator`].
  pub fn delay_estimator(&self) -> DelayEstimator {
    self.delay_estimator
  }

  /// Selects how GCC reacts to ECN-CE marks: classic loss-equivalent backoff
  /// ([`EcnReaction::ClassicLoss`], default) or L4S Prague proportional reduction
  /// ([`EcnReaction::L4sPrague`]).
  pub fn with_ecn_reaction(mut self, reaction: EcnReaction) -> Self {
    self.ecn_reaction = reaction;
    let ce_as_loss = reaction == EcnReaction::ClassicLoss;
    if let Some(v2) = self.loss_v2.as_mut() {
      v2.set_ce_as_loss(ce_as_loss);
    }
    self
  }

  /// Returns the configured [`EcnReaction`].
  pub fn ecn_reaction(&self) -> EcnReaction {
    self.ecn_reaction
  }

  /// Which loss-based estimator bounds the delay-based estimate: the draft's
  /// ([`LossBasedEstimator::Draft`], the default) or libwebrtc's `LossBasedBweV2` with
  /// libwebrtc's configuration ([`LossBasedEstimator::LossBasedBweV2`]). See the type's
  /// "The loss-based half".
  pub fn with_loss_based_estimator(
    self,
    estimator: LossBasedEstimator,
  ) -> Self {
    match estimator {
      LossBasedEstimator::Draft => self.with_loss_based_bwe_v2(None),
      LossBasedEstimator::LossBasedBweV2 => self.with_loss_based_bwe_v2(
        LossBasedBweV2::new(LossBasedBweV2Config::default()),
      ),
    }
  }

  /// `LossBasedBweV2` as the loss-based half, with a configuration of the caller's
  /// ([`LossBasedBweV2::new`]); `None` is the draft's controller.
  pub fn with_loss_based_bwe_v2(
    mut self,
    estimator: Option<LossBasedBweV2>,
  ) -> Self {
    let ce_as_loss = self.ecn_reaction == EcnReaction::ClassicLoss;
    self.loss_v2 = estimator.map(|mut estimator| {
      estimator.set_min_max_bitrate(self.min, self.max);
      estimator.set_ce_as_loss(ce_as_loss);
      estimator
    });
    self
  }

  /// Which loss-based estimator is the loss-based half.
  pub fn loss_based_estimator(&self) -> LossBasedEstimator {
    if self.loss_v2.is_some() {
      LossBasedEstimator::LossBasedBweV2
    } else {
      LossBasedEstimator::Draft
    }
  }

  /// Where `LossBasedBweV2` stands, when it is the loss-based half.
  pub fn loss_based_state(&self) -> Option<LossBasedState> {
    self.loss_v2.as_ref().map(LossBasedBweV2::state)
  }

  /// The bound the loss-based half puts on the target: `LossBasedBweV2`'s estimate once it is
  /// ready (none while it is not loss-limited: its estimate is then the delay-based one, or
  /// above it by the acknowledged rate), the draft's controller's target otherwise.
  fn loss_bound(&self) -> f64 {
    match &self.loss_v2 {
      Some(v2) if v2.is_ready() => match v2.state() {
        LossBasedState::DelayBasedEstimate => f64::INFINITY,
        _ => v2.bandwidth_estimate(),
      },
      _ => self.loss_control.target(),
    }
  }

  /// See [`ThresholdTimeBase`]: the time step of the adaptive threshold (draft-ietf-rmcat-gcc-02
  /// section 5.4), the arrival gaps by default.
  pub fn threshold_time_base(&self) -> ThresholdTimeBase {
    self.threshold_time_base
  }

  /// Whether the loss-based estimate As_hat is held at or below the delay-based estimate
  /// A_hat after every update (the default), or left free with only the minimum of the two
  /// taken as the sending rate.
  ///
  /// draft-ietf-rmcat-gcc-02 section 6 has the loss-based controller work from the available
  /// bandwidth estimate of the delay-based one. Left free, As_hat grows 5% per interval
  /// whenever loss is under 2%, whatever the path carries: after five quiet seconds it is
  /// several times the rate being sent, and `As_hat(i) = As_hat(i-1)(1 - 0.5p)` then has to
  /// cut it back through all of that before the sending rate moves at all. Capped, a loss
  /// cut is taken from the rate actually being sent, and the climb back starts from there.
  pub fn with_loss_estimate_capped_by_delay_estimate(
    mut self,
    capped: bool,
  ) -> Self {
    self.loss_capped_by_delay = capped;
    self
  }

  /// How long feedback may be missing before the target is cut: the configured timeout, or
  /// three of the receiver's own feedback intervals when those are longer.
  ///
  /// A receiver that keeps its feedback inside the RTCP bandwidth (RFC 3550 section 6.2; at
  /// 100 kbit/s of media that is a few packets per second) reports every few hundred
  /// milliseconds, not every hundred. Its regular rhythm is not missing feedback.
  fn effective_feedback_timeout(&self) -> Duration {
    self
      .feedback_interval
      .map_or(self.feedback_timeout, |interval| {
        self.feedback_timeout.max(interval * 3)
      })
  }

  /// Bring both controllers and the target into the current range.
  fn apply_range(&mut self) {
    self.delay_control.set_bounds(self.min, self.max);
    self.loss_control.set_bounds(self.min, self.max);
    if let Some(v2) = self.loss_v2.as_mut() {
      v2.set_min_max_bitrate(self.min, self.max);
    }
    self.target = self.target.clamp(self.min, self.max);
  }

  /// Place an arrival on the receiver's clock onto this endpoint's timeline.
  ///
  /// Only differences between arrivals mean anything, so the first one seen is pinned to the
  /// instant its feedback was read and every later one keeps its distance from it.
  fn place_arrival(&mut self, now: Instant, arrival: Duration) -> Instant {
    let (anchor_arrival, anchor_instant) =
      *self.arrival_anchor.get_or_insert((arrival, now));
    if arrival >= anchor_arrival {
      anchor_instant + (arrival - anchor_arrival)
    } else {
      anchor_instant
        .checked_sub(anchor_arrival - arrival)
        .unwrap_or(anchor_instant)
    }
  }

  /// The delay-based half's current target, in bits per second.
  pub fn delay_based_bitrate(&self) -> f64 {
    self.delay_control.target()
  }

  /// The loss-based half's current target, in bits per second: `LossBasedBweV2`'s estimate
  /// once it is ready, the draft's controller's otherwise.
  pub fn loss_based_bitrate(&self) -> f64 {
    match &self.loss_v2 {
      Some(v2) if v2.is_ready() => v2.bandwidth_estimate(),
      _ => self.loss_control.target(),
    }
  }
}

impl BandwidthEstimator for Gcc {
  /// RFC 6679 section 7.3.3: CE marks counted by the receiver's ECN reports go to the
  /// loss-based controller as losses would; the target can only fall by them.
  fn on_congestion_marks(&mut self, now: Instant, marked: u64, packets: u64) {
    if marked == 0 || packets == 0 {
      return;
    }
    let packets_u64 = packets;
    let marked_u64 = marked.min(packets_u64);
    if self.ecn_reaction == EcnReaction::L4sPrague {
      let rtt = self.round_trip_time.unwrap_or(Duration::from_millis(50));
      let non_ce = packets_u64.saturating_sub(marked_u64);
      if let Some(prague_target) =
        self
          .prague
          .on_feedback(now, non_ce, marked_u64, rtt, self.target)
      {
        let clamped = prague_target.clamp(self.min, self.max);
        self.target = self.target.min(clamped);
        self.delay_control.set_target(self.target);
        self.loss_control.cap(self.target);
      }
      return;
    }
    let packets = packets.min(usize::MAX as u64) as usize;
    let marked = (marked.min(packets as u64)) as usize;
    self.loss_control.update(now, marked, packets);
    let loss_target = self.loss_control.target();
    self.target = self.target.min(loss_target).clamp(self.min, self.max);
  }

  fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
    if reports.is_empty() {
      return;
    }
    // A probe's measurement stands in for the received rate until the received rate has
    // had its window to follow.
    if let Some(probed_at) = self.probed_at
      && now.saturating_duration_since(probed_at) > PROBE_RESULT_HOLD
    {
      self.probed_at = None;
      self.delay_control.set_measured_rate(None);
    }

    // Delay: group, filter, detect (each codepoint on its own), control.
    // Also count losses (and L4S ECN marks) in the same pass.
    let ce_as_loss = self.ecn_reaction == EcnReaction::ClassicLoss;
    let mut lost = 0usize;
    let mut ect_non_ce = 0u64;
    let mut ce_count = 0u64;
    if self.codepoints.is_empty() {
      // Fast path (default DSCP 0 for all flows): look up path 0 once outside the loop.
      let delay_estimator = self.delay_estimator;
      let time_base = self.threshold_time_base;
      let arrival_anchor = &mut self.arrival_anchor;
      let newest_arrival = &mut self.newest_arrival;
      let rate = &mut self.rate;
      let path = self.paths.entry(0).or_insert_with(|| {
        Box::new(DelayPath::new(delay_estimator, time_base))
      });
      for report in reports {
        if !report.arrived || (ce_as_loss && report.ecn == Ecn::Ce) {
          lost += 1;
        }
        if report.arrived {
          match report.ecn {
            Ecn::Ce => ce_count += 1,
            Ecn::Ect0 | Ecn::Ect1 => ect_non_ce += 1,
            Ecn::NotEct => {}
          }
          if let Some(arrival) = report.arrival {
            let (anchor_arrival, anchor_instant) =
              *arrival_anchor.get_or_insert((arrival, now));
            let at = if arrival >= anchor_arrival {
              anchor_instant + (arrival - anchor_arrival)
            } else {
              anchor_instant
                .checked_sub(anchor_arrival - arrival)
                .unwrap_or(anchor_instant)
            };
            rate.add_unexpired(at, report.size);
            *newest_arrival =
              Some(newest_arrival.map_or(at, |newest| newest.max(at)));
          }
        }
        path.on_report(report);
      }
    } else {
      for report in reports {
        if !report.arrived || (ce_as_loss && report.ecn == Ecn::Ce) {
          lost += 1;
        }
        if report.arrived {
          match report.ecn {
            Ecn::Ce => ce_count += 1,
            Ecn::Ect0 | Ecn::Ect1 => ect_non_ce += 1,
            Ecn::NotEct => {}
          }
        }
        // The received rate is what arrived per unit of the *receiver's* time
        // (draft-ietf-rmcat-gcc-02 5.5). Counting acknowledged bytes at the instant their
        // feedback was read instead measures one more feedback interval of bytes than of
        // time, which reads 20 to 25% high at a 100 ms cadence — enough that backing off to
        // 0.85 of it lands above the link.
        if report.arrived
          && let Some(arrival) = report.arrival
        {
          let at = self.place_arrival(now, arrival);
          self.rate.add_unexpired(at, report.size);
          self.newest_arrival =
            Some(self.newest_arrival.map_or(at, |newest| newest.max(at)));
        }
        let codepoint = self.codepoints.get(&report.ssrc).copied().unwrap_or(0);
        let delay_estimator = self.delay_estimator;
        let time_base = self.threshold_time_base;
        let path = self.paths.entry(codepoint).or_insert_with(|| {
          Box::new(DelayPath::new(delay_estimator, time_base))
        });
        path.on_report(report);
      }
    }
    let mut usage = if self.paths.len() == 1 {
      self
        .paths
        .values()
        .next()
        .map_or(Usage::Normal, |path| path.usage())
    } else {
      combine_usage(self.paths.values().map(|path| path.usage()))
    };

    let received = self
      .newest_arrival
      .and_then(|newest| self.rate.rate_bits_per_second(newest));
    // A loss out of a queue at its limit: the queue would be growing, had it room.
    if self.queue_limit.on_reports(now, reports)
      && self.loss_at_queue_limit_is_overuse
    {
      usage = Usage::Over;
    }
    self.usage = usage;
    let delay_target = self.delay_control.update(now, usage, received);

    // Loss: a fraction over this batch. A packet that arrived marked ECN-CE counts as one
    // that did not: "a CE mark is a congestion signal" (RFC 8888 section 7 with RFC 6679
    // section 7.3.3: the sender reacts to it as to a lost packet, without retransmitting).
    self.loss_control.update(now, lost, reports.len());
    if self.loss_capped_by_delay {
      self.loss_control.cap(delay_target);
    }
    // libwebrtc's order (`GoogCcNetworkController::OnTransportPacketsFeedback`): the
    // acknowledged rate first, then the feedback with the delay-based estimate.
    if self.loss_v2.is_some() {
      let in_alr = self
        .sent_rate
        .rate_bits_per_second(now)
        .is_some_and(|sent| sent < APPLICATION_LIMITED_SHARE * self.target);
      if let Some(v2) = self.loss_v2.as_mut() {
        if let Some(received) = received {
          v2.set_acknowledged_bitrate(received);
        }
        v2.update(reports, delay_target, in_alr);
      }
    }
    let loss_target = self.loss_bound();
    log::debug!(
      "gcc: feedback of {} packets, {lost} lost; loss average {:?}, delay target {delay_target:.0}, loss target {loss_target:.0}",
      reports.len(),
      self.loss_control.average_loss(),
    );

    // Whichever half is more pessimistic wins, clamped once (D3).
    let mut target = delay_target.min(loss_target);
    if self.ecn_reaction == EcnReaction::L4sPrague
      && (ect_non_ce + ce_count) > 0
    {
      let rtt = self.round_trip_time.unwrap_or(Duration::from_millis(50));
      if let Some(prague_target) = self
        .prague
        .on_feedback(now, ect_non_ce, ce_count, rtt, target)
      {
        target = target.min(prague_target);
        self.delay_control.set_target(target);
        self.loss_control.cap(target);
      }
    }
    self.target = target.clamp(self.min, self.max);
    // With `LossBasedBweV2` deciding, the draft's controller (still the half for receiver
    // reports and ECN counts) goes on from the target, not from where its own reading of
    // this feedback would have left it.
    if self.loss_v2.as_ref().is_some_and(LossBasedBweV2::is_ready) {
      self.loss_control.cap(self.target);
      self.loss_control.raise(self.target);
    }

    // Feedback arrived: the missing-feedback clock starts again when the next packet
    // leaves.
    if let Some(last) = self.last_feedback {
      let interval = now.saturating_duration_since(last);
      self.feedback_interval = Some(match self.feedback_interval {
        Some(previous) => {
          let ns = (previous.as_nanos() * 4 + interval.as_nanos()) / 5;
          Duration::new(
            (ns / 1_000_000_000) as u64,
            (ns % 1_000_000_000) as u32,
          )
        }
        None => interval,
      });
    }
    self.last_feedback = Some(now);
    self.feedback_deadline = None;
  }

  /// A packet that no per-packet feedback will report: the flow is not paused, and its
  /// feedback is not awaited.
  fn on_unreported_packet_sent(&mut self, now: Instant, size: usize) {
    if self.loss_v2.is_some() {
      self.sent_rate.add(now, size);
    }
    if let Some(last) = self.last_sent {
      self.resume_after(now.saturating_duration_since(last));
    }
    self.last_sent = Some(now);
  }

  fn on_packet_sent(&mut self, now: Instant, size: usize) {
    self.on_unreported_packet_sent(now, size);
    self.last_reported_sent = Some(now);
    // Only once feedback has a rhythm (two reports) is its absence unexpected: a receiver
    // that never sends any is handled by the receiver-report fallback, and one that has
    // sent a single report has not yet shown how often it reports.
    if self.feedback_interval.is_some() && self.feedback_deadline.is_none() {
      self.feedback_deadline = Some(now + self.effective_feedback_timeout());
    }
  }

  /// RFC 8836 section 2, requirement 9: each codepoint's packets get a delay detection of
  /// their own (`DelayPath`). A codepoint no stream carries any longer is dropped; one
  /// that appears starts fresh.
  fn on_flow_codepoints(&mut self, codepoints: &[(u32, u8)]) {
    self.codepoints = codepoints
      .iter()
      .copied()
      .filter(|(_, dscp)| *dscp != 0)
      .collect();
    let used: std::collections::BTreeSet<u8> =
      self.codepoints.values().copied().collect();
    self
      .paths
      .retain(|codepoint, _| *codepoint == 0 || used.contains(codepoint));
  }

  fn on_round_trip_time(&mut self, _now: Instant, round_trip_time: Duration) {
    self.round_trip_time = Some(round_trip_time);
    self.delay_control.set_round_trip_time(round_trip_time);
  }

  fn min_bitrate(&self) -> Option<f64> {
    Some(self.min)
  }

  fn max_bitrate(&self) -> Option<f64> {
    Some(self.max)
  }

  fn usage(&self) -> Usage {
    self.usage
  }

  fn set_external_bounds(&mut self, min: Option<f64>, max: Option<f64>) {
    let (configured_min, configured_max) = self.configured;
    self.max = max.map_or(configured_max, |max| max.min(configured_max));
    // A limit below the floor wins: the floor is a preference, the limit is not.
    self.min = min.unwrap_or(configured_min).min(self.max);
    self.apply_range();
  }

  fn on_receiver_report(&mut self, now: Instant, fraction_lost: f64) {
    // No per-packet feedback: the delay-based controller has nothing to run on, and the
    // loss-based one runs on the fraction lost the receiver reports (section 7).
    self.loss_control.update_fraction(now, fraction_lost);
    self.target = self.loss_control.target().clamp(self.min, self.max);
    self.delay_control.set_target(self.target);
  }

  fn on_probe_result(&mut self, now: Instant, bits_per_second: f64) {
    if !bits_per_second.is_finite() || bits_per_second <= 0.0 {
      return;
    }
    if bits_per_second <= self.target {
      // A probe only ever raises the estimate: one that came out well below it says the
      // cluster met a queue, which the delay-based controller hears about by itself.
      // One that the path carried at about the estimate confirms it: the measurement is
      // renewed, so that an application sending less than the target keeps resting on
      // it rather than falling back, once the last raise is older than the hold, to one
      // and a half times what it sends (and from there, by the same bound, lower with
      // every update).
      if bits_per_second >= PROBE_CONFIRMS_ESTIMATE * self.target {
        self.delay_control.set_measured_rate(Some(bits_per_second));
        self.probed_at = Some(now);
      }
      return;
    }
    // The path carried the cluster at this rate. Both halves start from it, the climb
    // from here is multiplicative again, and for a while the measurement stands in for
    // the received rate, which only follows once the application sends at the new target.
    self.delay_control.set_target(bits_per_second);
    self.delay_control.reset_convergence();
    self.delay_control.set_measured_rate(Some(bits_per_second));
    self.probed_at = Some(now);
    self.loss_control.raise(bits_per_second);
    self.target = self
      .delay_control
      .target()
      .min(self.loss_bound())
      .clamp(self.min, self.max);
  }

  /// A new path (another candidate pair selected) starts the estimate over from the starting
  /// estimate. The estimate describes the path it was measured on (RFC 8836 section 2,
  /// requirement 1d: the flow reacts to a change of the path; draft-ietf-rmcat-gcc-02 says
  /// nothing of it). Kept, it is right for a change between like paths and wrong in either
  /// direction otherwise: too high for a slower network, and, after an outage that the
  /// missing feedback halved it through, far too low for the network the connection came
  /// back on. libwebrtc starts over as well
  /// (`call/rtp_transport_controller_send.cc:356-357`, `OnNetworkRouteChanged`: "If it is,
  /// restart BWE.", `restart_bwe = IsRelevantRouteChange(old_route, network_route)`, sent
  /// to the controller at line 393 as `msg.restart_bwe`).
  fn on_path_change(&mut self, _now: Instant) {
    // Delay measurements across two paths mean nothing, and neither does where the old
    // path converged.
    let delay_estimator = self.delay_estimator;
    let time_base = self.threshold_time_base;
    for path in self.paths.values_mut() {
      **path = DelayPath::new(delay_estimator, time_base);
    }
    self.prague.reset();
    self.rate = RateCalculator::default();
    self.sent_rate = RateCalculator::default();
    // libwebrtc restarts its loss-based estimator with the rest of the estimate
    // (`SendSideBandwidthEstimation::OnRouteChange`,
    // `send_side_bandwidth_estimation.cc:209-236` at a222406d).
    if let Some(v2) = self.loss_v2.take() {
      self.loss_v2 =
        LossBasedBweV2::new(v2.config().clone()).map(|mut fresh| {
          fresh.set_min_max_bitrate(self.min, self.max);
          fresh
        });
    }
    self.arrival_anchor = None;
    self.newest_arrival = None;
    self.queue_limit = QueueLimitDetector::new();
    self.delay_control.reset_convergence();
    self.usage = Usage::Normal;
    self.feedback_deadline = None;
    self.target = self.initial.clamp(self.min, self.max);
    self.delay_control.set_target(self.target);
    self.delay_control.set_measured_rate(None);
    self.probed_at = None;
    self.loss_control.cap(self.target);
    self.loss_control.raise(self.target);
    self.last_sent = None;
    self.last_reported_sent = None;
  }

  fn handle_timeout(&mut self, now: Instant) {
    // Packets were sent and nothing has been heard about them for a whole timeout: treat
    // it as over-use. Halve, and again for each further timeout without feedback.
    while let Some(deadline) = self.feedback_deadline
      && now >= deadline
    {
      self.target =
        (self.target * FEEDBACK_TIMEOUT_DECREASE).clamp(self.min, self.max);
      self.delay_control.set_target(self.target);
      self.loss_control.cap(self.target);
      // Keep counting only while packets are still going out.
      let timeout = self.effective_feedback_timeout();
      self.feedback_deadline = self
        .last_reported_sent
        .is_some_and(|sent| sent + timeout > deadline)
        .then(|| deadline + timeout);
    }
  }

  fn poll_timeout(&self) -> Option<Instant> {
    self.feedback_deadline
  }

  fn target_bitrate(&self) -> f64 {
    self.target
  }

  fn stats(&self) -> EstimatorStats {
    EstimatorStats {
      delay_based_bitrate: Some(self.delay_control.target()),
      loss_based_bitrate: Some(self.loss_based_bitrate()),
      packet_loss: self.loss_control.average_loss(),
      round_trip_time: self.round_trip_time,
    }
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use rtcp::transport_feedbacks::cc_feedback_report::Ecn;

  use super::*;

  fn report(
    id: u64,
    departure: Instant,
    arrival_ms: Option<u64>,
  ) -> PacketReport {
    PacketReport {
      ssrc: 1,
      id,
      rtp_sequence_number: id as u16,
      is_twcc: true,
      twcc_sequence_number: id as u16,
      size: 1500,
      arrived: arrival_ms.is_some(),
      departure,
      arrival: arrival_ms.map(Duration::from_millis),
      ecn: Ecn::default(),
    }
  }

  /// RFC 8836 section 2, requirement 5a: a short pause keeps the estimate, a long one brings
  /// it down, the more the longer the pause, never below the starting estimate.
  #[test]
  fn a_pause_in_sending_keeps_the_estimate_and_a_long_one_lowers_it() {
    let epoch = Instant::now();
    let resumed_after = |pause: Duration| {
      let mut gcc = Gcc::new(300_000.0, 100_000.0, 10_000_000.0);
      gcc.on_probe_result(epoch, 2_000_000.0);
      gcc.on_packet_sent(epoch, 1200);
      gcc.on_packet_sent(epoch + pause, 1200);
      gcc.target_bitrate()
    };
    assert_eq!(resumed_after(Duration::from_millis(500)), 2_000_000.0);
    assert_eq!(resumed_after(PAUSE_KEEPS_SHARE), 2_000_000.0);
    let twelve = resumed_after(PAUSE_KEEPS_SHARE + PAUSE_HALVING);
    assert!((twelve - 1_000_000.0).abs() < 1.0, "{twelve}");
    let long = resumed_after(Duration::from_secs(120));
    assert_eq!(long, 300_000.0, "down to the starting estimate, not below");
  }

  /// `usage` is the reading of the last feedback: normal at the start, over-use while
  /// packets sent 10 ms apart arrive 40 ms apart (a growing queue, which lowers the target),
  /// and not over-use once they arrive as they left.
  #[test]
  fn usage_follows_the_last_feedback() {
    let epoch = Instant::now();
    let mut gcc = Gcc::new(1_000_000.0, 100_000.0, 10_000_000.0);
    assert_eq!(Usage::Normal, gcc.usage());
    let mut id = 0u64;
    let mut arrival_ms = 50u64;
    let mut seen = false;
    // Two seconds of a growing queue, a batch of ten packets every 100 ms.
    for batch in 0..20u64 {
      let reports: Vec<PacketReport> = (0..10u64)
        .map(|n| {
          id += 1;
          arrival_ms += 40;
          report(
            id,
            epoch + Duration::from_millis(100 * batch + 10 * n),
            Some(arrival_ms),
          )
        })
        .collect();
      gcc
        .on_reports(epoch + Duration::from_millis(100 * (batch + 1)), &reports);
      seen |= gcc.usage() == Usage::Over;
    }
    assert!(seen, "a growing queue reads as over-use");
    assert!(gcc.target_bitrate() < 1_000_000.0, "and lowers the target");
    // Five seconds in which packets arrive as far apart as they left.
    for batch in 20..70u64 {
      let reports: Vec<PacketReport> = (0..10u64)
        .map(|n| {
          id += 1;
          arrival_ms += 10;
          report(
            id,
            epoch + Duration::from_millis(100 * batch + 10 * n),
            Some(arrival_ms),
          )
        })
        .collect();
      gcc
        .on_reports(epoch + Duration::from_millis(100 * (batch + 1)), &reports);
    }
    assert_ne!(
      Usage::Over,
      gcc.usage(),
      "a queue that no longer grows does not"
    );
  }

  /// RFC 8836 section 2, requirement 9: "The algorithm SHOULD attempt to leverage DSCP
  /// markings when they're available." Video marked AF41 (SSRC 1) waits in a queue that grows
  /// (sent 10 ms apart, arriving 20 ms apart); audio marked EF (SSRC 2) is sent 5 ms after
  /// each video packet and goes through a queue that stays at 500 ms. Told the codepoints,
  /// the estimator reads the path exactly as it reads the video alone, after every batch
  /// (the audio's arrivals, interleaved, do not enter the video's delay signal), and that
  /// reading is over-use. The precondition: the audio arrives after the video packet before
  /// it for the first batches, so a signal that mixed the two would take its arrivals in.
  #[test]
  fn each_codepoints_queue_is_read_on_its_own() {
    let epoch = Instant::now();
    let packet =
      |ssrc: u32, id: u64, departure_ms: u64, arrival_ms: u64| PacketReport {
        ssrc,
        id,
        rtp_sequence_number: id as u16,
        is_twcc: true,
        twcc_sequence_number: id as u16,
        size: 1200,
        arrived: true,
        departure: epoch + Duration::from_millis(departure_ms),
        arrival: Some(Duration::from_millis(arrival_ms)),
        ecn: Ecn::default(),
      };
    let mut alone = Gcc::new(1_000_000.0, 100_000.0, 10_000_000.0);
    let mut marked = Gcc::new(1_000_000.0, 100_000.0, 10_000_000.0);
    marked.on_flow_codepoints(&[(1, 34), (2, 46)]);
    let (mut id, mut over, mut audio_after_video) = (0u64, false, 0);
    for batch in 0..20u64 {
      let mut video = Vec::new();
      let mut both = Vec::new();
      for n in 0..10u64 {
        let k = batch * 10 + n;
        let video_arrival = 50 + 20 * k;
        id += 1;
        let v = packet(1, id, 10 * k, video_arrival);
        video.push(v.clone());
        both.push(v);
        id += 1;
        let audio_arrival = 10 * k + 5 + 500;
        audio_after_video += usize::from(audio_arrival > video_arrival);
        both.push(packet(2, id, 10 * k + 5, audio_arrival));
      }
      let now = epoch + Duration::from_millis(100 * (batch + 1));
      alone.on_reports(now, &video);
      marked.on_reports(now, &both);
      assert_eq!(alone.usage(), marked.usage(), "after batch {batch}");
      over |= marked.usage() == Usage::Over;
    }
    assert!(over, "the video's growing queue reads as over-use");
    assert!(
      audio_after_video >= 20,
      "the precondition: interleaved arrivals ({audio_after_video})"
    );
  }

  /// Without codepoints (every flow DSCP 0, the default priority) the estimator keeps one
  /// delay signal, as before requirement 9 was read; and codepoints a flow no longer carries
  /// are forgotten.
  #[test]
  fn flows_of_one_codepoint_share_one_delay_signal() {
    let mut gcc = Gcc::default();
    assert_eq!(gcc.paths.len(), 1);
    gcc.on_flow_codepoints(&[(1, 34), (2, 46), (3, 0)]);
    assert_eq!(
      gcc.codepoints,
      std::collections::BTreeMap::from([(1, 34), (2, 46)])
    );
    gcc.on_flow_codepoints(&[(1, 0), (2, 0)]);
    assert!(gcc.codepoints.is_empty());
    assert_eq!(gcc.paths.keys().copied().collect::<Vec<_>>(), vec![0]);
  }

  /// A B-tree node holds room for eleven values however few there are: the delay paths are
  /// held behind a pointer, so the map of the one codepoint most connections use is a small
  /// node (it was about 9 KB with the paths inline).
  #[test]
  fn the_delay_paths_are_held_behind_a_pointer() {
    let gcc = Gcc::default();
    let path = gcc.paths.values().next().unwrap();
    assert_eq!(std::mem::size_of_val(path), std::mem::size_of::<usize>());
  }

  /// Empty feedback says nothing and must not move anything.
  #[test]
  fn empty_feedback_changes_nothing() {
    let epoch = Instant::now();
    let mut gcc = Gcc::default();
    let before = gcc.target_bitrate();

    gcc.on_reports(epoch, &[]);

    assert_eq!(before, gcc.target_bitrate());
  }

  /// RFC 8888 section 7 / RFC 6679 section 7.3.3: a packet the receiver reports as arrived
  /// with ECN-CE is a congestion signal, answered as a loss is. Every packet arrives, and
  /// promptly; three in twenty carry the mark; the loss-based half backs off. The same
  /// arrivals without marks leave it where it was or higher.
  #[test]
  fn congestion_experienced_marks_lower_the_target_as_losses_do() {
    let run = |marked: bool| {
      let epoch = Instant::now();
      let mut gcc = Gcc::new(1_000_000.0, 100_000.0, 10_000_000.0);
      for batch in 0..20u64 {
        let at = epoch + Duration::from_millis(batch * 200);
        let reports: Vec<PacketReport> = (0..20)
          .map(|index| {
            let id = batch * 20 + index;
            let departure = at + Duration::from_millis(index * 10);
            let mut report =
              report(id, departure, Some(batch * 200 + index * 10 + 20));
            if marked && index % 7 == 0 {
              report.ecn = Ecn::Ce;
            }
            report
          })
          .collect();
        gcc.on_reports(at + Duration::from_millis(200), &reports);
      }
      gcc.loss_based_bitrate()
    };

    let marked = run(true);
    let clean = run(false);
    assert!(marked < 1_000_000.0, "15% marked: {marked}");
    assert!(clean >= 1_000_000.0, "no marks, no losses: {clean}");
    assert!(marked < 0.8 * clean, "{marked} vs {clean}");
  }

  /// RFC 6679 section 7.3.3: CE marks counted by RFC 6679 ECN reports (no per-packet
  /// marks) bring the target down as the same share of losses would; reports without marks
  /// leave it where it was.
  #[test]
  fn ce_marks_from_ecn_counters_lower_the_target_as_losses_do() {
    let epoch = Instant::now();
    let run = |marked: u64| {
      let mut gcc = Gcc::new(1_000_000.0, 100_000.0, 10_000_000.0);
      for batch in 0..20u64 {
        gcc.on_congestion_marks(
          epoch + Duration::from_millis(batch * 200),
          marked,
          20,
        );
      }
      gcc.target_bitrate()
    };
    let marked = run(3);
    let clean = run(0);
    assert!(marked < 0.8 * 1_000_000.0, "15% marked: {marked}");
    assert_eq!(clean, 1_000_000.0, "no marks: {clean}");
  }

  /// RFC 5104 section 5: after a TMMBR raises (or lifts) the limit, "the sender ... SHALL
  /// use congestion control" to go up: the target does not jump to the new limit but climbs
  /// by the estimator's own increase as feedback shows the path carries it.
  #[test]
  fn a_raised_limit_is_climbed_to_by_congestion_control_not_jumped_to() {
    let epoch = Instant::now();
    let mut gcc = Gcc::new(300_000.0, 50_000.0, 10_000_000.0);
    gcc.set_external_bounds(None, Some(300_000.0));
    let mut id = 0u64;
    let mut batch = |gcc: &mut Gcc, index: u64| {
      let at = epoch + Duration::from_millis(index * 100);
      let reports: Vec<PacketReport> = (0..10)
        .map(|n| {
          id += 1;
          let departure = at + Duration::from_millis(n * 10);
          report(id, departure, Some(index * 100 + n * 10 + 20))
        })
        .collect();
      gcc.on_reports(at + Duration::from_millis(100), &reports);
    };
    for index in 0..20 {
      batch(&mut gcc, index);
    }
    assert!(gcc.target_bitrate() <= 300_000.0);

    gcc.set_external_bounds(None, Some(5_000_000.0));
    let right_after = gcc.target_bitrate();
    assert!(
      right_after <= 300_000.0 * 1.01,
      "no jump to the new limit: {right_after}"
    );
    for index in 20..60 {
      batch(&mut gcc, index);
    }
    let later = gcc.target_bitrate();
    assert!(
      later > right_after,
      "the target climbs: {right_after} -> {later}"
    );
    assert!(
      later < 5_000_000.0,
      "by the increase, not to the limit: {later}"
    );
  }

  /// The more pessimistic half wins. Here loss is catastrophic while delay is quiet, so the
  /// combined target must follow loss — which is the whole point of the `min`.
  #[test]
  fn the_more_pessimistic_half_wins() {
    let epoch = Instant::now();
    let mut gcc = Gcc::default();

    let mut at;
    for batch in 0..20u64 {
      at = epoch + Duration::from_millis(batch * 200);
      // Half the packets vanish; the ones that arrive do so promptly.
      let reports: Vec<PacketReport> = (0..10)
        .map(|index| {
          let id = batch * 10 + index;
          let departure = at + Duration::from_millis(index * 10);
          let arrival = (index % 2 == 0).then(|| batch * 200 + index * 10 + 20);
          report(id, departure, arrival)
        })
        .collect();
      gcc.on_reports(at, &reports);
    }

    assert!(
      gcc.target_bitrate() <= gcc.loss_based_bitrate() + 1.0,
      "the combined target must not exceed the loss half: {} vs {}",
      gcc.target_bitrate(),
      gcc.loss_based_bitrate()
    );
    assert!(
      gcc.target_bitrate() < DEFAULT_INITIAL_BITRATE,
      "50% loss must bring the target down, got {}",
      gcc.target_bitrate()
    );
  }

  /// One clamp, applied once at the combination point (D3).
  #[test]
  fn the_target_stays_within_configured_bounds() {
    let epoch = Instant::now();
    let mut gcc = Gcc::new(200_000.0, 150_000.0, 250_000.0);

    let mut at;
    for batch in 0..50u64 {
      at = epoch + Duration::from_millis(batch * 200);
      let reports: Vec<PacketReport> = (0..10)
        .map(|index| {
          let id = batch * 10 + index;
          let departure = at + Duration::from_millis(index * 10);
          report(id, departure, Some(batch * 200 + index * 10 + 20))
        })
        .collect();
      gcc.on_reports(at, &reports);

      assert!(
        (150_000.0..=250_000.0).contains(&gcc.target_bitrate()),
        "target left its bounds: {}",
        gcc.target_bitrate()
      );
    }
  }

  /// The stats expose both halves, so an application can see *why* the target is where it is
  /// rather than only what it is.
  #[test]
  fn stats_report_both_halves() {
    let epoch = Instant::now();
    let mut gcc = Gcc::default();
    gcc
      .on_reports(epoch, &[report(0, epoch, Some(20)), report(1, epoch, None)]);

    let stats = gcc.stats();
    assert!(stats.delay_based_bitrate.is_some());
    assert!(stats.loss_based_bitrate.is_some());
    assert!(stats.packet_loss.is_some());
  }

  #[test]
  fn trendline_delay_estimator_backs_off_on_growing_queue() {
    let epoch = Instant::now();
    let mut gcc = Gcc::new(1_000_000.0, 100_000.0, 5_000_000.0)
      .with_delay_estimator(DelayEstimator::Trendline);
    assert_eq!(gcc.delay_estimator(), DelayEstimator::Trendline);

    let mut arrival_ms = 50u64;
    let mut saw_over = false;
    for step in 0..80u64 {
      let dep = epoch + Duration::from_millis(step * 20);
      arrival_ms += 24; // 4 ms queue buildup per 20 ms send interval
      let rep = report(step, dep, Some(arrival_ms));
      gcc.on_reports(dep + Duration::from_millis(20), &[rep]);
      if gcc.usage() == Usage::Over {
        saw_over = true;
      }
    }
    assert!(saw_over, "Trendline GCC must declare Over on queue buildup");
    assert!(
      gcc.target_bitrate() < 1_000_000.0,
      "Trendline GCC must reduce target bitrate, got {}",
      gcc.target_bitrate()
    );
  }

  #[test]
  fn l4s_prague_does_not_double_count_ce_as_packet_loss() {
    let epoch = Instant::now();
    let mut classic = Gcc::new(2_000_000.0, 100_000.0, 10_000_000.0)
      .with_ecn_reaction(EcnReaction::ClassicLoss);
    let mut prague = Gcc::new(2_000_000.0, 100_000.0, 10_000_000.0)
      .with_loss_based_estimator(LossBasedEstimator::LossBasedBweV2)
      .with_ecn_reaction(EcnReaction::L4sPrague);
    assert_eq!(prague.ecn_reaction(), EcnReaction::L4sPrague);

    // Feed 10 batches with 15% ECN-CE marks and 0% packet loss.
    for batch in 0..10u64 {
      let at = epoch + Duration::from_millis(batch * 50);
      let reports: Vec<PacketReport> = (0..20u64)
        .map(|i| {
          let id = batch * 20 + i;
          let dep = at + Duration::from_millis(i * 2);
          let mut r = report(id, dep, Some(batch * 50 + i * 2 + 20));
          r.ecn = if i < 3 { Ecn::Ce } else { Ecn::Ect1 };
          r
        })
        .collect();
      classic.on_reports(at, &reports);
      prague.on_reports(at, &reports);
    }

    // Under L4sPrague, packet_loss must stay 0.0 (CE is NOT counted as loss), and the
    // gentle Prague reduction leaves a higher target than ClassicLoss's 15% loss backoff.
    assert_eq!(prague.stats().packet_loss, Some(0.0));
    assert!(
      prague.target_bitrate() < 2_000_000.0,
      "L4sPrague must still respond proportionally to CE marks, got {}",
      prague.target_bitrate()
    );
    assert!(
      prague.target_bitrate() > classic.target_bitrate(),
      "L4sPrague ({}) should reduce more gently than ClassicLoss ({})",
      prague.target_bitrate(),
      classic.target_bitrate()
    );
  }
}
