//! A loss-based bandwidth estimator modelled on libwebrtc's `LossBasedBweV2`, the loss-based
//! half libwebrtc's GoogCC runs by default.
//!
//! # Attribution
//!
//! This is a reimplementation in Rust, from the algorithm, of
//! `modules/congestion_controller/goog_cc/loss_based_bwe_v2.cc` of libwebrtc (at a222406d, the
//! revision the behaviour profiles cite; the file is the same on `main` in 2026-12), which is
//! Copyright 2021 The WebRTC project authors and distributed under the BSD 3-clause licence
//! (<https://webrtc.googlesource.com/src/+/refs/heads/main/LICENSE>). The structure of the
//! algorithm (observations, candidates, Newton's method on the inherent loss, the instant
//! bounds, the hold and the delayed increase) and every default of
//! [`LossBasedBweV2Config`] are taken from that file (`CreateConfig`, lines 406-586); the field
//! names follow its configuration keys so that the two can be compared line by line. No code was
//! copied. The unit tests at the bottom of this file replay the scenarios of libwebrtc's
//! `loss_based_bwe_v2_test.cc` with the outcomes that file asserts.
//!
//! # The model
//!
//! The path is modelled by two parameters (`ChannelParameters`): a *loss-limited bandwidth*
//! `B` and an *inherent loss* `p0`, the loss the path has whatever is sent (a radio link). A
//! packet sent at rate `r` is lost with probability
//!
//! ```text
//! p(r) = p0                                 when r <= B
//! p(r) = p0 + (1 - p0) * (r - B) / r        when r >  B   (what exceeds B is lost)
//! ```
//!
//! held within `[1e-6, 1 - 1e-6]`. Feedback is cut into *observations*, each at least
//! [`LossBasedBweV2Config::observation_duration_lower_bound`] of send time long, holding the
//! bytes (or packets) sent and lost and the rate they were sent at. The last
//! [`observation_window_size`](LossBasedBweV2Config::observation_window_size) observations,
//! weighted by `temporal_weight_factor ^ age`, give a log-likelihood of any `(B, p0)`.
//!
//! On each new observation a few *candidates* for `B` are tried: the current estimate times
//! each candidate factor (1.02, 1.0, 0.95), the acknowledged rate, and the delay-based estimate
//! when it is higher. For each, one Newton step moves `p0` towards its maximum-likelihood value
//! (held between `inherent_loss_lower_bound` and an upper bound that falls as `B` grows), and the
//! candidate with the highest likelihood (plus a small bias towards higher bandwidth while loss
//! is under 20 %) becomes the estimate.
//!
//! The estimate is then bounded:
//!
//! - above by the **instant upper bound**, `instant_upper_bound_bandwidth_balance / (loss -
//!   instant_upper_bound_loss_offset)` once the recent average loss exceeds the offset (5 %):
//!   100 kbit/s at 15 % loss, 50 kbit/s at 25 %;
//! - above by the **delay-based estimate**: the result is never more than it, so the rate a
//!   controller applies, `min(delay-based, loss-based)`, is this result;
//! - below by the **acknowledged rate** (`lower_bound_by_acked_rate_factor`): what the path
//!   demonstrably delivered is never given up on loss alone.
//!
//! While loss-limited (any state but [`LossBasedState::DelayBasedEstimate`]) an increase is held
//! to `max_increase_factor` (1.3) of the estimate per `delayed_increase_window` (300 ms) and to
//! `bandwidth_rampup_upper_bound_factor` (1.5) of the acknowledged rate (1.2 while a *hold* is
//! in force). A decrease starts a hold: the estimate may not rise above the rate it fell to for
//! 300 ms, then twice as long on the next decrease, up to 60 s.
//!
//! # Divergences
//!
//! - **Rates are `f64` bits per second**, not libwebrtc's integer `DataRate`: a figure may
//!   differ by a fraction of a bit per second where libwebrtc rounds.
//! - **ECN-CE counts as lost.** libwebrtc's estimator reads only whether a packet arrived;
//!   rtci's congestion control treats a CE mark as a loss (RFC 8888 section 7 with RFC 6679
//!   section 7.3.3), and this estimator does the same.
//! - **No padding is generated** for [`LossBasedState::IncreaseUsingPadding`]: the state is
//!   reported ([`LossBasedBweV2::state`]), and rtci's probe controller ramps the path up.
//!
//! Sans-I/O and deterministic: every instant comes from the packet reports handed in, there is no
//! clock and no randomness.

use std::collections::BTreeMap;
use std::time::Duration;
use std::time::Instant;

use rtcp::transport_feedbacks::cc_feedback_report::Ecn;

use crate::rtpfb::acknowledgement::PacketReport;

/// The hold that follows the first decrease (`kInitHoldDuration`).
const INIT_HOLD_DURATION: Duration = Duration::from_millis(300);
/// The longest hold (`kMaxHoldDuration`).
const MAX_HOLD_DURATION: Duration = Duration::from_secs(60);
/// libwebrtc's floor of any congestion controller (`kCongestionControllerMinBitrate`,
/// `modules/remote_bitrate_estimator/include/bwe_defines.h`), the least the delayed-increase
/// window allows.
const CONGESTION_CONTROLLER_MIN_BITRATE: f64 = 5_000.0;
/// The floor before [`LossBasedBweV2::set_min_max_bitrate`] (`min_bitrate_`'s initial value).
const INITIAL_MIN_BITRATE: f64 = 1_000.0;

/// Which loss-based estimator [`Gcc`](crate::Gcc) bounds its delay-based estimate with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LossBasedEstimator {
  /// draft-ietf-rmcat-gcc-02 section 6 ([`LossController`](crate::LossController)): no change
  /// under 2 % loss or between 2 % and 10 %, `As_hat(i) = As_hat(i-1)(1 - 0.5p)` above 10 %,
  /// 5 % more per interval under 2 %. The default (the draft is the specification; rtci's
  /// defaults follow the specifications, docs/behaviour-profiles.md).
  #[default]
  Draft,
  /// libwebrtc's `LossBasedBweV2` ([`LossBasedBweV2`], with [`LossBasedBweV2Config`]'s
  /// defaults, libwebrtc's): a maximum-likelihood loss model whose estimate bounds the
  /// delay-based one once three observations are made, the draft's controller until then.
  /// libwebrtc's default, and the `Chrome` behaviour profile's.
  LossBasedBweV2,
}

/// Where the loss-based estimate stands (libwebrtc's `LossBasedState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LossBasedState {
  /// Loss-limited and climbing.
  Increasing,
  /// Loss-limited and climbing; libwebrtc pads to find out whether the path carries more.
  IncreaseUsingPadding,
  /// Loss-limited and falling, or held.
  Decreasing,
  /// Not loss-limited: the estimate is the delay-based one.
  DelayBasedEstimate,
}

/// The configuration of [`LossBasedBweV2`]: libwebrtc's field-trial parameters
/// (`WebRTC-Bwe-LossBasedBweV2`), each named after its key. [`Default`] is libwebrtc's defaults
/// (`loss_based_bwe_v2.cc` `CreateConfig`, lines 406-586 at a222406d). Rates are in bits per
/// second.
#[derive(Debug, Clone, PartialEq)]
pub struct LossBasedBweV2Config {
  /// `BwRampupUpperBoundFactor`: while loss-limited, an increase is held to this many times the
  /// acknowledged rate. 1.5.
  pub bandwidth_rampup_upper_bound_factor: f64,
  /// `BwRampupUpperBoundInHoldFactor`: the same while the acknowledged rate is under
  /// `bandwidth_rampup_hold_threshold` times the hold rate. 1.2.
  pub bandwidth_rampup_upper_bound_factor_in_hold: f64,
  /// `BwRampupUpperBoundHoldThreshold`. 1.3.
  pub bandwidth_rampup_hold_threshold: f64,
  /// `BwRampupAccelMaxFactor`: how much of the acknowledged rate the candidates' upper bound
  /// grows by as time passes since the last decrease. 0 (off).
  pub rampup_acceleration_max_factor: f64,
  /// `BwRampupAccelMaxoutTime`. 60 s.
  pub rampup_acceleration_maxout_time: Duration,
  /// `CandidateFactors`: the multiples of the current estimate tried as candidates.
  /// 1.02, 1.0, 0.95.
  pub candidate_factors: Vec<f64>,
  /// `HigherBwBiasFactor`. 0.0002.
  pub higher_bandwidth_bias_factor: f64,
  /// `HigherLogBwBiasFactor`. 0.02.
  pub higher_log_bandwidth_bias_factor: f64,
  /// `InherentLossLowerBound`. 0.001.
  pub inherent_loss_lower_bound: f64,
  /// `LossThresholdOfHighBandwidthPreference`: the loss under which higher candidates are
  /// preferred. 0.2.
  pub loss_threshold_of_high_bandwidth_preference: f64,
  /// `BandwidthPreferenceSmoothingFactor`. 0.002.
  pub bandwidth_preference_smoothing_factor: f64,
  /// `InherentLossUpperBoundBwBalance`, bits per second. 100 kbit/s.
  pub inherent_loss_upper_bound_bandwidth_balance: f64,
  /// `InherentLossUpperBoundOffset`. 0.05.
  pub inherent_loss_upper_bound_offset: f64,
  /// `InitialInherentLossEstimate`. 0.01.
  pub initial_inherent_loss_estimate: f64,
  /// `NewtonIterations`. 1.
  pub newton_iterations: u32,
  /// `NewtonStepSize`. 0.75.
  pub newton_step_size: f64,
  /// `AckedRateCandidate`. true.
  pub append_acknowledged_rate_candidate: bool,
  /// `DelayBasedCandidate`. true.
  pub append_delay_based_estimate_candidate: bool,
  /// `UpperBoundCandidateInAlr`. false.
  pub append_upper_bound_candidate_in_alr: bool,
  /// `ObservationDurationLowerBound`: the least send time an observation covers. 250 ms.
  pub observation_duration_lower_bound: Duration,
  /// `ObservationWindowSize`: observations kept. 15.
  pub observation_window_size: usize,
  /// `SendingRateSmoothingFactor`. 0.
  pub sending_rate_smoothing_factor: f64,
  /// `InstantUpperBoundTemporalWeightFactor`. 0.9.
  pub instant_upper_bound_temporal_weight_factor: f64,
  /// `InstantUpperBoundBwBalance`, bits per second. 100 kbit/s.
  pub instant_upper_bound_bandwidth_balance: f64,
  /// `InstantUpperBoundLossOffset`. 0.05.
  pub instant_upper_bound_loss_offset: f64,
  /// `TemporalWeightFactor`. 0.9.
  pub temporal_weight_factor: f64,
  /// `BwBackoffLowerBoundFactor`: the acknowledged-rate candidate is this times the
  /// acknowledged rate. 1.0.
  pub bandwidth_backoff_lower_bound_factor: f64,
  /// `MaxIncreaseFactor`. 1.3.
  pub max_increase_factor: f64,
  /// `DelayedIncreaseWindow`. 300 ms.
  pub delayed_increase_window: Duration,
  /// `NotIncreaseIfInherentLossLessThanAverageLoss`. true.
  pub not_increase_if_inherent_loss_less_than_average_loss: bool,
  /// `NotUseAckedRateInAlr`. true.
  pub not_use_acked_rate_in_alr: bool,
  /// `UseInStartPhase`. true.
  pub use_in_start_phase: bool,
  /// `MinNumObservations`: observations before the estimate is used. 3.
  pub min_num_observations: usize,
  /// `LowerBoundByAckedRateFactor`. 1.0.
  pub lower_bound_by_acked_rate_factor: f64,
  /// `HoldDurationFactor`. 2.0.
  pub hold_duration_factor: f64,
  /// `UseByteLossRate`: loss counted in bytes rather than packets. true.
  pub use_byte_loss_rate: bool,
  /// `PaddingDuration`. 2 s.
  pub padding_duration: Duration,
  /// `BoundBestCandidate`. true.
  pub bound_best_candidate: bool,
  /// `MedianSendingRateFactor`. 2.0.
  pub median_sending_rate_factor: f64,
}

impl Default for LossBasedBweV2Config {
  fn default() -> Self {
    Self {
      bandwidth_rampup_upper_bound_factor: 1.5,
      bandwidth_rampup_upper_bound_factor_in_hold: 1.2,
      bandwidth_rampup_hold_threshold: 1.3,
      rampup_acceleration_max_factor: 0.0,
      rampup_acceleration_maxout_time: Duration::from_secs(60),
      candidate_factors: vec![1.02, 1.0, 0.95],
      higher_bandwidth_bias_factor: 0.0002,
      higher_log_bandwidth_bias_factor: 0.02,
      inherent_loss_lower_bound: 1.0e-3,
      loss_threshold_of_high_bandwidth_preference: 0.2,
      bandwidth_preference_smoothing_factor: 0.002,
      inherent_loss_upper_bound_bandwidth_balance: 100_000.0,
      inherent_loss_upper_bound_offset: 0.05,
      initial_inherent_loss_estimate: 0.01,
      newton_iterations: 1,
      newton_step_size: 0.75,
      append_acknowledged_rate_candidate: true,
      append_delay_based_estimate_candidate: true,
      append_upper_bound_candidate_in_alr: false,
      observation_duration_lower_bound: Duration::from_millis(250),
      observation_window_size: 15,
      sending_rate_smoothing_factor: 0.0,
      instant_upper_bound_temporal_weight_factor: 0.9,
      instant_upper_bound_bandwidth_balance: 100_000.0,
      instant_upper_bound_loss_offset: 0.05,
      temporal_weight_factor: 0.9,
      bandwidth_backoff_lower_bound_factor: 1.0,
      max_increase_factor: 1.3,
      delayed_increase_window: Duration::from_millis(300),
      not_increase_if_inherent_loss_less_than_average_loss: true,
      not_use_acked_rate_in_alr: true,
      use_in_start_phase: true,
      min_num_observations: 3,
      lower_bound_by_acked_rate_factor: 1.0,
      hold_duration_factor: 2.0,
      use_byte_loss_rate: true,
      padding_duration: Duration::from_secs(2),
      bound_best_candidate: true,
      median_sending_rate_factor: 2.0,
    }
  }
}

impl LossBasedBweV2Config {
  /// Whether the configuration can run (libwebrtc's `IsConfigValid`): libwebrtc disables an
  /// estimator whose configuration is not; [`LossBasedBweV2::new`] refuses it.
  pub fn is_valid(&self) -> bool {
    let fraction = |value: f64| (0.0..1.0).contains(&value);
    self.bandwidth_rampup_upper_bound_factor > 1.0
            && self.bandwidth_rampup_upper_bound_factor_in_hold > 1.0
            && self.bandwidth_rampup_hold_threshold >= 0.0
            && self.rampup_acceleration_max_factor >= 0.0
            && !self.rampup_acceleration_maxout_time.is_zero()
            && self.candidate_factors.iter().all(|factor| *factor > 0.0)
            // At least one candidate other than the current estimate.
            && (self.append_acknowledged_rate_candidate
                || self.append_delay_based_estimate_candidate
                || self.candidate_factors.iter().any(|factor| *factor != 1.0))
            && self.higher_bandwidth_bias_factor >= 0.0
            && fraction(self.inherent_loss_lower_bound)
            && fraction(self.loss_threshold_of_high_bandwidth_preference)
            && self.bandwidth_preference_smoothing_factor > 0.0
            && self.bandwidth_preference_smoothing_factor <= 1.0
            && self.inherent_loss_upper_bound_bandwidth_balance > 0.0
            && self.inherent_loss_upper_bound_offset >= self.inherent_loss_lower_bound
            && self.inherent_loss_upper_bound_offset < 1.0
            && fraction(self.initial_inherent_loss_estimate)
            && self.newton_iterations > 0
            && self.newton_step_size > 0.0
            && !self.observation_duration_lower_bound.is_zero()
            && self.observation_window_size >= 2
            && fraction(self.sending_rate_smoothing_factor)
            && self.instant_upper_bound_temporal_weight_factor > 0.0
            && self.instant_upper_bound_temporal_weight_factor <= 1.0
            && self.instant_upper_bound_bandwidth_balance > 0.0
            && fraction(self.instant_upper_bound_loss_offset)
            && self.temporal_weight_factor > 0.0
            && self.temporal_weight_factor <= 1.0
            && self.bandwidth_backoff_lower_bound_factor <= 1.0
            && self.max_increase_factor > 0.0
            && !self.delayed_increase_window.is_zero()
            && self.min_num_observations > 0
            && self.lower_bound_by_acked_rate_factor >= 0.0
  }
}

/// The path's two parameters.
#[derive(Debug, Clone, Copy)]
struct ChannelParameters {
  inherent_loss: f64,
  /// Bits per second; not finite until the estimate is initialised.
  loss_limited_bandwidth: f64,
}

#[derive(Debug, Clone, Copy)]
struct Observation {
  num_packets: usize,
  num_lost_packets: usize,
  num_received_packets: usize,
  /// Bits per second.
  sending_rate: f64,
  /// Bytes.
  size: f64,
  lost_size: f64,
  id: usize,
}

#[derive(Debug, Clone, Default)]
struct PartialObservation {
  num_packets: usize,
  /// Lost packets by id, with their size: a later report of one received takes it out.
  lost_packets: BTreeMap<u64, usize>,
  size: usize,
}

#[derive(Debug, Clone, Copy)]
struct HoldInfo {
  timestamp: Option<Instant>,
  duration: Duration,
  /// Bits per second; infinite when no hold is in force.
  rate: f64,
}

impl HoldInfo {
  fn reset() -> Self {
    Self {
      timestamp: None,
      duration: INIT_HOLD_DURATION,
      rate: f64::INFINITY,
    }
  }
}

#[derive(Debug, Clone, Copy)]
struct PaddingInfo {
  padding_rate: f64,
  padding_timestamp: Option<Instant>,
}

impl Default for PaddingInfo {
  fn default() -> Self {
    Self {
      padding_rate: f64::NEG_INFINITY,
      padding_timestamp: None,
    }
  }
}

/// A loss-based bandwidth estimator after libwebrtc's `LossBasedBweV2` (see the module
/// documentation for the model, the attribution and the divergences).
///
/// Fed with every batch of per-packet feedback ([`update`](Self::update)), the delay-based
/// estimate of the same instant, and the acknowledged rate
/// ([`set_acknowledged_bitrate`](Self::set_acknowledged_bitrate)); its
/// [`bandwidth_estimate`](Self::bandwidth_estimate) is at most the delay-based estimate and is
/// what the sending rate is once [`is_ready`](Self::is_ready).
#[derive(Debug, Clone)]
pub struct LossBasedBweV2 {
  config: LossBasedBweV2Config,
  acknowledged_bitrate: Option<f64>,
  current_best_estimate: ChannelParameters,
  num_observations: usize,
  observations: Vec<Option<Observation>>,
  partial_observation: PartialObservation,
  last_send_time_most_recent_observation: Option<Instant>,
  last_time_estimate_reduced: Option<Instant>,
  cached_instant_upper_bound: Option<f64>,
  cached_instant_lower_bound: Option<f64>,
  instant_upper_bound_temporal_weights: Vec<f64>,
  temporal_weights: Vec<f64>,
  recovering_after_loss_timestamp: Option<Instant>,
  bandwidth_limit_in_current_window: f64,
  min_bitrate: f64,
  max_bitrate: f64,
  delay_based_estimate: f64,
  result_estimate: f64,
  result_state: LossBasedState,
  last_hold_info: HoldInfo,
  last_padding_info: PaddingInfo,
  average_reported_loss_ratio: f64,
  /// Whether ECN-CE marks are counted as packet loss (true under classic RFC 6679 ECN,
  /// false under L4S Prague where CE is handled separately by `PragueEcnController`).
  ce_as_loss: bool,
}

/// libwebrtc's `GetLossProbability`.
fn loss_probability(
  inherent_loss: f64,
  loss_limited_bandwidth: f64,
  sending_rate: f64,
) -> f64 {
  let inherent_loss = inherent_loss.clamp(0.0, 1.0);
  let mut probability = inherent_loss;
  if sending_rate.is_finite()
    && loss_limited_bandwidth.is_finite()
    && sending_rate > loss_limited_bandwidth
  {
    probability += (1.0 - inherent_loss)
      * (sending_rate - loss_limited_bandwidth)
      / sending_rate;
  }
  probability.clamp(1.0e-6, 1.0 - 1.0e-6)
}

fn kilobytes(bytes: f64) -> f64 {
  bytes / 1000.0
}

impl LossBasedBweV2 {
  /// An estimator with `config`, or `None` when the configuration is not valid
  /// ([`LossBasedBweV2Config::is_valid`]).
  pub fn new(config: LossBasedBweV2Config) -> Option<Self> {
    if !config.is_valid() {
      return None;
    }
    let window = config.observation_window_size;
    let temporal_weights = (0..window)
      .map(|i| config.temporal_weight_factor.powi(i as i32))
      .collect();
    let instant_upper_bound_temporal_weights = (0..window)
      .map(|i| {
        config
          .instant_upper_bound_temporal_weight_factor
          .powi(i as i32)
      })
      .collect();
    Some(Self {
      current_best_estimate: ChannelParameters {
        inherent_loss: config.initial_inherent_loss_estimate,
        loss_limited_bandwidth: f64::NEG_INFINITY,
      },
      observations: vec![None; window],
      temporal_weights,
      instant_upper_bound_temporal_weights,
      config,
      acknowledged_bitrate: None,
      num_observations: 0,
      partial_observation: PartialObservation::default(),
      last_send_time_most_recent_observation: None,
      last_time_estimate_reduced: None,
      cached_instant_upper_bound: None,
      cached_instant_lower_bound: None,
      recovering_after_loss_timestamp: None,
      bandwidth_limit_in_current_window: f64::INFINITY,
      min_bitrate: INITIAL_MIN_BITRATE,
      max_bitrate: f64::INFINITY,
      delay_based_estimate: f64::INFINITY,
      result_estimate: 0.0,
      result_state: LossBasedState::DelayBasedEstimate,
      last_hold_info: HoldInfo::reset(),
      last_padding_info: PaddingInfo::default(),
      average_reported_loss_ratio: 0.0,
      ce_as_loss: true,
    })
  }

  /// Configures whether ECN-CE marks are counted as packet loss (default `true`).
  /// Under L4S Prague (`EcnReaction::L4sPrague`), set this to `false` so CE marks are
  /// handled exclusively by [`crate::PragueEcnController`] without triggering classic
  /// loss backoff.
  pub fn set_ce_as_loss(&mut self, ce_as_loss: bool) {
    self.ce_as_loss = ce_as_loss;
  }

  /// The configuration it runs with.
  pub fn config(&self) -> &LossBasedBweV2Config {
    &self.config
  }

  /// Whether the estimate can be used: initialised, and at least
  /// [`min_num_observations`](LossBasedBweV2Config::min_num_observations) observations made.
  pub fn is_ready(&self) -> bool {
    self
      .current_best_estimate
      .loss_limited_bandwidth
      .is_finite()
      && self.num_observations >= self.config.min_num_observations
  }

  /// Whether it is ready and may be used in the start phase.
  pub fn ready_to_use_in_start_phase(&self) -> bool {
    self.is_ready() && self.config.use_in_start_phase
  }

  /// The loss-based estimate in bits per second: the delay-based estimate (infinite when there
  /// is none) until [`is_ready`](Self::is_ready).
  pub fn bandwidth_estimate(&self) -> f64 {
    if self.is_ready() {
      self.result_estimate
    } else {
      self.delay_based_estimate
    }
  }

  /// Where the estimate stands; [`LossBasedState::DelayBasedEstimate`] until it is ready.
  pub fn state(&self) -> LossBasedState {
    if self.is_ready() {
      self.result_state
    } else {
      LossBasedState::DelayBasedEstimate
    }
  }

  /// The loss of the recent observations, weighted to the newest (bytes, or packets with
  /// [`use_byte_loss_rate`](LossBasedBweV2Config::use_byte_loss_rate) off), the observations of
  /// the most and least loss left out once there are more than three.
  pub fn average_reported_loss_ratio(&self) -> f64 {
    self.average_reported_loss_ratio
  }

  /// The rate the path acknowledged, bits per second: the lower bound of the estimate, a
  /// candidate, and what an increase while loss-limited is a multiple of.
  pub fn set_acknowledged_bitrate(&mut self, acknowledged_bitrate: f64) {
    if acknowledged_bitrate.is_finite() {
      self.acknowledged_bitrate = Some(acknowledged_bitrate);
      self.calculate_instant_lower_bound();
    }
  }

  /// Sets the estimate (libwebrtc's `SetBandwidthEstimate`, which it uses in tests only): the
  /// result is `bandwidth_estimate`, not loss-limited.
  pub fn set_bandwidth_estimate(&mut self, bandwidth_estimate: f64) {
    if bandwidth_estimate.is_finite() {
      self.current_best_estimate.loss_limited_bandwidth = bandwidth_estimate;
      self.result_estimate = bandwidth_estimate;
      self.result_state = LossBasedState::DelayBasedEstimate;
    }
  }

  /// The range of the estimate, bits per second.
  pub fn set_min_max_bitrate(&mut self, min_bitrate: f64, max_bitrate: f64) {
    if min_bitrate.is_finite() {
      self.min_bitrate = min_bitrate;
      self.calculate_instant_lower_bound();
    }
    if max_bitrate.is_finite() {
      self.max_bitrate = max_bitrate;
    }
  }

  /// One batch of per-packet feedback, with the delay-based estimate of the same instant
  /// (bits per second; infinite for none) and whether the sender is application limited
  /// (libwebrtc's ALR). A packet counts as lost when it did not arrive or arrived marked
  /// ECN-CE. Feedback that completes no observation changes nothing.
  pub fn update(
    &mut self,
    reports: &[PacketReport],
    delay_based_estimate: f64,
    in_alr: bool,
  ) {
    self.delay_based_estimate = delay_based_estimate;
    if reports.is_empty() || !self.push_back_observation(reports) {
      return;
    }

    if !self
      .current_best_estimate
      .loss_limited_bandwidth
      .is_finite()
    {
      if !delay_based_estimate.is_finite() {
        return;
      }
      self.current_best_estimate.loss_limited_bandwidth = delay_based_estimate;
      self.result_estimate = delay_based_estimate;
      self.result_state = LossBasedState::DelayBasedEstimate;
    }
    let Some(last_send_time) = self.last_send_time_most_recent_observation
    else {
      return;
    };

    let mut best_candidate = self.current_best_estimate;
    let mut objective_max = f64::MIN;
    for mut candidate in self.candidates(in_alr) {
      self.newtons_method_update(&mut candidate);
      let objective = self.objective(&candidate);
      if objective > objective_max
        || (objective == objective_max
          && candidate.loss_limited_bandwidth
            > best_candidate.loss_limited_bandwidth)
      {
        objective_max = objective;
        best_candidate = candidate;
      }
    }
    if best_candidate.loss_limited_bandwidth
      < self.current_best_estimate.loss_limited_bandwidth
    {
      self.last_time_estimate_reduced = Some(last_send_time);
    }

    // No increase while the average loss is above the inherent loss the model found.
    if self.average_reported_loss_ratio > best_candidate.inherent_loss
      && self
        .config
        .not_increase_if_inherent_loss_less_than_average_loss
      && self.current_best_estimate.loss_limited_bandwidth
        < best_candidate.loss_limited_bandwidth
    {
      best_candidate.loss_limited_bandwidth =
        self.current_best_estimate.loss_limited_bandwidth;
    }

    if self.is_in_loss_limited_state() {
      // Within the delayed-increase window the increase is held to the window's limit.
      if let Some(recovering) = self.recovering_after_loss_timestamp
        && recovering + self.config.delayed_increase_window > last_send_time
        && best_candidate.loss_limited_bandwidth
          > self.bandwidth_limit_in_current_window
      {
        best_candidate.loss_limited_bandwidth =
          self.bandwidth_limit_in_current_window;
      }

      let increasing = self.is_estimate_increasing_when_loss_limited(
        self.current_best_estimate.loss_limited_bandwidth,
        best_candidate.loss_limited_bandwidth,
      );
      // An increase is bounded by a multiple of the acknowledged rate.
      if increasing && let Some(acknowledged) = self.acknowledged_bitrate {
        let mut rampup_factor = self.config.bandwidth_rampup_upper_bound_factor;
        if self.last_hold_info.rate.is_finite()
          && acknowledged
            < self.config.bandwidth_rampup_hold_threshold
              * self.last_hold_info.rate
        {
          rampup_factor =
            self.config.bandwidth_rampup_upper_bound_factor_in_hold;
        }
        best_candidate.loss_limited_bandwidth =
          self.current_best_estimate.loss_limited_bandwidth.max(
            best_candidate
              .loss_limited_bandwidth
              .min(rampup_factor * acknowledged),
          );
        // At least one bit per second more, so the state turns to increasing.
        if self.result_state == LossBasedState::Decreasing
          && best_candidate.loss_limited_bandwidth
            == self.current_best_estimate.loss_limited_bandwidth
        {
          best_candidate.loss_limited_bandwidth =
            self.current_best_estimate.loss_limited_bandwidth + 1.0;
        }
      }
    }

    let upper = self.instant_upper_bound();
    let lower = self.instant_lower_bound();
    let bounded = if self.delay_based_estimate.is_finite() {
      lower.max(
        best_candidate
          .loss_limited_bandwidth
          .min(upper)
          .min(self.delay_based_estimate),
      )
    } else {
      lower.max(best_candidate.loss_limited_bandwidth.min(upper))
    };
    if self.config.bound_best_candidate
      && bounded < best_candidate.loss_limited_bandwidth
    {
      // A lossy path caps the estimate at the instant upper bound; otherwise the delay-based
      // estimate or the maximum caps it.
      self.current_best_estimate.loss_limited_bandwidth = bounded;
      self.current_best_estimate.inherent_loss = 0.0;
    } else {
      self.current_best_estimate = best_candidate;
      if self.config.lower_bound_by_acked_rate_factor > 0.0 {
        self.current_best_estimate.loss_limited_bandwidth =
          self.current_best_estimate.loss_limited_bandwidth.max(lower);
      }
    }

    if self.result_state == LossBasedState::Decreasing
      && self
        .last_hold_info
        .timestamp
        .is_some_and(|until| until > last_send_time)
      && bounded < self.delay_based_estimate
    {
      // Held: not above the rate of the hold, which is not below the acknowledged rate.
      if self.config.lower_bound_by_acked_rate_factor > 0.0 {
        self.last_hold_info.rate = lower.max(self.last_hold_info.rate);
      }
      self.result_estimate = self.last_hold_info.rate.min(bounded);
      return;
    }

    if self
      .is_estimate_increasing_when_loss_limited(self.result_estimate, bounded)
      && self.can_keep_increasing_state(bounded)
      && bounded < self.delay_based_estimate
      && bounded < self.max_bitrate
    {
      if !self.config.padding_duration.is_zero()
        && bounded > self.last_padding_info.padding_rate
      {
        // A new padding duration starts.
        self.last_padding_info = PaddingInfo {
          padding_rate: bounded,
          padding_timestamp: Some(last_send_time),
        };
      }
      self.result_state = if self.config.padding_duration.is_zero() {
        LossBasedState::Increasing
      } else {
        LossBasedState::IncreaseUsingPadding
      };
    } else if bounded < self.delay_based_estimate && bounded < self.max_bitrate
    {
      if self.result_state != LossBasedState::Decreasing
        && self.config.hold_duration_factor > 0.0
      {
        log::debug!(
          "loss-based bwe: hold at {bounded:.0} bit/s for {:?}, average loss {:.3}",
          self.last_hold_info.duration,
          self.average_reported_loss_ratio
        );
        self.last_hold_info = HoldInfo {
          timestamp: Some(last_send_time + self.last_hold_info.duration),
          duration: MAX_HOLD_DURATION.min(
            self
              .last_hold_info
              .duration
              .mul_f64(self.config.hold_duration_factor),
          ),
          rate: bounded,
        };
      }
      self.last_padding_info = PaddingInfo::default();
      self.result_state = LossBasedState::Decreasing;
    } else {
      // The delay-based estimate works: the hold ends, so the estimate does not stay low.
      self.last_hold_info = HoldInfo::reset();
      self.last_padding_info = PaddingInfo::default();
      self.result_state = LossBasedState::DelayBasedEstimate;
    }
    self.result_estimate = bounded;

    if self.is_in_loss_limited_state()
      && self
        .recovering_after_loss_timestamp
        .is_none_or(|recovering| {
          recovering + self.config.delayed_increase_window < last_send_time
        })
    {
      self.bandwidth_limit_in_current_window =
        CONGESTION_CONTROLLER_MIN_BITRATE.max(
          self.current_best_estimate.loss_limited_bandwidth
            * self.config.max_increase_factor,
        );
      self.recovering_after_loss_timestamp = Some(last_send_time);
    }
  }

  fn is_estimate_increasing_when_loss_limited(
    &self,
    old: f64,
    new: f64,
  ) -> bool {
    (old < new
      || (old == new
        && matches!(
          self.result_state,
          LossBasedState::Increasing | LossBasedState::IncreaseUsingPadding
        )))
      && self.is_in_loss_limited_state()
  }

  fn is_in_loss_limited_state(&self) -> bool {
    self.result_state != LossBasedState::DelayBasedEstimate
  }

  fn can_keep_increasing_state(&self, estimate: f64) -> bool {
    if self.config.padding_duration.is_zero()
      || self.result_state != LossBasedState::IncreaseUsingPadding
    {
      return true;
    }
    // Keep padding for the padding duration, or while the estimate grows.
    let within = match (
      self.last_padding_info.padding_timestamp,
      self.last_send_time_most_recent_observation,
    ) {
      (Some(started), Some(last)) => {
        started + self.config.padding_duration >= last
      }
      _ => false,
    };
    within || self.last_padding_info.padding_rate < estimate
  }

  fn update_average_reported_loss_ratio(&mut self) {
    self.average_reported_loss_ratio = if self.config.use_byte_loss_rate {
      self.average_reported_byte_loss_ratio()
    } else {
      self.average_reported_packet_loss_ratio()
    };
  }

  fn observations(&self) -> impl Iterator<Item = &Observation> {
    self.observations.iter().flatten()
  }

  fn instant_weight(&self, observation: &Observation) -> f64 {
    self.instant_upper_bound_temporal_weights
      [(self.num_observations - 1) - observation.id]
  }

  fn temporal_weight(&self, observation: &Observation) -> f64 {
    self.temporal_weights[(self.num_observations - 1) - observation.id]
  }

  fn average_reported_packet_loss_ratio(&self) -> f64 {
    if self.num_observations == 0 {
      return 0.0;
    }
    let (mut packets, mut lost) = (0.0, 0.0);
    for observation in self.observations() {
      let weight = self.instant_weight(observation);
      packets += weight * observation.num_packets as f64;
      lost += weight * observation.num_lost_packets as f64;
    }
    lost / packets
  }

  /// The byte loss over the window, leaving out the observations of the most and the least
  /// loss (a spike) unless the most lossy one was sent at more than
  /// [`median_sending_rate_factor`](LossBasedBweV2Config::median_sending_rate_factor) times
  /// the median sending rate (a burst the path could not carry, which is not a spike).
  fn average_reported_byte_loss_ratio(&self) -> f64 {
    if self.num_observations == 0 {
      return 0.0;
    }
    let mut total = 0.0;
    let mut lost = 0.0;
    let mut min_loss_rate = 1.0;
    let mut max_loss_rate = 0.0;
    let (mut min_lost, mut max_lost) = (0.0, 0.0);
    let (mut min_size, mut max_size) = (0.0, 0.0);
    let mut send_rate_of_max_loss = 0.0;
    for observation in self.observations() {
      let weight = self.instant_weight(observation);
      total += weight * observation.size;
      lost += weight * observation.lost_size;
      let loss_rate = if observation.size == 0.0 {
        0.0
      } else {
        observation.lost_size / observation.size
      };
      if self.num_observations > 3 {
        if loss_rate > max_loss_rate {
          max_loss_rate = loss_rate;
          max_lost = weight * observation.lost_size;
          max_size = weight * observation.size;
          send_rate_of_max_loss = observation.sending_rate;
        }
        if loss_rate < min_loss_rate {
          min_loss_rate = loss_rate;
          min_lost = weight * observation.lost_size;
          min_size = weight * observation.size;
        }
      }
    }
    if self.median_sending_rate() * self.config.median_sending_rate_factor
      <= send_rate_of_max_loss
    {
      return lost / total;
    }
    if total == max_size + min_size {
      return lost / total;
    }
    (lost - min_lost - max_lost) / (total - max_size - min_size)
  }

  fn median_sending_rate(&self) -> f64 {
    let mut rates: Vec<f64> = self
      .observations()
      .map(|observation| observation.sending_rate)
      .filter(|rate| rate.is_finite() && *rate != 0.0)
      .collect();
    if rates.is_empty() {
      return 0.0;
    }
    rates.sort_by(f64::total_cmp);
    let n = rates.len();
    if n.is_multiple_of(2) {
      (rates[n / 2 - 1] + rates[n / 2]) / 2.0
    } else {
      rates[n / 2]
    }
  }

  fn candidate_bandwidth_upper_bound(&self) -> f64 {
    let mut upper = self.max_bitrate;
    if self.is_in_loss_limited_state()
      && self.bandwidth_limit_in_current_window.is_finite()
    {
      upper = self.bandwidth_limit_in_current_window;
    }
    let Some(acknowledged) = self.acknowledged_bitrate else {
      return upper;
    };
    if self.config.rampup_acceleration_max_factor > 0.0 {
      let maxout = self.config.rampup_acceleration_maxout_time;
      let since_reduced = match (
        self.last_send_time_most_recent_observation,
        self.last_time_estimate_reduced,
      ) {
        (Some(last), Some(reduced)) => last.saturating_duration_since(reduced),
        _ => maxout,
      }
      .min(maxout);
      let acceleration = self.config.rampup_acceleration_max_factor
        * since_reduced.as_secs_f64()
        / maxout.as_secs_f64();
      upper += acceleration * acknowledged;
    }
    upper
  }

  fn candidates(&self, in_alr: bool) -> Vec<ChannelParameters> {
    let best = self.current_best_estimate;
    let mut bandwidths: Vec<f64> = self
      .config
      .candidate_factors
      .iter()
      .map(|factor| factor * best.loss_limited_bandwidth)
      .collect();

    if let Some(acknowledged) = self.acknowledged_bitrate
      && self.config.append_acknowledged_rate_candidate
    {
      let padding_recently = !self.config.padding_duration.is_zero()
        && match (
          self.last_padding_info.padding_timestamp,
          self.last_send_time_most_recent_observation,
        ) {
          (Some(started), Some(last)) => {
            started + self.config.padding_duration >= last
          }
          _ => false,
        };
      if !(self.config.not_use_acked_rate_in_alr && in_alr) || padding_recently
      {
        bandwidths.push(
          acknowledged * self.config.bandwidth_backoff_lower_bound_factor,
        );
      }
    }

    if self.delay_based_estimate.is_finite()
      && self.config.append_delay_based_estimate_candidate
      && self.delay_based_estimate > best.loss_limited_bandwidth
    {
      bandwidths.push(self.delay_based_estimate);
    }

    if in_alr
      && self.config.append_upper_bound_candidate_in_alr
      && best.loss_limited_bandwidth > self.instant_upper_bound()
    {
      bandwidths.push(self.instant_upper_bound());
    }

    let upper = self.candidate_bandwidth_upper_bound();
    bandwidths
      .into_iter()
      .map(|bandwidth| {
        let mut candidate = best;
        candidate.loss_limited_bandwidth =
          bandwidth.min(best.loss_limited_bandwidth.max(upper));
        candidate.inherent_loss = self.feasible_inherent_loss(&candidate);
        candidate
      })
      .collect()
  }

  /// The first and second derivatives of the log-likelihood in the inherent loss.
  fn derivatives(&self, channel: &ChannelParameters) -> (f64, f64) {
    let (mut first, mut second) = (0.0, 0.0);
    for observation in self.observations() {
      let p = loss_probability(
        channel.inherent_loss,
        channel.loss_limited_bandwidth,
        observation.sending_rate,
      );
      let weight = self.temporal_weight(observation);
      let (lost, received) = if self.config.use_byte_loss_rate {
        (
          kilobytes(observation.lost_size),
          kilobytes(observation.size - observation.lost_size),
        )
      } else {
        (
          observation.num_lost_packets as f64,
          observation.num_received_packets as f64,
        )
      };
      first += weight * (lost / p - received / (1.0 - p));
      second -= weight * (lost / p.powi(2) + received / (1.0 - p).powi(2));
    }
    if second >= 0.0 {
      second = -1.0e-6;
    }
    (first, second)
  }

  fn feasible_inherent_loss(&self, channel: &ChannelParameters) -> f64 {
    channel
      .inherent_loss
      .max(self.config.inherent_loss_lower_bound)
      .min(self.inherent_loss_upper_bound(channel.loss_limited_bandwidth))
  }

  fn inherent_loss_upper_bound(&self, bandwidth: f64) -> f64 {
    if bandwidth == 0.0 {
      return 1.0;
    }
    (self.config.inherent_loss_upper_bound_offset
      + self.config.inherent_loss_upper_bound_bandwidth_balance / bandwidth)
      .min(1.0)
  }

  fn adjust_bias_factor(&self, loss_rate: f64, bias_factor: f64) -> f64 {
    let threshold = self.config.loss_threshold_of_high_bandwidth_preference;
    bias_factor * (threshold - loss_rate)
      / (self.config.bandwidth_preference_smoothing_factor
        + (threshold - loss_rate).abs())
  }

  fn high_bandwidth_bias(&self, bandwidth: f64) -> f64 {
    if !bandwidth.is_finite() {
      return 0.0;
    }
    let kbps = bandwidth / 1000.0;
    let loss = self.average_reported_loss_ratio;
    self.adjust_bias_factor(loss, self.config.higher_bandwidth_bias_factor)
      * kbps
      + self
        .adjust_bias_factor(loss, self.config.higher_log_bandwidth_bias_factor)
        * (1.0 + kbps).ln()
  }

  fn objective(&self, channel: &ChannelParameters) -> f64 {
    let bias = self.high_bandwidth_bias(channel.loss_limited_bandwidth);
    let mut objective = 0.0;
    for observation in self.observations() {
      let p = loss_probability(
        channel.inherent_loss,
        channel.loss_limited_bandwidth,
        observation.sending_rate,
      );
      let weight = self.temporal_weight(observation);
      if self.config.use_byte_loss_rate {
        objective += weight
          * (kilobytes(observation.lost_size) * p.ln()
            + kilobytes(observation.size - observation.lost_size)
              * (1.0 - p).ln());
        objective += weight * bias * kilobytes(observation.size);
      } else {
        objective += weight
          * (observation.num_lost_packets as f64 * p.ln()
            + observation.num_received_packets as f64 * (1.0 - p).ln());
        objective += weight * bias * observation.num_packets as f64;
      }
    }
    objective
  }

  fn sending_rate(&self, instantaneous: f64) -> f64 {
    if self.num_observations == 0 {
      return instantaneous;
    }
    let newest =
      (self.num_observations - 1) % self.config.observation_window_size;
    let previous =
      self.observations[newest].map_or(f64::NEG_INFINITY, |o| o.sending_rate);
    self.config.sending_rate_smoothing_factor * previous
      + (1.0 - self.config.sending_rate_smoothing_factor) * instantaneous
  }

  fn instant_upper_bound(&self) -> f64 {
    self.cached_instant_upper_bound.unwrap_or(self.max_bitrate)
  }

  fn calculate_instant_upper_bound(&mut self) {
    let mut limit = self.max_bitrate;
    if self.average_reported_loss_ratio
      > self.config.instant_upper_bound_loss_offset
    {
      limit = self.config.instant_upper_bound_bandwidth_balance
        / (self.average_reported_loss_ratio
          - self.config.instant_upper_bound_loss_offset);
    }
    self.cached_instant_upper_bound = Some(limit);
  }

  fn instant_lower_bound(&self) -> f64 {
    self.cached_instant_lower_bound.unwrap_or(0.0)
  }

  fn calculate_instant_lower_bound(&mut self) {
    let mut lower = 0.0f64;
    if let Some(acknowledged) = self.acknowledged_bitrate
      && self.config.lower_bound_by_acked_rate_factor > 0.0
    {
      lower = self.config.lower_bound_by_acked_rate_factor * acknowledged;
    }
    if self.min_bitrate.is_finite() {
      lower = lower.max(self.min_bitrate);
    }
    self.cached_instant_lower_bound = Some(lower);
  }

  fn newtons_method_update(&self, channel: &mut ChannelParameters) {
    if self.num_observations == 0 {
      return;
    }
    for _ in 0..self.config.newton_iterations {
      let (first, second) = self.derivatives(channel);
      channel.inherent_loss -= self.config.newton_step_size * first / second;
      channel.inherent_loss = self.feasible_inherent_loss(channel);
    }
  }

  /// Adds the batch to the partial observation, and closes it into an observation once it
  /// covers [`observation_duration_lower_bound`](LossBasedBweV2Config::observation_duration_lower_bound)
  /// of send time. Whether an observation was made.
  fn push_back_observation(&mut self, reports: &[PacketReport]) -> bool {
    let Some(first_send_time) =
      reports.iter().map(|report| report.departure).min()
    else {
      return false;
    };
    let last_send_time = reports
      .iter()
      .map(|report| report.departure)
      .max()
      .unwrap_or(first_send_time);
    self.partial_observation.num_packets += reports.len();
    for report in reports {
      let received =
        report.arrived && (!self.ce_as_loss || report.ecn != Ecn::Ce);
      if received {
        self.partial_observation.lost_packets.remove(&report.id);
      } else {
        self
          .partial_observation
          .lost_packets
          .insert(report.id, report.size);
      }
      self.partial_observation.size += report.size;
    }

    // The first report starts the first observation.
    let previous = *self
      .last_send_time_most_recent_observation
      .get_or_insert(first_send_time);
    let Some(duration) = last_send_time.checked_duration_since(previous) else {
      return false;
    };
    if duration.is_zero()
      || duration < self.config.observation_duration_lower_bound
    {
      return false;
    }
    self.last_send_time_most_recent_observation = Some(last_send_time);

    let partial = std::mem::take(&mut self.partial_observation);
    let num_lost_packets = partial.lost_packets.len();
    let instantaneous = partial.size as f64 * 8.0 / duration.as_secs_f64();
    let observation = Observation {
      num_packets: partial.num_packets,
      num_lost_packets,
      num_received_packets: partial
        .num_packets
        .saturating_sub(num_lost_packets),
      sending_rate: self.sending_rate(instantaneous),
      size: partial.size as f64,
      lost_size: partial.lost_packets.values().sum::<usize>() as f64,
      id: self.num_observations,
    };
    let slot = observation.id % self.config.observation_window_size;
    self.num_observations += 1;
    self.observations[slot] = Some(observation);

    self.update_average_reported_loss_ratio();
    self.calculate_instant_upper_bound();
    true
  }
}
