//! libwebrtc-style Trendline linear-regression delay-gradient estimator.
//!
//! Replaces the draft GCC Kalman filter when [`DelayEstimator::Trendline`] is selected
//! (e.g. under the `Chrome` behaviour profile). Accumulates inter-group arrival delay
//! deltas, smooths them exponentially, computes the ordinary least-squares (OLS) slope
//! over a sliding window of `(arrival_time_ms, smoothed_delay_ms)` pairs, and classifies
//! the path as [`Usage::Normal`], [`Usage::Over`], or [`Usage::Under`] against an adaptive
//! threshold with 10 ms overuse hysteresis.

use std::collections::VecDeque;

use super::overuse::Usage;

/// Delay-gradient estimator algorithm used by GCC.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DelayEstimator {
  /// Draft `draft-ietf-rmcat-gcc-02` Kalman filter + overuse detector (default, RFC profile).
  #[default]
  Kalman,
  /// libwebrtc linear-regression Trendline filter + adaptive threshold (`Chrome` profile).
  Trendline,
}

/// Configuration for [`TrendlineEstimator`], defaulting to libwebrtc's GoogCC constants.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrendlineConfig {
  /// Sliding window length for OLS regression (default `20`).
  pub window_size: usize,
  /// Exponential smoothing coefficient for accumulated delay (default `0.9`).
  pub smoothing_coef: f64,
  /// Gain applied to the scaled regression slope before threshold comparison (default `4.0`).
  pub threshold_gain: f64,
  /// Upward adaptive threshold gain (default `0.0087`).
  pub k_up: f64,
  /// Downward adaptive threshold gain (default `0.039`).
  pub k_down: f64,
  /// Initial adaptive threshold in milliseconds (default `12.5`).
  pub initial_threshold: f64,
  /// Minimum adaptive threshold in milliseconds (default `6.0`).
  pub min_threshold: f64,
  /// Maximum adaptive threshold in milliseconds (default `600.0`).
  pub max_threshold: f64,
  /// Minimum duration (ms) the modified trend must stay above threshold before declaring
  /// [`Usage::Over`] (default `10.0`).
  pub overuse_time_ms: f64,
  /// Maximum time step (ms) used when adapting the threshold (default `100.0`).
  pub max_delta_ms: f64,
  /// Gap (ms) between updates beyond which the estimator resets (default `2000.0`).
  pub reset_gap_ms: f64,
}

impl Default for TrendlineConfig {
  fn default() -> Self {
    Self {
      window_size: 20,
      smoothing_coef: 0.9,
      threshold_gain: 4.0,
      k_up: 0.0087,
      k_down: 0.039,
      initial_threshold: 12.5,
      min_threshold: 6.0,
      max_threshold: 600.0,
      overuse_time_ms: 10.0,
      max_delta_ms: 100.0,
      reset_gap_ms: 2000.0,
    }
  }
}

/// Maximum number of delay-gradient deltas used to scale the slope (matches libwebrtc's
/// `kMinNumDeltas = 60`).
const MAX_NUM_DELTAS: u32 = 60;
/// Maximum delta above the threshold for which adaptive threshold updates are applied
/// (libwebrtc `kMaxAdaptOffsetMs = 15.0`).
const MAX_ADAPT_OFFSET_MS: f64 = 15.0;

/// Linear-regression delay-gradient trendline estimator and overuse detector.
#[derive(Debug, Clone)]
pub struct TrendlineEstimator {
  config: TrendlineConfig,
  num_of_deltas: u32,
  first_arrival_time_ms: Option<f64>,
  accumulated_delay: f64,
  smoothed_delay: f64,
  delay_hist: VecDeque<(f64, f64)>,
  threshold: f64,
  last_update_ms: Option<f64>,
  prev_trend: f64,
  time_over_using: f64,
  overuse_counter: u32,
  hypothesis: Usage,
}

impl Default for TrendlineEstimator {
  fn default() -> Self {
    Self::new(TrendlineConfig::default())
  }
}

impl TrendlineEstimator {
  /// Creates a new [`TrendlineEstimator`] with the given configuration.
  pub fn new(config: TrendlineConfig) -> Self {
    let window = config.window_size.max(2);
    Self {
      config: TrendlineConfig {
        window_size: window,
        ..config
      },
      num_of_deltas: 0,
      first_arrival_time_ms: None,
      accumulated_delay: 0.0,
      smoothed_delay: 0.0,
      delay_hist: VecDeque::with_capacity(window),
      threshold: config.initial_threshold,
      last_update_ms: None,
      prev_trend: 0.0,
      time_over_using: -1.0,
      overuse_counter: 0,
      hypothesis: Usage::Normal,
    }
  }

  /// Resets the accumulated delay history and overuse state (e.g. on path change or
  /// feedback gap exceeding `reset_gap_ms`).
  pub fn reset(&mut self) {
    self.num_of_deltas = 0;
    self.first_arrival_time_ms = None;
    self.accumulated_delay = 0.0;
    self.smoothed_delay = 0.0;
    self.delay_hist.clear();
    self.threshold = self.config.initial_threshold;
    self.last_update_ms = None;
    self.prev_trend = 0.0;
    self.time_over_using = -1.0;
    self.overuse_counter = 0;
    self.hypothesis = Usage::Normal;
  }

  /// Current network usage classification.
  pub fn usage(&self) -> Usage {
    self.hypothesis
  }

  /// Current adaptive threshold in milliseconds.
  pub fn threshold_ms(&self) -> f64 {
    self.threshold
  }

  /// Updates the estimator with one inter-group delay measurement:
  /// - `recv_delta_ms`: inter-group arrival delta in ms
  /// - `send_delta_ms`: inter-group departure delta in ms
  /// - `arrival_time_ms`: receiver arrival time of the group in ms (monotonic)
  pub fn update(
    &mut self,
    recv_delta_ms: f64,
    send_delta_ms: f64,
    arrival_time_ms: f64,
  ) -> Usage {
    if let Some(last) = self.last_update_ms
      && arrival_time_ms - last > self.config.reset_gap_ms
    {
      self.reset();
    }

    let delta_ms = recv_delta_ms - send_delta_ms;
    self.num_of_deltas = self.num_of_deltas.saturating_add(1).min(1000);

    let first = *self.first_arrival_time_ms.get_or_insert(arrival_time_ms);
    let relative_arrival_ms = arrival_time_ms - first;

    self.accumulated_delay += delta_ms;
    self.smoothed_delay = self.config.smoothing_coef * self.smoothed_delay
      + (1.0 - self.config.smoothing_coef) * self.accumulated_delay;

    if self.delay_hist.len() == self.config.window_size {
      self.delay_hist.pop_front();
    }
    self
      .delay_hist
      .push_back((relative_arrival_ms, self.smoothed_delay));

    let trend = if self.delay_hist.len() == self.config.window_size {
      self.linear_fit_slope().unwrap_or(self.prev_trend)
    } else {
      self.prev_trend
    };

    self.detect(trend, send_delta_ms, arrival_time_ms);
    self.hypothesis
  }

  fn linear_fit_slope(&self) -> Option<f64> {
    let n = self.delay_hist.len() as f64;
    if n < 2.0 {
      return None;
    }
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    for &(x, y) in &self.delay_hist {
      sum_x += x;
      sum_y += y;
    }
    let x_avg = sum_x / n;
    let y_avg = sum_y / n;

    let mut numerator = 0.0;
    let mut denominator = 0.0;
    for &(x, y) in &self.delay_hist {
      let dx = x - x_avg;
      numerator += dx * (y - y_avg);
      denominator += dx * dx;
    }
    if denominator == 0.0 {
      None
    } else {
      Some(numerator / denominator)
    }
  }

  fn detect(&mut self, trend: f64, ts_delta_ms: f64, now_ms: f64) {
    if self.num_of_deltas < 2 {
      self.hypothesis = Usage::Normal;
      self.last_update_ms = Some(now_ms);
      return;
    }

    let modified_trend = f64::from(self.num_of_deltas.min(MAX_NUM_DELTAS))
      * trend
      * self.config.threshold_gain;

    if modified_trend > self.threshold {
      if self.time_over_using < 0.0 {
        self.time_over_using = ts_delta_ms / 2.0;
      } else {
        self.time_over_using += ts_delta_ms;
      }
      self.overuse_counter += 1;
      if self.time_over_using > self.config.overuse_time_ms
        && self.overuse_counter > 1
        && trend >= self.prev_trend
      {
        self.time_over_using = 0.0;
        self.overuse_counter = 0;
        self.hypothesis = Usage::Over;
      }
    } else if modified_trend < -self.threshold {
      self.time_over_using = -1.0;
      self.overuse_counter = 0;
      self.hypothesis = Usage::Under;
    } else {
      self.time_over_using = -1.0;
      self.overuse_counter = 0;
      self.hypothesis = Usage::Normal;
    }

    self.prev_trend = trend;
    self.update_threshold(modified_trend, now_ms);
  }

  fn update_threshold(&mut self, modified_trend: f64, now_ms: f64) {
    let Some(last) = self.last_update_ms else {
      self.last_update_ms = Some(now_ms);
      return;
    };

    if modified_trend.abs() > self.threshold + MAX_ADAPT_OFFSET_MS {
      self.last_update_ms = Some(now_ms);
      return;
    }

    let k = if modified_trend.abs() < self.threshold {
      self.config.k_down
    } else {
      self.config.k_up
    };
    let time_delta_ms = (now_ms - last).clamp(0.0, self.config.max_delta_ms);
    self.threshold +=
      k * (modified_trend.abs() - self.threshold) * time_delta_ms;
    self.threshold = self
      .threshold
      .clamp(self.config.min_threshold, self.config.max_threshold);
    self.last_update_ms = Some(now_ms);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn steady_path_stays_normal() {
    let mut est = TrendlineEstimator::default();
    let mut arrival = 100.0;
    for _ in 0..80 {
      arrival += 20.0;
      let usage = est.update(20.0, 20.0, arrival);
      assert_eq!(usage, Usage::Normal);
    }
  }

  #[test]
  fn growing_queue_triggers_overuse_and_draining_triggers_underuse() {
    let mut est = TrendlineEstimator::default();
    let mut arrival = 100.0;
    let mut saw_over = false;
    for _ in 0..80 {
      // Queue grows by 4 ms every 20 ms send interval.
      arrival += 24.0;
      if est.update(24.0, 20.0, arrival) == Usage::Over {
        saw_over = true;
      }
    }
    assert!(saw_over, "sustained queue growth must declare Over");

    let mut saw_under = false;
    for _ in 0..80 {
      // Queue drains by 5 ms every 20 ms send interval.
      arrival += 15.0;
      if est.update(15.0, 20.0, arrival) == Usage::Under {
        saw_under = true;
      }
    }
    assert!(saw_under, "sustained queue draining must declare Under");
  }

  #[test]
  fn single_spike_does_not_declare_overuse() {
    let mut est = TrendlineEstimator::default();
    let mut arrival = 100.0;
    for _ in 0..30 {
      arrival += 20.0;
      assert_eq!(est.update(20.0, 20.0, arrival), Usage::Normal);
    }
    // One isolated late packet group.
    arrival += 60.0;
    assert_ne!(est.update(60.0, 20.0, arrival), Usage::Over);
  }

  #[test]
  fn threshold_clamps_and_resets_after_two_second_gap() {
    let mut est = TrendlineEstimator::default();
    let mut arrival = 100.0;
    for _ in 0..100 {
      arrival += 20.0;
      est.update(20.0, 20.0, arrival);
    }
    assert!(est.threshold_ms() >= 6.0 && est.threshold_ms() <= 12.5);

    // Gap > 2000 ms resets threshold back to initial 12.5 ms.
    arrival += 2500.0;
    est.update(20.0, 20.0, arrival);
    assert!((est.threshold_ms() - 12.5).abs() < 1e-6);
  }
}
