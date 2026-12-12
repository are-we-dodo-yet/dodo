//! L4S / Prague proportional ECN-CE congestion controller (RFC 9330, RFC 9331).
//!
//! Under classic RFC 6679 / RFC 3168 ECN (`EcnReaction::ClassicLoss`), any ECN-CE mark
//! triggers the same sharp backoff as packet loss. Under L4S (`EcnReaction::L4sPrague`),
//! the bottleneck marks ECT(1) packets proportionally to shallow queue buildup (DualPI2 /
//! FQ-CoDel L4S); the sender maintains an EWMA `alpha` of the CE marking fraction paced at
//! `max(rtt, 25 ms)` and applies a smooth, once-per-RTT multiplicative reduction
//! `1 - 0.5 * alpha` (bounded `>= 0.5`).

use std::time::Duration;
use std::time::Instant;

/// How GCC reacts to ECN Congestion Experienced (CE) marks reported in RFC 8888 CCFB or
/// RFC 6679 XR summaries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum EcnReaction {
  /// Treat CE marks identically to packet loss (RFC 6679 / RFC 3168, default for RFC profile).
  #[default]
  ClassicLoss,
  /// L4S / Prague proportional ECN-CE reaction (RFC 9330 / RFC 9331, `Chrome` profile).
  L4sPrague,
}

/// Tuning parameters for [`PragueEcnController`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PragueEcnConfig {
  /// EWMA gain `g` for the CE fraction estimate `alpha` (default `1/16 = 0.0625`).
  pub g: f64,
  /// Virtual RTT floor for pacing `alpha` updates and multiplicative reductions (default `25 ms`).
  pub virtual_rtt: Duration,
  /// Minimum multiplicative factor applied on a reduction (`1 - 0.5 * alpha >= min_factor`,
  /// default `0.5`).
  pub min_factor: f64,
}

impl Default for PragueEcnConfig {
  fn default() -> Self {
    Self {
      g: 1.0 / 16.0,
      virtual_rtt: Duration::from_millis(25),
      min_factor: 0.5,
    }
  }
}

/// Prague-style proportional ECN-CE rate controller.
#[derive(Debug, Clone)]
pub struct PragueEcnController {
  config: PragueEcnConfig,
  alpha: f64,
  acked_non_ce: u64,
  acked_ce: u64,
  last_alpha_update: Option<Instant>,
  last_reduction: Option<Instant>,
}

impl Default for PragueEcnController {
  fn default() -> Self {
    Self::new(PragueEcnConfig::default())
  }
}

impl PragueEcnController {
  /// Creates a new [`PragueEcnController`] with the given configuration.
  pub fn new(config: PragueEcnConfig) -> Self {
    Self {
      config,
      alpha: 0.0,
      acked_non_ce: 0,
      acked_ce: 0,
      last_alpha_update: None,
      last_reduction: None,
    }
  }

  /// Resets `alpha` and window counters (e.g. on network path change).
  pub fn reset(&mut self) {
    self.alpha = 0.0;
    self.acked_non_ce = 0;
    self.acked_ce = 0;
    self.last_alpha_update = None;
    self.last_reduction = None;
  }

  /// Current EWMA congestion fraction `alpha` in `[0.0, 1.0]`.
  pub fn alpha(&self) -> f64 {
    self.alpha
  }

  /// Feeds one feedback batch of ECN-capable packets (`non_ce` packets marked ECT(0)/ECT(1),
  /// `ce` packets marked ECN-CE) at `now` with current `rtt` and `current_bitrate` (bits/s).
  ///
  /// Returns `Some(new_target_bps)` when a paced proportional reduction should be applied,
  /// or `None` when no reduction is due (either no CE marks arrived or a reduction already
  /// ran within the current virtual RTT window).
  pub fn on_feedback(
    &mut self,
    now: Instant,
    non_ce: u64,
    ce: u64,
    rtt: Duration,
    current_bitrate: f64,
  ) -> Option<f64> {
    let total_batch = non_ce.saturating_add(ce);
    if total_batch == 0
      || !current_bitrate.is_finite()
      || current_bitrate <= 0.0
    {
      return None;
    }

    self.acked_non_ce = self.acked_non_ce.saturating_add(non_ce);
    self.acked_ce = self.acked_ce.saturating_add(ce);

    let rtt_virt = rtt.max(self.config.virtual_rtt);

    // Update EWMA `alpha` once per virtual RTT (or immediately on the very first CE mark
    // so the first reduction is non-zero).
    let alpha_due = match self.last_alpha_update {
      None => true,
      Some(last) => {
        now.saturating_duration_since(last) >= rtt_virt
          || (ce > 0 && self.alpha == 0.0)
      }
    };
    if alpha_due {
      let window_total = self.acked_non_ce.saturating_add(self.acked_ce);
      if window_total > 0 {
        let fraction = self.acked_ce as f64 / window_total as f64;
        self.alpha = ((1.0 - self.config.g) * self.alpha
          + self.config.g * fraction)
          .clamp(0.0, 1.0);
        self.acked_non_ce = 0;
        self.acked_ce = 0;
        self.last_alpha_update = Some(now);
      }
    }

    if ce == 0 {
      return None;
    }

    let reduction_due = match self.last_reduction {
      None => true,
      Some(last) => now.saturating_duration_since(last) >= rtt_virt,
    };
    if !reduction_due {
      return None;
    }

    self.last_reduction = Some(now);
    let factor = (1.0 - 0.5 * self.alpha).clamp(self.config.min_factor, 1.0);
    Some(current_bitrate * factor)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn low_ce_fraction_causes_gentle_proportional_reduction() {
    let mut ctrl = PragueEcnController::default();
    let t0 = Instant::now();
    // 5% CE marking (5 of 100 packets).
    let reduced = ctrl
      .on_feedback(t0, 95, 5, Duration::from_millis(30), 2_000_000.0)
      .expect("first CE triggers gentle reduction");
    // alpha = 0.0625 * 0.05 = 0.003125 -> factor ~ 0.9984 (well above classic 0.5..0.85)
    assert!(
      reduced > 1_900_000.0 && reduced < 2_000_000.0,
      "expected gentle reduction, got {reduced}"
    );
  }

  #[test]
  fn once_per_virtual_rtt_pacing_suppresses_intra_rtt_double_cuts() {
    let mut ctrl = PragueEcnController::default();
    let t0 = Instant::now();
    // RTT is 5 ms, so virtual RTT floor of 25 ms applies.
    let r1 =
      ctrl.on_feedback(t0, 50, 50, Duration::from_millis(5), 1_000_000.0);
    assert!(r1.is_some());
    // 10 ms later (< 25 ms virtual RTT): must not cut again.
    let r2 = ctrl.on_feedback(
      t0 + Duration::from_millis(10),
      50,
      50,
      Duration::from_millis(5),
      r1.unwrap(),
    );
    assert!(r2.is_none());
    // 25 ms later: allowed to cut again.
    let r3 = ctrl.on_feedback(
      t0 + Duration::from_millis(25),
      50,
      50,
      Duration::from_millis(5),
      r1.unwrap(),
    );
    assert!(r3.is_some());
  }

  #[test]
  fn sustained_100_percent_ce_stays_bounded_at_half() {
    let mut ctrl = PragueEcnController::default();
    let mut now = Instant::now();
    let mut rate = 2_000_000.0;
    for _ in 0..80 {
      now += Duration::from_millis(30);
      if let Some(next) =
        ctrl.on_feedback(now, 0, 100, Duration::from_millis(30), rate)
      {
        assert!(next >= rate * 0.5 - 1e-6);
        rate = next;
      }
    }
    assert!(ctrl.alpha() > 0.95);
  }

  #[test]
  fn zero_ce_decays_alpha_without_reducing_rate() {
    let mut ctrl = PragueEcnController::default();
    let mut now = Instant::now();
    let _ =
      ctrl.on_feedback(now, 0, 100, Duration::from_millis(30), 1_000_000.0);
    let peak_alpha = ctrl.alpha();
    assert!(peak_alpha > 0.0);
    for _ in 0..40 {
      now += Duration::from_millis(30);
      assert!(
        ctrl
          .on_feedback(now, 100, 0, Duration::from_millis(30), 1_000_000.0)
          .is_none()
      );
    }
    assert!(ctrl.alpha() < peak_alpha * 0.2);
  }
}
