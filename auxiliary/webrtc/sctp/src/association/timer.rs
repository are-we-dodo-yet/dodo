use std::time::Duration;
use std::time::Instant;

pub(crate) const ACK_INTERVAL: u64 = 200;
const MAX_INIT_RETRANS: usize = 8;
const PATH_MAX_RETRANS: usize = 5;
/// Association.Max.Retrans (RFC 9260 16).
const ASSOCIATION_MAX_RETRANS: usize = 10;
const NO_MAX_RETRANS: u16 = u16::MAX;
const TIMER_COUNT: usize = 9;

#[derive(Debug, Copy, Clone)]
/// Retransmission limits for the association's timers.
///
/// Each field caps how many times the corresponding timer may fire before the association is
/// abandoned. `Default` follows the RFC 9260 recommendations.
pub struct TimerConfig {
  /// How many times INIT may be retransmitted (T1-init) before the association fails.
  pub max_t1_init_retrans: usize,
  /// How many times COOKIE-ECHO may be retransmitted (T1-cookie).
  pub max_t1_cookie_retrans: usize,
  /// How many times SHUTDOWN (or SHUTDOWN ACK) may be retransmitted without a packet from
  /// the peer (T2-shutdown) before the association ends with
  /// [`AssociationError::TimedOut`](crate::AssociationError::TimedOut). Defaults to
  /// Association.Max.Retrans, 10 (RFC 9260 9.2).
  pub max_t2_shutdown_retrans: usize,
  /// How many consecutive T3-rtx expiries, with no new DATA acknowledged in between, are
  /// tolerated before the peer is declared unreachable and the association closes with
  /// [`AssociationError::TimedOut`](crate::AssociationError::TimedOut) (RFC 9260 8.1).
  ///
  /// An unanswered HEARTBEAT counts as one more.
  ///
  /// Defaults to Association.Max.Retrans, 10 (RFC 9260 16): with the RTO doubling up to
  /// RTO.Max that is about five minutes without an answer. `usize::MAX` never gives up and
  /// leaves the failure of the path to whatever runs underneath (ICE consent, for WebRTC).
  pub max_t3_rtx_retrans: usize,
  /// Not a limit of its own any more: a RE-CONFIG request (RFC 6525 5.1.1) is retransmitted
  /// until it is answered, its timer doubling up to RTO.Max, and each expiry that does not
  /// follow an "In progress" answer counts toward
  /// [`max_t3_rtx_retrans`](Self::max_t3_rtx_retrans), as an unanswered HEARTBEAT does.
  /// Past that limit the association ends with
  /// [`AssociationError::TimedOut`](crate::AssociationError::TimedOut).
  pub max_reconfig_retrans: usize,
  /// How many times a delayed SACK may be retransmitted.
  pub max_ack_retrans: usize,
}

impl Default for TimerConfig {
  fn default() -> Self {
    Self {
      max_t1_init_retrans: MAX_INIT_RETRANS,
      max_t1_cookie_retrans: MAX_INIT_RETRANS,
      max_t2_shutdown_retrans: ASSOCIATION_MAX_RETRANS,
      max_t3_rtx_retrans: ASSOCIATION_MAX_RETRANS,
      max_reconfig_retrans: PATH_MAX_RETRANS,
      max_ack_retrans: PATH_MAX_RETRANS,
    }
  }
}

#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq)]
pub(crate) enum Timer {
  T1Init = 0,
  T1Cookie = 1,
  T2Shutdown = 2,
  T3RTX = 3,
  Reconfig = 4,
  Ack = 5,
  /// How long an accepting association waits for the COOKIE ECHO. Its first expiry ends
  /// the association.
  HalfOpen = 6,
  /// T5-shutdown-guard (RFC 9260 9.2): bounds a graceful shutdown. Its first expiry aborts
  /// the association.
  T5ShutdownGuard = 7,
  /// The heartbeat timer (RFC 9260 8.3): the wait before a HEARTBEAT on an idle path, then
  /// the wait for its HEARTBEAT ACK.
  Heartbeat = 8,
}

impl Timer {
  pub(crate) const VALUES: [Self; TIMER_COUNT] = [
    Timer::T1Init,
    Timer::T1Cookie,
    Timer::T2Shutdown,
    Timer::T3RTX,
    Timer::Reconfig,
    Timer::Ack,
    Timer::HalfOpen,
    Timer::T5ShutdownGuard,
    Timer::Heartbeat,
  ];
}

/// A table of data associated with each distinct kind of `Timer`
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct TimerTable {
  data: [Option<Instant>; TIMER_COUNT],
  retrans: [u16; TIMER_COUNT],
  max_retrans: [u16; TIMER_COUNT],
  shutdown_interval: u32,
  reconfig_interval: u32,
  /// RTO.Max in milliseconds when non-zero, bounding the backoff of the timers
  /// that double their own interval.
  rto_max: u32,
  /// Bitmask of currently armed timers (`bit i` set iff `data[i].is_some()`), letting
  /// `next_timeout` inspect only active slots instead of scanning all 9 timers.
  active_mask: u16,
  /// T1-init and T1-cookie run on the path's RTO, which their expiries back off (RFC 9260
  /// 5.1 and 6.3.3 E2), instead of doubling an interval of their own.
  t1_follows_rto: bool,
}

impl TimerTable {
  pub fn new(time_config: TimerConfig) -> Self {
    let clamp = |v: usize| u16::try_from(v).unwrap_or(u16::MAX - 1);
    TimerTable {
      max_retrans: [
        clamp(time_config.max_t1_init_retrans), //T1Init
        clamp(time_config.max_t1_cookie_retrans), //T1Cookie
        clamp(time_config.max_t2_shutdown_retrans), //T2Shutdown
        clamp(time_config.max_t3_rtx_retrans),  //T3RTX
        clamp(time_config.max_reconfig_retrans), //Reconfig
        clamp(time_config.max_ack_retrans),     //Ack
        0,                                      //HalfOpen
        0,                                      //T5ShutdownGuard
        NO_MAX_RETRANS,                         //Heartbeat
      ],
      ..Default::default()
    }
  }

  /// Bounds the timers' backoff by `config.max` (RTO.Max) instead of the default 60 seconds.
  pub fn with_rto_config(mut self, config: RtoConfig) -> Self {
    let max = u32::try_from(config.max.as_millis())
      .unwrap_or(u32::MAX)
      .max(1);
    self.rto_max = max;
    self
  }

  /// T1-init and T1-cookie are started with the RTO the caller passes, which their
  /// expiries back off (`TransportConfig::with_handshake_timers_back_off_rto`), instead of
  /// doubling that interval by themselves.
  pub fn with_t1_following_rto(mut self, value: bool) -> Self {
    self.t1_follows_rto = value;
    self
  }

  fn effective_rto_max(&self) -> u64 {
    if self.rto_max == 0 {
      RTO_MAX
    } else {
      u64::from(self.rto_max)
    }
  }

  fn backoff(&self, interval: u64, n_rtos: usize) -> u64 {
    calculate_next_timeout(interval, n_rtos, self.effective_rto_max())
  }

  #[inline]
  pub fn set(&mut self, timer: Timer, time: Option<Instant>) {
    let idx = timer as usize;
    self.data[idx] = time;
    if time.is_some() {
      self.active_mask |= 1u16 << idx;
    } else {
      self.active_mask &= !(1u16 << idx);
    }
  }

  #[inline]
  pub fn get(&self, timer: Timer) -> Option<Instant> {
    self.data[timer as usize]
  }

  #[inline]
  pub fn next_timeout(&self) -> Option<Instant> {
    let mut mask = self.active_mask;
    if mask == 0 {
      return None;
    }
    let idx = mask.trailing_zeros() as usize;
    mask &= mask - 1;
    let mut min = self.data[idx]?;
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      if let Some(t) = self.data[idx]
        && t < min
      {
        min = t;
      }
    }
    Some(min)
  }

  fn control_interval(&mut self, timer: Timer) -> Option<&mut u32> {
    match timer {
      Timer::T2Shutdown => Some(&mut self.shutdown_interval),
      Timer::Reconfig => Some(&mut self.reconfig_interval),
      _ => None,
    }
  }

  pub fn start(&mut self, timer: Timer, now: Instant, interval: u64) {
    // T3 uses the destination's current RTO, which already includes backoff.
    // Successful DATA acknowledgments reset its error counter independently.
    let interval = if let Some(current) = self.control_interval(timer) {
      if *current == 0 {
        *current = u32::try_from(interval).unwrap_or(u32::MAX).max(1);
      }
      u64::from(*current)
    } else if matches!(
      timer,
      Timer::Ack | Timer::T3RTX | Timer::HalfOpen | Timer::T5ShutdownGuard
    ) || (self.t1_follows_rto
      && matches!(timer, Timer::T1Init | Timer::T1Cookie))
    {
      interval
    } else {
      self.backoff(interval, usize::from(self.retrans[timer as usize]))
    };

    let time = now + Duration::from_millis(interval);
    self.set(timer, Some(time));
  }

  /// Start an idle timer without hiding an unhandled expiration. A due
  /// deadline stays armed until timeout processing consumes it, unless an
  /// explicit protocol restart first clears it (for T3, acknowledgment of
  /// the earliest outstanding TSN under RFC 9260 section 6.3.2 R3).
  pub fn start_if_idle(&mut self, timer: Timer, now: Instant, interval: u64) {
    if self.data[timer as usize].is_none() {
      self.start(timer, now, interval);
    }
  }

  pub fn stop(&mut self, timer: Timer) {
    self.set(timer, None);
    self.reset_retrans(timer);
    if let Some(interval) = self.control_interval(timer) {
      *interval = 0;
    }
  }

  /// Counts a failure that is not this timer's own expiry against its limit (an
  /// unanswered HEARTBEAT counts with the T3-rtx expiries, RFC 9260 8.1). Returns whether
  /// the limit is passed.
  pub fn count_error(&mut self, timer: Timer) -> bool {
    let max = self.max_retrans[timer as usize];
    self.retrans[timer as usize] =
      self.retrans[timer as usize].saturating_add(1);
    max != NO_MAX_RETRANS && self.retrans[timer as usize] > max
  }

  /// How many times `timer` may expire before it fails.
  pub fn max_retrans(&self, timer: Timer) -> usize {
    let max = self.max_retrans[timer as usize];
    if max == NO_MAX_RETRANS {
      usize::MAX
    } else {
      usize::from(max)
    }
  }

  pub fn reset_retrans(&mut self, timer: Timer) {
    self.retrans[timer as usize] = 0;
  }

  pub fn is_expired(
    &mut self,
    timer: Timer,
    after: Instant,
  ) -> (bool, bool, usize) {
    let expired = self.data[timer as usize].is_some_and(|x| x <= after);
    let mut failure = false;
    let rto_max = self.effective_rto_max();
    if expired
      && let Some(interval) = self.control_interval(timer)
      && *interval != 0
    {
      let next = calculate_next_timeout(u64::from(*interval), 1, rto_max);
      *interval = u32::try_from(next).unwrap_or(u32::MAX).max(1);
    }
    if expired {
      let max = self.max_retrans[timer as usize];
      self.retrans[timer as usize] =
        self.retrans[timer as usize].saturating_add(1);
      if max != NO_MAX_RETRANS && self.retrans[timer as usize] > max {
        failure = true;
      }
    }

    (expired, failure, usize::from(self.retrans[timer as usize]))
  }
}

// RFC 9260 §16 recommends a one-second initial RTO.  This value is used by
// both T1-init and T1-cookie before an RTT measurement is available.
const RTO_INITIAL: u64 = 1000; // msec
const RTO_MIN: u64 = 1000; // msec
const RTO_MAX: u64 = 60000; // msec
/// G of RFC 9260 6.3.1: the granularity of the clock, in milliseconds.
const CLOCK_GRANULARITY: f64 = 1.0;
const RTO_ALPHA: u64 = 1;
const RTO_BETA: u64 = 2;
const RTO_BASE: u64 = 8;

/// RTO.Initial, RTO.Min and RTO.Max (RFC 9260 section 16), the bounds of the retransmission
/// timeout. `Default` is the RFC's recommended values: 1, 1 and 60 seconds.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RtoConfig {
  /// RTO.Initial: the RTO before a round trip was measured (and after a reset).
  pub initial: Duration,
  /// RTO.Min: the smallest RTO a measurement gives.
  pub min: Duration,
  /// RTO.Max: the largest RTO, measured or backed off.
  pub max: Duration,
}

impl Default for RtoConfig {
  fn default() -> Self {
    Self {
      initial: Duration::from_millis(RTO_INITIAL),
      min: Duration::from_millis(RTO_MIN),
      max: Duration::from_millis(RTO_MAX),
    }
  }
}

/// rtoManager manages Rtx timeout values.
/// This is an implementation of RFC 9260 sec 6.3.1.
#[derive(Debug)]
pub(crate) struct RtoManager {
  pub(crate) srtt: u64,
  pub(crate) rttvar: f64,
  pub(crate) rto: u64,
  pub(crate) no_update: bool,
  /// RTO.Initial, RTO.Min, RTO.Max in milliseconds.
  initial: u64,
  min: u64,
  max: u64,
}

impl Default for RtoManager {
  fn default() -> Self {
    RtoManager {
      srtt: 0,
      rttvar: 0.0,
      rto: 0,
      no_update: false,
      initial: RTO_INITIAL,
      min: RTO_MIN,
      max: RTO_MAX,
    }
  }
}

impl RtoManager {
  /// newRTOManager creates a new rtoManager.
  pub(crate) fn new() -> Self {
    Self::with_config(RtoConfig::default())
  }

  /// A manager whose RTO starts at `config.initial` and stays within `config.min` and
  /// `config.max` (each at least a millisecond, the maximum at least the minimum).
  pub(crate) fn with_config(config: RtoConfig) -> Self {
    let millis =
      |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1);
    let min = millis(config.min);
    let max = millis(config.max).max(min);
    let initial = millis(config.initial).clamp(min, max);
    RtoManager {
      rto: initial,
      initial,
      min,
      max,
      ..Default::default()
    }
  }

  /// set_new_rtt takes a newly measured RTT then adjust the RTO in msec.
  pub(crate) fn set_new_rtt(&mut self, rtt: u64) -> u64 {
    if self.no_update {
      return self.srtt;
    }

    if self.srtt == 0 {
      // First measurement
      self.srtt = rtt;
      self.rttvar = rtt as f64 / 2.0;
    } else {
      // Subsequent rtt measurement
      self.rttvar = ((RTO_BASE - RTO_BETA) as f64 * self.rttvar
        + RTO_BETA as f64 * (self.srtt as i64 - rtt as i64).abs() as f64)
        / RTO_BASE as f64;
      self.srtt =
        ((RTO_BASE - RTO_ALPHA) * self.srtt + RTO_ALPHA * rtt) / RTO_BASE;
    }

    // RFC 9260 6.3.1 G1: "Whenever RTTVAR is computed, if RTTVAR == 0, then adjust
    // RTTVAR <- G", the clock granularity: a millisecond here.
    if self.rttvar == 0.0 {
      self.rttvar = CLOCK_GRANULARITY;
    }

    self.rto =
      (self.srtt + (4.0 * self.rttvar) as u64).clamp(self.min, self.max);

    self.srtt
  }

  /// get_rto simply returns the current RTO in msec.
  pub(crate) fn get_rto(&self) -> u64 {
    self.rto
  }

  /// RFC 9260 6.3.3 E2: retain backoff until a new RTT measurement updates RTO.
  pub(crate) fn backoff(&mut self) {
    if !self.no_update {
      self.rto = self.rto.saturating_mul(2).min(self.max);
    }
  }

  /// reset resets the RTO variables to the initial values.
  pub(crate) fn reset(&mut self) {
    if self.no_update {
      return;
    }

    self.srtt = 0;
    self.rttvar = 0.0;
    self.rto = self.initial;
  }

  /// set RTO value for testing
  pub(crate) fn set_rto(&mut self, rto: u64, no_update: bool) {
    self.rto = rto;
    self.no_update = no_update;
  }
}

fn calculate_next_timeout(rto: u64, n_rtos: usize, rto_max: u64) -> u64 {
  // RFC 4096 sec 6.3.3.  Handle T3-rtx Expiration
  //   E2)  For the destination address for which the timer expires, set RTO
  //        <- RTO * 2 ("back off the timer").  The maximum value discussed
  //        in rule C7 above (RTO.max) may be used to provide an upper bound
  //        to this doubling operation.
  if n_rtos < 31 {
    std::cmp::min(rto << n_rtos, rto_max)
  } else {
    rto_max
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn rto_backoff_respects_pinned_rto() {
    let mut rto = RtoManager::new();
    rto.set_rto(1000, true);
    rto.backoff();
    assert_eq!(1000, rto.get_rto());
    rto.set_rto(1000, false);
    rto.backoff();
    assert_eq!(2000, rto.get_rto());
    rto.set_rto(RTO_MAX - 1, false);
    rto.backoff();
    assert_eq!(RTO_MAX, rto.get_rto());
  }

  #[test]
  fn rto_manager_uses_rfc9260_initial_rto() {
    assert_eq!(RTO_INITIAL, 1000);
    assert_eq!(RtoManager::new().get_rto(), RTO_INITIAL);
  }

  #[test]
  fn t1_init_starts_at_initial_rto_before_an_rtt_is_measured() {
    let now = Instant::now();
    let mut timers = TimerTable::new(TimerConfig::default());

    timers.start(Timer::T1Init, now, RtoManager::new().get_rto());

    assert_eq!(timers.next_timeout(), Some(now + Duration::from_secs(1)));
  }

  #[test]
  fn control_backoff_uses_one_interval_until_stopped() {
    for timer in [Timer::T2Shutdown, Timer::Reconfig] {
      let mut timers = TimerTable::new(TimerConfig {
        max_reconfig_retrans: usize::MAX,
        ..TimerConfig::default()
      });
      let mut now = Instant::now();
      // A new procedure uses the current RTO, including previous DATA
      // backoff. Later DATA RTT updates/backoffs cannot compound it.
      timers.start(timer, now, 8000);
      assert_eq!(Some(now + Duration::from_secs(8)), timers.get(timer));
      for interval in [16, 32, 60, 60] {
        now = timers.get(timer).unwrap();
        assert_eq!((true, false), {
          let (expired, failed, _) = timers.is_expired(timer, now);
          (expired, failed)
        });
        timers.set(timer, None);
        for data_rto in [60_000, 1000] {
          timers.start(timer, now, data_rto);
          assert_eq!(
            Some(now + Duration::from_secs(interval)),
            timers.get(timer)
          );
        }
      }
      timers.stop(timer);
      timers.start(timer, now, 3000);
      assert_eq!(Some(now + Duration::from_secs(3)), timers.get(timer));
      assert_eq!((false, false, 0), timers.is_expired(timer, now));
    }
  }
}
