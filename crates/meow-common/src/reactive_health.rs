//! Per-node reactive health telemetry: asymmetric EWMA latency, baseline RTT
//! spike detection, rolling loss/timeout rate, TLS/QUIC handshake stability,
//! and exponential-backoff reactive cooldown.
//!
//! Owned by [`crate::ProxyHealth`] so health probes (`record_delay`) and live
//! group dials (`record_dial_success` / `record_dial_failure`) feed one shared
//! signal per proxy node without altering raw [`crate::ProxyHealth::last_delay`]
//! or [`crate::ProxyHealth::delay_history`] (preserving Clash API parity).

use crate::adapter::NodeHintSlot;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use xcommon::hints::effective_delay_ms;

/// EWMA smoothing factor for moderate upward latency increases (smooths single
/// jitter micro-spikes without flapping).
const EWMA_ALPHA_UP: f64 = 0.35;
/// EWMA smoothing factor when latency improves (converges quickly downward and
/// respects mihomo tolerance transitions).
const EWMA_ALPHA_DOWN: f64 = 0.75;
/// Fast-track EWMA factor when a sharp RTT spike is detected.
const EWMA_ALPHA_SPIKE: f64 = 0.85;

/// Slow-moving baseline RTT adaptation rates.
const BASELINE_ALPHA_DOWN: f64 = 0.25;
const BASELINE_ALPHA_UP: f64 = 0.05;

/// Sharp RTT spike thresholds relative to baseline: both ratio and absolute
/// jump must be exceeded so small absolute jitter on low-ping links (e.g.
/// 10 ms -> 30 ms) is smoothed rather than treated as a sudden outage.
const SPIKE_RATIO: f64 = 2.5;
const SPIKE_DELTA_MS: f64 = 150.0;
/// Fallback spike threshold for a live dial when no probe baseline exists yet.
const UNPROBED_DIAL_SPIKE_MS: u32 = 1500;
/// Duration a detected RTT spike keeps its reactive penalty active unless
/// cleared earlier by a healthy sample.
const SPIKE_COOLDOWN: Duration = Duration::from_secs(10);

/// Rolling outcome window size (bitmask capacity in `u16`).
const WINDOW_CAPACITY: u8 = 16;
/// Minimum rolling outcomes before soft timeout/generic loss-rate penalties
/// activate (preserves mihomo's 5-failure escalation contract while catching
/// sustained partial loss that never hits 5 consecutive failures).
const MIN_LOSS_SAMPLES: u8 = 5;
/// Sustained loss rate threshold that marks a node reactively degraded.
const DEGRADED_LOSS_RATE: f64 = 0.30;
/// Handshake failure rate threshold that marks a node reactively degraded.
const DEGRADED_HANDSHAKE_RATE: f64 = 0.25;

/// Base exponential backoff for immediate hard-failure cooldown (2s -> 4s -> 8s -> 16s -> 30s).
const COOLDOWN_BASE_SECS: u64 = 2;
const COOLDOWN_MAX_SECS: u64 = 30;
/// Consecutive healthy outcomes required to clear an active hard-failure
/// cooldown early (recovery hysteresis against flapping nodes).
const RECOVERY_SUCCESSES: u32 = 2;

/// Idle expiry for rolling failure/handshake windows so ancient failures do
/// not permanently penalize an idle node.
const OUTCOME_STALE_AGE: Duration = Duration::from_secs(60);

/// Score penalty (ms) while a node is in active hard-failure cooldown.
const COOLDOWN_PENALTY_MS: f64 = 10_000.0;

/// Classification of a non-exempt dial failure for reactive group switching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialFailureKind {
    /// TLS / QUIC / REALITY / protocol handshake or proxy auth failure.
    Handshake,
    /// Hard transport disconnect (connection refused, reset, aborted, broken
    /// pipe, unexpected EOF, host/network unreachable).
    HardDisconnect,
    /// Dial or connect timeout.
    Timeout,
    /// Other non-exempt proxy/transport error.
    Generic,
}

#[derive(Debug, Default)]
struct ReactiveState {
    ewma_ms: Option<f64>,
    baseline_ms: Option<f64>,
    sample_count: u32,

    spike_until: Option<Instant>,
    spike_penalty_ms: f64,

    /// Last `WINDOW_CAPACITY` outcomes: bit=1 means failure, bit=0 means success.
    outcome_bits: u16,
    outcome_count: u8,
    last_outcome_at: Option<Instant>,

    /// Last `WINDOW_CAPACITY` handshake-relevant outcomes: bit=1 means handshake failure.
    handshake_bits: u16,
    handshake_count: u8,
    last_handshake_at: Option<Instant>,

    consecutive_failures: u32,
    consecutive_successes: u32,
    cooldown_until: Option<Instant>,
}

impl ReactiveState {
    fn expire_stale_windows(&mut self, now: Instant) {
        if self
            .last_outcome_at
            .is_some_and(|at| now.saturating_duration_since(at) > OUTCOME_STALE_AGE)
        {
            self.outcome_bits = 0;
            self.outcome_count = 0;
            self.last_outcome_at = None;
        }
        if self
            .last_handshake_at
            .is_some_and(|at| now.saturating_duration_since(at) > OUTCOME_STALE_AGE)
        {
            self.handshake_bits = 0;
            self.handshake_count = 0;
            self.last_handshake_at = None;
        }
    }

    fn push_outcome(&mut self, ok: bool, now: Instant) {
        self.expire_stale_windows(now);
        self.outcome_bits = (self.outcome_bits << 1) | u16::from(!ok);
        if self.outcome_count < WINDOW_CAPACITY {
            self.outcome_count += 1;
        }
        self.last_outcome_at = Some(now);
    }

    fn push_handshake(&mut self, ok: bool, now: Instant) {
        self.expire_stale_windows(now);
        self.handshake_bits = (self.handshake_bits << 1) | u16::from(!ok);
        if self.handshake_count < WINDOW_CAPACITY {
            self.handshake_count += 1;
        }
        self.last_handshake_at = Some(now);
    }

    fn loss_rate_at(&self, now: Instant) -> (u8, f64) {
        if self.outcome_count == 0
            || self
                .last_outcome_at
                .is_some_and(|at| now.saturating_duration_since(at) > OUTCOME_STALE_AGE)
        {
            return (0, 0.0);
        }
        let mask = window_mask(self.outcome_count);
        let failures = (self.outcome_bits & mask).count_ones();
        (
            self.outcome_count,
            f64::from(failures) / f64::from(self.outcome_count),
        )
    }

    fn handshake_stats_at(&self, now: Instant) -> (u8, u32, f64) {
        if self.handshake_count == 0
            || self
                .last_handshake_at
                .is_some_and(|at| now.saturating_duration_since(at) > OUTCOME_STALE_AGE)
        {
            return (0, 0, 0.0);
        }
        let mask = window_mask(self.handshake_count);
        let failures = (self.handshake_bits & mask).count_ones();
        (
            self.handshake_count,
            failures,
            f64::from(failures) / f64::from(self.handshake_count),
        )
    }

    fn in_cooldown_at(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }

    fn in_spike_at(&self, now: Instant) -> bool {
        self.spike_until.is_some_and(|until| now < until)
    }

    fn active_spike_penalty_at(&self, now: Instant) -> f64 {
        let Some(until) = self.spike_until else {
            return 0.0;
        };
        if now >= until || self.spike_penalty_ms <= 0.0 {
            return 0.0;
        }
        let remaining = until.saturating_duration_since(now).as_secs_f64();
        let frac = (remaining / SPIKE_COOLDOWN.as_secs_f64()).clamp(0.0, 1.0);
        self.spike_penalty_ms * frac
    }

    fn trigger_spike(&mut self, sample: f64, baseline: f64, now: Instant) {
        let prev = self.ewma_ms.unwrap_or(baseline);
        self.ewma_ms = Some(EWMA_ALPHA_SPIKE * sample + (1.0 - EWMA_ALPHA_SPIKE) * prev);
        self.spike_until = Some(now + SPIKE_COOLDOWN);
        self.spike_penalty_ms = (sample - baseline).max(0.0) * 0.5;
        self.consecutive_successes = 0;
    }

    fn arm_cooldown(&mut self, now: Instant) {
        let shift = self.consecutive_failures.saturating_sub(1).min(4);
        let secs = (COOLDOWN_BASE_SECS << shift).min(COOLDOWN_MAX_SECS);
        self.cooldown_until = Some(now + Duration::from_secs(secs));
    }

    fn note_healthy_progress(&mut self, now: Instant) {
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);
        self.consecutive_failures = 0;
        if self.consecutive_successes >= RECOVERY_SUCCESSES {
            self.cooldown_until = None;
            self.handshake_bits = 0;
            self.handshake_count = 0;
            self.last_handshake_at = None;
        } else if self.cooldown_until.is_some_and(|u| now >= u) {
            self.cooldown_until = None;
        }
    }
}

#[inline]
fn window_mask(count: u8) -> u16 {
    if count >= 16 {
        u16::MAX
    } else if count == 0 {
        0
    } else {
        (1u16 << count) - 1
    }
}

#[inline]
fn is_sharp_spike(sample_ms: f64, baseline_ms: f64) -> bool {
    sample_ms >= baseline_ms * SPIKE_RATIO && (sample_ms - baseline_ms) >= SPIKE_DELTA_MS
}

/// Per-node reactive health tracker embedded inside [`crate::ProxyHealth`].
#[derive(Default)]
pub struct ReactiveHealth {
    state: RwLock<ReactiveState>,
}

impl ReactiveHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a probe delay measurement (`0` means probe failed).
    pub fn record_probe_delay(&self, delay_ms: u16) {
        self.record_probe_delay_at(delay_ms, Instant::now());
    }

    pub fn record_probe_delay_at(&self, delay_ms: u16, now: Instant) {
        let mut s = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if delay_ms == 0 {
            // A failed probe is not a lost live connection: it already shows
            // as a dead per-URL state (`alive_for_url`), which is what
            // mihomo's groups act on. Counting it in the rolling loss
            // window would keep a member that has since recovered
            // "degraded" until five newer dials dilute it, so a fallback
            // group would stay off its first member for them.
            s.consecutive_successes = 0;
            s.consecutive_failures = s.consecutive_failures.saturating_add(1);
            return;
        }
        let sample = f64::from(delay_ms);
        match (s.ewma_ms, s.baseline_ms) {
            (None, _) | (_, None) => {
                s.ewma_ms = Some(sample);
                s.baseline_ms = Some(sample);
                s.note_healthy_progress(now);
            }
            (Some(ewma), Some(baseline)) => {
                if is_sharp_spike(sample, baseline) {
                    s.trigger_spike(sample, baseline, now);
                } else {
                    let alpha = if sample < ewma {
                        EWMA_ALPHA_DOWN
                    } else {
                        EWMA_ALPHA_UP
                    };
                    s.ewma_ms = Some(alpha * sample + (1.0 - alpha) * ewma);
                    let b_alpha = if sample < baseline {
                        BASELINE_ALPHA_DOWN
                    } else {
                        BASELINE_ALPHA_UP
                    };
                    let new_baseline = b_alpha * sample + (1.0 - b_alpha) * baseline;
                    s.baseline_ms = Some(new_baseline);
                    if sample <= new_baseline * 1.5 + 30.0 {
                        s.spike_until = None;
                        s.spike_penalty_ms = 0.0;
                    }
                    s.note_healthy_progress(now);
                }
            }
        }
        s.sample_count = s.sample_count.saturating_add(1);
    }

    /// Record a successful live dial, optionally with its measured duration.
    ///
    /// Fast pooled/multiplexed dials do not overwrite HTTP-probe EWMA, but a
    /// sudden dial-time spike above the node's baseline triggers reactive
    /// switching immediately without waiting for the next `url-test` interval.
    pub fn record_dial_success(&self, dial_ms: Option<u32>) {
        self.record_dial_success_at(dial_ms, Instant::now());
    }

    pub fn record_dial_success_at(&self, dial_ms: Option<u32>, now: Instant) {
        let mut s = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ms) = dial_ms {
            let sample = f64::from(ms);
            if let Some(baseline) = s.baseline_ms {
                if is_sharp_spike(sample, baseline) {
                    s.trigger_spike(sample, baseline, now);
                    return;
                }
                if s.spike_until.is_some() && sample <= baseline * 1.5 + 30.0 {
                    s.spike_until = None;
                    s.spike_penalty_ms = 0.0;
                }
            } else if ms >= UNPROBED_DIAL_SPIKE_MS {
                s.trigger_spike(sample, 100.0, now);
                return;
            }
        }
        s.push_outcome(true, now);
        s.push_handshake(true, now);
        s.note_healthy_progress(now);
    }

    /// Record a non-exempt dial failure.
    pub fn record_dial_failure(&self, kind: DialFailureKind) {
        self.record_dial_failure_at(kind, Instant::now());
    }

    pub fn record_dial_failure_at(&self, kind: DialFailureKind, now: Instant) {
        let mut s = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.push_outcome(false, now);
        s.consecutive_successes = 0;
        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
        match kind {
            DialFailureKind::Handshake => {
                s.push_handshake(false, now);
                s.arm_cooldown(now);
            }
            DialFailureKind::HardDisconnect => {
                s.arm_cooldown(now);
            }
            DialFailureKind::Timeout | DialFailureKind::Generic => {}
        }
    }

    /// Current EWMA-smoothed latency (ms), if any positive sample has been recorded.
    pub fn ewma_delay_ms(&self) -> Option<f64> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ewma_ms
    }

    /// Current slow-moving baseline RTT (ms), if established.
    pub fn baseline_delay_ms(&self) -> Option<f64> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .baseline_ms
    }

    /// Rolling failure/loss rate in `[0.0, 1.0]`.
    pub fn loss_rate(&self) -> f64 {
        self.loss_rate_at(Instant::now())
    }

    pub fn loss_rate_at(&self, now: Instant) -> f64 {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loss_rate_at(now)
            .1
    }

    /// Rolling TLS/QUIC handshake failure rate in `[0.0, 1.0]`.
    pub fn handshake_failure_rate(&self) -> f64 {
        self.handshake_failure_rate_at(Instant::now())
    }

    pub fn handshake_failure_rate_at(&self, now: Instant) -> f64 {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .handshake_stats_at(now)
            .2
    }

    /// Whether the node is currently in reactive hard-failure cooldown.
    pub fn in_cooldown(&self) -> bool {
        self.in_cooldown_at(Instant::now())
    }

    pub fn in_cooldown_at(&self, now: Instant) -> bool {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .in_cooldown_at(now)
    }

    /// Whether the node is currently experiencing a reactive RTT spike.
    pub fn in_spike(&self) -> bool {
        self.in_spike_at(Instant::now())
    }

    pub fn in_spike_at(&self, now: Instant) -> bool {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .in_spike_at(now)
    }

    /// Returns `true` when the node has an active reactive degradation signal:
    /// hard-failure cooldown, sharp RTT spike, sustained high loss rate, or
    /// recent TLS/QUIC handshake instability.
    pub fn is_degraded(&self) -> bool {
        self.is_degraded_at(Instant::now())
    }

    pub fn is_degraded_at(&self, now: Instant) -> bool {
        let s = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.in_cooldown_at(now) || s.in_spike_at(now) {
            return true;
        }
        let (count, loss) = s.loss_rate_at(now);
        if count >= MIN_LOSS_SAMPLES && loss >= DEGRADED_LOSS_RATE {
            return true;
        }
        let (hs_count, hs_fail, hs_rate) = s.handshake_stats_at(now);
        hs_count >= 1 && hs_fail >= 1 && hs_rate >= DEGRADED_HANDSHAKE_RATE
    }

    /// Unified selection score (ms, lower is better) combining:
    /// 1. EWMA-smoothed ping (falling back to `measured_ms` if uninitialized),
    /// 2. Server overload/draining hint (`xcommon::hints::effective_delay_ms`),
    /// 3. Active RTT spike penalty,
    /// 4. Rolling loss/timeout rate penalty (once `>= MIN_LOSS_SAMPLES`),
    /// 5. TLS/QUIC handshake instability penalty,
    /// 6. Active hard-failure cooldown penalty.
    ///
    /// Preserves `0` as the unprobed sentinel when neither EWMA nor
    /// `measured_ms` has a positive delay.
    pub fn effective_score(&self, measured_ms: u16, hint: &NodeHintSlot) -> u32 {
        self.effective_score_at(measured_ms, hint, Instant::now())
    }

    pub fn effective_score_at(&self, measured_ms: u16, hint: &NodeHintSlot, now: Instant) -> u32 {
        let s = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let base = match s.ewma_ms {
            Some(ewma) if ewma > 0.0 => ewma,
            _ if measured_ms > 0 => f64::from(measured_ms),
            _ => return 0,
        };
        let hinted = match hint.effective_hint_at(now) {
            Some((h, decay)) => effective_delay_ms(base, &h, decay),
            None => base,
        };
        let mut score = if hinted.is_finite() && hinted > 0.0 {
            hinted
        } else {
            base
        };

        score += s.active_spike_penalty_at(now);

        let (count, loss) = s.loss_rate_at(now);
        if count >= MIN_LOSS_SAMPLES && loss > 0.0 {
            score += loss * 800.0 + score * loss * 2.0;
        }

        let (_, hs_fail, hs_rate) = s.handshake_stats_at(now);
        if hs_fail > 0 {
            score += hs_rate * 1000.0 + f64::from(hs_fail) * 200.0;
        }

        if s.in_cooldown_at(now) {
            score += COOLDOWN_PENALTY_MS;
        }

        if !score.is_finite() || score <= 0.0 {
            1
        } else {
            score.round().clamp(1.0, f64::from(u32::MAX)) as u32
        }
    }

    /// Clear all reactive telemetry (for tests or manual reset).
    pub fn reset(&self) {
        let mut s = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *s = ReactiveState::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcommon::hints::NodeHint;

    #[test]
    fn ewma_smooths_micro_spike_without_triggering_spike_degradation() {
        let h = ReactiveHealth::new();
        let t0 = Instant::now();
        for i in 0..4 {
            h.record_probe_delay_at(50, t0 + Duration::from_secs(i));
        }
        assert!((h.ewma_delay_ms().unwrap() - 50.0).abs() < 0.1);

        // Single moderate micro-spike (+50 ms, 2.0x) is smoothed, not flagged as a spike.
        h.record_probe_delay_at(100, t0 + Duration::from_secs(5));
        assert!(!h.in_spike_at(t0 + Duration::from_secs(5)));
        assert!(!h.is_degraded_at(t0 + Duration::from_secs(5)));
        let ewma = h.ewma_delay_ms().unwrap();
        assert!(
            (65.0..=70.0).contains(&ewma),
            "expected smoothed EWMA ~67.5ms, got {ewma}"
        );
    }

    #[test]
    fn sharp_rtt_spike_triggers_immediate_degradation_and_recovers_on_healthy_sample() {
        let h = ReactiveHealth::new();
        let hint = NodeHintSlot::new();
        let t0 = Instant::now();
        h.record_probe_delay_at(40, t0);
        h.record_probe_delay_at(40, t0 + Duration::from_secs(1));

        // Sudden 40 ms -> 300 ms jump (>= 2.5x and >= +150 ms).
        let t_spike = t0 + Duration::from_secs(2);
        h.record_probe_delay_at(300, t_spike);
        assert!(h.in_spike_at(t_spike));
        assert!(h.is_degraded_at(t_spike));
        let spike_score = h.effective_score_at(300, &hint, t_spike);
        assert!(
            spike_score >= 300,
            "sharp spike score should include fast-tracked EWMA + spike penalty, got {spike_score}"
        );

        // Healthy probe returns near baseline -> spike clears immediately.
        let t_ok = t0 + Duration::from_secs(3);
        h.record_probe_delay_at(42, t_ok);
        assert!(!h.in_spike_at(t_ok));
        assert!(!h.is_degraded_at(t_ok));
    }

    #[test]
    fn failed_probes_do_not_count_as_lost_connections() {
        let h = ReactiveHealth::new();
        let t0 = Instant::now();
        h.record_probe_delay_at(20, t0);
        h.record_probe_delay_at(0, t0 + Duration::from_millis(10));
        h.record_probe_delay_at(0, t0 + Duration::from_millis(20));
        // The node answers again; live dials succeed.
        h.record_probe_delay_at(20, t0 + Duration::from_millis(30));
        for i in 0..3u64 {
            h.record_dial_success_at(Some(20), t0 + Duration::from_millis(40 + i));
        }
        assert_eq!(h.loss_rate_at(t0 + Duration::from_millis(100)), 0.0);
        assert!(!h.is_degraded_at(t0 + Duration::from_millis(100)));
    }

    #[test]
    fn rolling_loss_rate_triggers_after_min_samples_and_penalizes_score() {
        let h = ReactiveHealth::new();
        let hint = NodeHintSlot::new();
        let t0 = Instant::now();
        h.record_probe_delay_at(20, t0);

        // 4 soft timeouts alone are below MIN_LOSS_SAMPLES (preserving mihomo 5-failure rule).
        for i in 1..=4 {
            h.record_dial_failure_at(DialFailureKind::Timeout, t0 + Duration::from_millis(i * 10));
        }
        assert!(!h.is_degraded_at(t0 + Duration::from_millis(50)));

        // Interleave successes + timeouts: 6 ok, 4 timeout -> 10 samples, 40% loss (streak never hits 5).
        h.reset();
        h.record_probe_delay_at(20, t0);
        for i in 0..10u64 {
            let t = t0 + Duration::from_millis(i * 50);
            if i % 5 < 2 {
                h.record_dial_failure_at(DialFailureKind::Timeout, t);
            } else {
                h.record_dial_success_at(Some(20), t);
            }
        }
        let t_check = t0 + Duration::from_secs(1);
        assert!((h.loss_rate_at(t_check) - 0.40).abs() < 0.01);
        assert!(h.is_degraded_at(t_check));
        let score = h.effective_score_at(20, &hint, t_check);
        assert!(
            score > 300,
            "40% loss should heavily penalize a 20ms node, got {score}"
        );
    }

    #[test]
    fn handshake_failure_arms_exponential_cooldown_and_requires_recovery_hysteresis() {
        let h = ReactiveHealth::new();
        let t0 = Instant::now();
        h.record_probe_delay_at(30, t0);

        // 1st TLS/QUIC handshake failure -> immediate 2s cooldown.
        h.record_dial_failure_at(DialFailureKind::Handshake, t0);
        assert!(h.in_cooldown_at(t0 + Duration::from_secs(1)));
        assert!(!h.in_cooldown_at(t0 + Duration::from_secs(3)));

        // 2nd consecutive failure -> 4s cooldown.
        h.record_dial_failure_at(DialFailureKind::Handshake, t0 + Duration::from_secs(1));
        assert!(h.in_cooldown_at(t0 + Duration::from_secs(4)));
        assert!(!h.in_cooldown_at(t0 + Duration::from_secs(6)));

        // Recovery hysteresis: 1 healthy success does not clear active cooldown; 2nd does.
        let t1 = t0 + Duration::from_secs(2);
        h.record_dial_success_at(Some(30), t1);
        assert!(
            h.in_cooldown_at(t1),
            "single success must not clear active cooldown immediately"
        );
        h.record_dial_success_at(Some(30), t1 + Duration::from_millis(10));
        assert!(
            !h.in_cooldown_at(t1 + Duration::from_millis(10)),
            "two consecutive successes clear cooldown"
        );
    }

    #[test]
    fn effective_score_combines_ewma_ping_with_server_overload_hint_and_penalties() {
        let h = ReactiveHealth::new();
        let hint = NodeHintSlot::new();
        let t0 = Instant::now();
        h.record_probe_delay_at(30, t0);
        let base = h.effective_score_at(30, &hint, t0);
        assert_eq!(base, 30);

        // Light hint preserves low ping.
        let light = NodeHint::from_metrics(Some(0.10), 0.10, 0.10, 0.05, false, 15, 1);
        hint.record_at(light, t0);
        let light_score = h.effective_score_at(30, &hint, t0);
        assert!(light_score < 50, "light hint keeps ping low: {light_score}");

        // Overloaded hint (BW + CPU) dramatically raises combined score.
        let hot = NodeHint::from_metrics(Some(0.95), 0.92, 0.50, 0.30, false, 15, 2);
        hint.record_at(hot, t0);
        let hot_score = h.effective_score_at(30, &hint, t0);
        assert!(
            hot_score > 200,
            "overloaded hint must raise effective score above healthy backup: {hot_score}"
        );
    }

    #[test]
    fn stale_outcome_windows_expire_cleanly() {
        let h = ReactiveHealth::new();
        let t0 = Instant::now();
        for _ in 0..6 {
            h.record_dial_failure_at(DialFailureKind::Timeout, t0);
        }
        assert!(h.is_degraded_at(t0 + Duration::from_secs(1)));
        // Past OUTCOME_STALE_AGE (60s), ancient failures expire.
        let t_later = t0 + Duration::from_secs(65);
        assert_eq!(h.loss_rate_at(t_later), 0.0);
        assert!(!h.is_degraded_at(t_later));
    }
}
