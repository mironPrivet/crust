//! Reactive error classification and per-member dial telemetry bridge for
//! automatic proxy groups (`url-test`, `fallback`, `load-balance`).

use meow_common::{AdapterType, DialFailureKind, MeowError, Proxy};
use std::io;
use std::sync::Arc;
use std::time::Duration;

/// Adapter types whose dial errors describe the *destination* rather than
/// proxy-node health (mirroring `record_dial_failure`'s mihomo exemption).
#[inline]
pub(super) fn is_exempt_adapter(adapter_type: AdapterType) -> bool {
    matches!(
        adapter_type,
        AdapterType::Direct
            | AdapterType::Compatible
            | AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
    )
}

/// Classify a dial error into a [`DialFailureKind`] for reactive scoring and
/// immediate failover, or `None` if the error is exempt (capability refusal or
/// local resource exhaustion).
pub(super) fn classify_dial_error(err: &MeowError) -> Option<DialFailureKind> {
    if err.is_capability_error() || err.is_local_resource_error() {
        return None;
    }
    match err {
        MeowError::RelayHopFailed { source, .. } => classify_dial_error(source),
        MeowError::ProxyAuthFailed
        | MeowError::NoAcceptableMethod
        | MeowError::Socks5ConnectFailed(_) => Some(DialFailureKind::Handshake),
        MeowError::HttpConnectFailed(status) if *status >= 500 || *status == 407 => {
            Some(DialFailureKind::Handshake)
        }
        MeowError::Io(io_err) => Some(classify_io_error(io_err)),
        _ => Some(classify_error_message(&err.to_string())),
    }
}

fn classify_io_error(io_err: &io::Error) -> DialFailureKind {
    match io_err.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::AddrNotAvailable => DialFailureKind::HardDisconnect,
        io::ErrorKind::TimedOut => DialFailureKind::Timeout,
        io::ErrorKind::InvalidData => DialFailureKind::Handshake,
        _ => classify_error_message(&io_err.to_string()),
    }
}

fn classify_error_message(raw: &str) -> DialFailureKind {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("refused")
        || lower.contains("connection reset")
        || lower.contains("reset by peer")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("early eof")
        || lower.contains("host unreachable")
        || lower.contains("network unreachable")
        || lower.contains("no route to host")
        || lower.contains("connection aborted")
        || lower.contains("connection closed")
    {
        return DialFailureKind::HardDisconnect;
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("deadline") {
        return DialFailureKind::Timeout;
    }
    if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("handshake")
        || lower.contains("certificate")
        || lower.contains("quic")
        || lower.contains("reality")
        || lower.contains("alpn")
        || lower.contains("decrypt")
        || lower.contains("aead")
        || lower.contains("cipher")
        || lower.contains("protocol error")
        || lower.contains("bad record mac")
        || lower.contains("auth failed")
        || lower.contains("authentication failed")
    {
        return DialFailureKind::Handshake;
    }
    DialFailureKind::Generic
}

/// Feed a successful live dial outcome into the member's reactive telemetry.
pub(super) fn record_reactive_success(member: &Arc<dyn Proxy>, dial_elapsed: Duration) {
    if is_exempt_adapter(member.adapter_type()) {
        return;
    }
    let ms = dial_elapsed.as_millis().min(u128::from(u32::MAX)) as u32;
    member.health().record_dial_success(Some(ms));
}

/// Feed a failed live dial outcome into the member's reactive telemetry.
///
/// For a `dialer-proxy` chained outbound (`is_chained == true`), an
/// `UnexpectedEof` ("closed before the reply") is governed by `ChainHealth`
/// and `DialFailureTracker` rather than immediate single-shot cooldown so
/// passive chain-close blame accounting stays intact.
pub(super) fn record_reactive_failure(member: &Arc<dyn Proxy>, err: &MeowError, is_chained: bool) {
    if is_exempt_adapter(member.adapter_type()) {
        return;
    }
    if let Some(mut kind) = classify_dial_error(err) {
        if is_chained
            && kind == DialFailureKind::HardDisconnect
            && (matches!(err, MeowError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
                || err.to_string().to_ascii_lowercase().contains("eof"))
        {
            kind = DialFailureKind::Generic;
        }
        member.health().record_dial_failure(kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::fallback::FallbackGroup;
    use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};
    use crate::group::test_support::MockProxy;
    use crate::group::urltest::UrlTestGroup;
    use meow_common::{Metadata, ProxyAdapter};
    use std::net::IpAddr;
    use std::time::Instant;

    #[test]
    fn error_classifier_distinguishes_handshake_disconnect_timeout_and_exemptions() {
        assert_eq!(
            classify_dial_error(&MeowError::Proxy(
                "tls handshake alert bad certificate".into()
            )),
            Some(DialFailureKind::Handshake)
        );
        assert_eq!(
            classify_dial_error(&MeowError::Proxy(
                "quic handshake failed: alpn mismatch".into()
            )),
            Some(DialFailureKind::Handshake)
        );
        assert_eq!(
            classify_dial_error(&MeowError::ProxyAuthFailed),
            Some(DialFailureKind::Handshake)
        );
        assert_eq!(
            classify_dial_error(&MeowError::Io(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "reset by peer",
            ))),
            Some(DialFailureKind::HardDisconnect)
        );
        assert_eq!(
            classify_dial_error(&MeowError::Proxy("connection reset by peer".into())),
            Some(DialFailureKind::HardDisconnect)
        );
        assert_eq!(
            classify_dial_error(&MeowError::Proxy("handshake timed out".into())),
            Some(DialFailureKind::Timeout)
        );
        assert_eq!(
            classify_dial_error(&MeowError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "native handshake timed out",
            ))),
            Some(DialFailureKind::Timeout)
        );
        assert_eq!(
            classify_dial_error(&MeowError::UdpNotSupported),
            None,
            "capability errors are exempt"
        );
        assert_eq!(
            classify_dial_error(&MeowError::Io(meow_common::error::local_resource_limit(
                "pool full"
            ))),
            None,
            "local resource errors are exempt"
        );
        assert_eq!(
            classify_dial_error(&MeowError::RelayHopFailed {
                hop: 1,
                source: Box::new(MeowError::Proxy("reality decrypt failed".into())),
            }),
            Some(DialFailureKind::Handshake)
        );
    }

    #[tokio::test]
    async fn urltest_instant_failover_on_tls_handshake_and_connection_reset() {
        for err_msg in [
            "tls handshake failed: bad record mac",
            "quic handshake error: invalid crypto frame",
            "connection reset by peer",
        ] {
            let a = MockProxy::new_failing("a", AdapterType::Vless, err_msg);
            let b = MockProxy::new_failing("b", AdapterType::Vless, "dial timed out");
            a.set_delay(20);
            b.set_delay(80);
            let a_ref = Arc::clone(&a);
            let b_ref = Arc::clone(&b);
            // Large tolerance (150ms) must NOT delay switching away from a failing node.
            let g = UrlTestGroup::new("ut", vec![a, b], 150);

            // Dial 1 hits A and suffers a single hard/handshake failure.
            let _ = g.dial_tcp(&Metadata::default()).await;
            assert_eq!(a_ref.dials(), 1);
            assert_eq!(b_ref.dials(), 0);
            assert!(
                a_ref.health().is_degraded_or_overloaded(),
                "error '{err_msg}' must mark node reactively degraded immediately"
            );

            // Very next dial MUST immediately route to B without waiting for url-test or 5 failures.
            let _ = g.dial_tcp(&Metadata::default()).await;
            assert_eq!(
                a_ref.dials(),
                1,
                "degraded node A must not receive dial 2 for '{err_msg}'"
            );
            assert_eq!(
                b_ref.dials(),
                1,
                "backup node B must take dial 2 immediately for '{err_msg}'"
            );
        }
    }

    #[test]
    fn urltest_instant_failover_on_sharp_rtt_spike_via_probe_and_live_dial() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(35);
        a.set_delay(35);
        b.set_delay(70);
        b.set_delay(70);
        let g = UrlTestGroup::new(
            "ut",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            100,
        );
        let meta = Metadata::default();
        assert_eq!(g.unwrap_proxy(&meta, false).unwrap().name(), "a");

        // Sharp probe ping spike (35ms -> 320ms) forces immediate switch despite tolerance=100.
        a.set_delay(320);
        assert_eq!(
            g.unwrap_proxy(&meta, false).unwrap().name(),
            "b",
            "sharp probe RTT spike must trigger immediate switch"
        );

        // Node A recovers with healthy probes -> returns to A.
        a.set_delay(36);
        a.set_delay(35);
        assert!(!a.health().reactive().in_spike());

        // Now test a live-dial latency spike between scheduled url-test intervals.
        let g2 = UrlTestGroup::new(
            "ut2",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            100,
        );
        assert_eq!(g2.unwrap_proxy(&meta, false).unwrap().name(), "a");
        a.health().record_dial_success(Some(350));
        assert!(a.health().reactive().in_spike());
        assert_eq!(
            g2.unwrap_proxy(&meta, false).unwrap().name(),
            "b",
            "live dial RTT spike between probes must trigger immediate switch"
        );
    }

    #[test]
    fn urltest_jitter_simulation_stays_stable_without_flapping() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(50);
        b.set_delay(65);
        let g = UrlTestGroup::new(
            "ut",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            25,
        );
        let meta = Metadata::default();
        assert_eq!(g.unwrap_proxy(&meta, false).unwrap().name(), "a");

        // 50 ticks of realistic jitter on A (50-80ms with isolated single 110ms micro-spikes)
        // vs steady 65ms on B: EWMA + tolerance hysteresis must keep selection rock-solid on A.
        let pattern = [52u16, 48, 60, 110, 51, 49, 75, 53, 105, 50];
        let mut switches = 0usize;
        let mut last = "a".to_string();
        for tick in 0..50 {
            a.set_delay(pattern[tick % pattern.len()]);
            b.set_delay(65);
            let picked = g.unwrap_proxy(&meta, false).unwrap().name().to_string();
            if picked != last {
                switches += 1;
                last = picked;
            }
        }
        assert_eq!(switches, 0, "micro-spike jitter must not cause flapping");

        // Now A suffers real degradation (sharp jump to 320ms) -> must switch immediately on tick 1.
        a.set_delay(320);
        assert_eq!(
            g.unwrap_proxy(&meta, false).unwrap().name(),
            "b",
            "real degradation must switch away immediately"
        );
    }

    #[test]
    fn urltest_partial_loss_simulation_shifts_away_despite_lower_ping() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(20);
        b.set_delay(55);
        let g = UrlTestGroup::new(
            "ut",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            50,
        );
        let meta = Metadata::default();
        assert_eq!(g.unwrap_proxy(&meta, false).unwrap().name(), "a");

        // Simulate 40% timeout loss on A (interspersed with successes so consecutive streak never hits 5).
        let t0 = Instant::now();
        for i in 0..10u64 {
            let t = t0 + Duration::from_millis(i * 50);
            if i % 5 < 2 {
                a.health()
                    .reactive()
                    .record_dial_failure_at(DialFailureKind::Timeout, t);
            } else {
                a.health().reactive().record_dial_success_at(Some(20), t);
            }
        }
        assert!(a.alive(), "partial loss never tripped 5-in-a-row dead mark");
        assert_eq!(
            g.unwrap_proxy(&meta, false).unwrap().name(),
            "b",
            "40% timeout loss must shift traffic from lower-ping A to healthy B"
        );
    }

    #[test]
    fn urltest_combines_server_overload_hint_with_ewma_ping_and_preserves_raw_delay() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(25);
        a.set_delay(25);
        b.set_delay(60);
        b.set_delay(60);
        let g = UrlTestGroup::new(
            "ut",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            30,
        );
        let meta = Metadata::default();
        assert_eq!(g.unwrap_proxy(&meta, false).unwrap().name(), "a");

        // Server A reports heavy bandwidth + CPU overload via the hint channel.
        let hot =
            xcommon::hints::NodeHint::from_metrics(Some(0.92), 0.90, 0.50, 0.25, false, 15, 1);
        a.health().record_hint(hot);

        // Selection shifts to healthy B...
        assert_eq!(g.unwrap_proxy(&meta, false).unwrap().name(), "b");
        // ...while raw measured delay & history stay untouched for Clash API `/group/{name}/delay`.
        assert_eq!(a.last_delay(), 25);
        assert_eq!(a.delay_history().len(), 2);
        assert_eq!(b.last_delay(), 60);
    }

    #[tokio::test]
    async fn fallback_instant_failover_on_handshake_failure_and_recovery_hysteresis() {
        let primary = MockProxy::new_failing(
            "primary",
            AdapterType::Hysteria2,
            "quic handshake failed: crypto error",
        );
        let backup = MockProxy::new_failing("backup", AdapterType::Hysteria2, "dial timed out");
        primary.set_delay(20);
        backup.set_delay(40);
        let p_ref = Arc::clone(&primary);
        let b_ref = Arc::clone(&backup);
        let g = FallbackGroup::new("fb", vec![primary, backup]);

        // Dial 1 fails with QUIC handshake error on primary -> immediate reactive cooldown.
        let _ = g.dial_tcp(&Metadata::default()).await;
        assert_eq!(p_ref.dials(), 1);
        assert!(p_ref.health().reactive().in_cooldown());

        // Dial 2 immediately routes to backup.
        let _ = g.dial_tcp(&Metadata::default()).await;
        assert_eq!(p_ref.dials(), 1);
        assert_eq!(b_ref.dials(), 1);

        // Recovery hysteresis: 1 healthy probe is not enough to clear active cooldown; 2nd restores primary.
        p_ref.set_delay(20);
        assert_eq!(
            g.current().as_deref(),
            Some("backup"),
            "1 healthy probe must not immediately yank traffic back during cooldown"
        );
        p_ref.set_delay(20);
        assert_eq!(
            g.current().as_deref(),
            Some("primary"),
            "2 consecutive healthy probes restore primary"
        );
    }

    #[test]
    fn load_balance_excludes_degraded_members_across_all_strategies() {
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        a.set_delay(30);
        b.set_delay(40);

        let rr = LoadBalanceGroup::new(
            "lb-rr",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            LbStrategy::RoundRobin,
        );
        let ch = LoadBalanceGroup::new(
            "lb-ch",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            LbStrategy::ConsistentHashing,
        );
        let sticky = LoadBalanceGroup::new(
            "lb-sticky",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            LbStrategy::StickySessions,
        );
        let meta = Metadata {
            host: "example.com".into(),
            src_ip: Some(IpAddr::from([10, 0, 0, 1])),
            ..Default::default()
        };

        // Node A suffers a TLS handshake failure -> immediately excluded across all 3 strategies.
        a.health().record_dial_failure(DialFailureKind::Handshake);
        for _ in 0..4 {
            assert_eq!(rr.select(&meta).unwrap().name(), "B");
            assert_eq!(ch.select(&meta).unwrap().name(), "B");
            assert_eq!(sticky.select(&meta).unwrap().name(), "B");
        }

        // If B also spikes sharply, all strategies degrade gracefully (never returning None).
        b.set_delay(400);
        assert!(b.health().reactive().in_spike());
        assert!(rr.select(&meta).is_some());
        assert!(ch.select(&meta).is_some());
        assert!(sticky.select(&meta).is_some());
    }
}
