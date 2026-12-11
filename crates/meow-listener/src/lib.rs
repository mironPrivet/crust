//! Inbound protocol listeners for the meow-rs proxy kernel.
//!
//! Mixed, HTTP, SOCKS5, and TProxy acceptors, plus an optional TUN device
//! inbound (feature `listener-tun`).

pub mod sniffer;

// Inbound-socket TCP posture applied at accept time (used by every TCP
// listener, including the unconditional `tunnel` forwarder).
mod tcp_posture;

#[cfg(feature = "listener-vless")]
mod pem;

pub const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Guard that aborts a spawned Tokio task when dropped, preventing leaked
/// background tasks on flow eviction, cancellation, or listener shutdown.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Extract the 6-bit IP DSCP field (0–63) from a raw IPv4 or IPv6 packet.
/// Returns `None` if the slice is too short or has an unknown IP version.
#[cfg(any(feature = "listener-wireguard", feature = "listener-tun", test))]
pub(crate) fn ip_header_dscp(pkt: &[u8]) -> Option<u8> {
    if pkt.len() < 2 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => Some(pkt[1] >> 2),
        6 => Some(((pkt[0] & 0x0f) << 2) | (pkt[1] >> 6)),
        _ => None,
    }
}

/// Process-wide monotonic timestamp in milliseconds. Used by UDP flow tables
/// (SOCKS5-UDP, tunnel forwarder, shadowsocks listener, and VLESS XUDP) for
/// idle eviction. The `START` instant is lazily initialized on the first
/// call and never changes.
pub(crate) fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[cfg(feature = "listener-http")]
pub mod http_proxy;
#[cfg(feature = "listener-mixed")]
pub mod mixed;
#[cfg(feature = "listener-shadowsocks")]
pub mod shadowsocks;
#[cfg(feature = "listener-socks5")]
pub mod socks5;
#[cfg(feature = "listener-socks5")]
mod socks5_udp;
#[cfg(feature = "listener-tproxy")]
pub mod tproxy;
#[cfg(feature = "listener-tun")]
pub mod tun;
pub mod tunnel;
#[cfg(feature = "listener-vless")]
pub mod vless;
#[cfg(feature = "listener-vless")]
pub(crate) mod vless_mimic;
#[cfg(feature = "listener-vless")]
pub(crate) mod vless_xudp;
#[cfg(feature = "listener-wireguard")]
pub mod wireguard;

/// First-payload sniff window shared by the userspace-stack inbounds
/// (TUN lwIP, WireGuard smoltcp).
#[cfg(any(feature = "listener-tun", feature = "listener-wireguard"))]
pub(crate) mod stream_sniff;

#[cfg(feature = "listener-mixed")]
pub use mixed::{ListenerProtocols, MixedListener};
#[cfg(feature = "listener-shadowsocks")]
pub use shadowsocks::{validate_listener_material, ShadowsocksListener, SsObfsMode};
pub use sniffer::SnifferRuntime;
#[cfg(feature = "listener-tun")]
pub(crate) mod sniffer_quic;
#[cfg(feature = "listener-tproxy")]
pub use tproxy::TProxyListener;
#[cfg(feature = "listener-tun")]
pub use tun::{OutboundBinding, TunListener, TunListenerConfig, TunReady, TunRouteScope, TunStack};
pub use tunnel::TunnelForwardListener;
#[cfg(feature = "listener-vless")]
pub use vless::{
    validate_security_spec as validate_vless_security_spec, VlessFallbackLimit, VlessListener,
    VlessListenerSpec, VlessRealityMimicMode, VlessRealityMimicSpec, VlessRealitySpec,
    VlessSecuritySpec, VlessUserSpec,
};
#[cfg(feature = "listener-vless")]
pub use vless_mimic::RealityV2MetricsSnapshot;
#[cfg(feature = "listener-wireguard")]
pub use wireguard::{WgListenerSpec, WgPeerSpec, WireGuardListener, WireGuardListenerGuard};

#[cfg(all(
    test,
    any(
        feature = "listener-socks5",
        feature = "listener-tun",
        feature = "listener-shadowsocks"
    )
))]
fn test_rule_tunnel() -> meow_tunnel::Tunnel {
    let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        true,
    ));
    let tunnel = meow_tunnel::Tunnel::new(resolver);
    let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    tunnel.update_proxies(res.proxies, res.dialer_registry);
    tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
        "REJECT",
    ))]);
    tunnel
}

#[cfg(test)]
mod common_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn ip_header_dscp_extracts_v4_and_v6() {
        // IPv4: version=4, IHL=5, DSCP=46 (EF = 0b101110, shifted << 2 = 0xb8, ECN=3 -> 0xbb)
        let v4 = [0x45, (46 << 2) | 0x03];
        assert_eq!(ip_header_dscp(&v4), Some(46));

        // IPv4 DSCP=0
        assert_eq!(ip_header_dscp(&[0x45, 0x00]), Some(0));

        // IPv6: version=6, TC = (34 << 2) | 0x01 = 0x89 -> byte0 = 0x68, byte1 = 0x90
        let tc: u8 = (34 << 2) | 0x01;
        let v6 = [0x60 | (tc >> 4), tc << 4];
        assert_eq!(ip_header_dscp(&v6), Some(34));

        // Too short or unknown version
        assert_eq!(ip_header_dscp(&[]), None);
        assert_eq!(ip_header_dscp(&[0x45]), None);
        assert_eq!(ip_header_dscp(&[0x50, 0x00]), None);
    }

    #[tokio::test]
    async fn abort_on_drop_cancels_task() {
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&dropped);
        struct MarkOnDrop(Arc<AtomicBool>);
        impl Drop for MarkOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let handle = tokio::spawn(async move {
            let _mark = MarkOnDrop(flag);
            std::future::pending::<()>().await;
        });
        let guard = AbortOnDrop(handle.abort_handle());
        tokio::task::yield_now().await;
        assert!(!dropped.load(Ordering::SeqCst));
        drop(guard);
        let _ = handle.await;
        assert!(dropped.load(Ordering::SeqCst));
    }
}
