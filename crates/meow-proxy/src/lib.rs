//! Outbound proxy protocol implementations and groups for the meow-rs kernel.
//!
//! Adapters for Shadowsocks, Trojan, VLESS, VMess, Hysteria2, Snell, AnyTLS,
//! WireGuard, HTTP, SOCKS5, Direct, and Reject, plus Selector, URLTest,
//! Fallback, LoadBalance, and Relay groups.

/// BoringSSL record-layer AEAD for VLESS encryption.
#[cfg(feature = "vless-encryption")]
mod aead;
pub mod dialer;
pub mod direct;
pub mod dns_adapter;
#[cfg(feature = "ss-obfs")]
mod first_flight;
pub mod group;
pub mod health;
pub mod http_adapter;
#[cfg(feature = "mux")]
pub mod mux;
pub mod reject;
pub mod rematch;
pub mod socks5_adapter;
pub mod stream_conn;
#[cfg(feature = "vless-encryption")]
pub(crate) mod tasked_duplex;
pub mod transport_chain;
pub mod unavailable;

#[cfg(feature = "ech-tls-tunnel")]
pub mod ech_tls_tunnel;
#[cfg(feature = "ech-tls-tunnel")]
mod plugin_util;
#[cfg(feature = "ss")]
pub mod shadowsocks_adapter;
#[cfg(feature = "ss")]
pub mod shadowsocks_fast;

#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "hysteria2")]
pub mod hysteria2_adapter;
/// Xray `finalmask.quicParams` and `udphop` mapped onto the quiche transports.
#[cfg(feature = "hysteria2")]
pub mod quic_params;
/// Xray `finalmask.udp[udphop]`: local/remote UDP hopping.
#[cfg(feature = "hysteria2")]
pub mod udp_hop;
#[cfg(feature = "hysteria2")]
pub use hysteria2::ReceiveWindows as Hy2ReceiveWindows;
/// Parser tests read the resolved obfuscation back from the adapter config.
#[cfg(feature = "hysteria2")]
#[doc(hidden)]
pub use hysteria2::ObfsConfig as ObfsConfigForTest;
/// Test seam for `meow-abi` (the real Salamander/Gecko codecs).
#[cfg(feature = "hysteria2")]
#[doc(hidden)]
pub use hysteria2::obfs_abi_hook;
#[cfg(feature = "hysteria2")]
pub use hysteria2::{DEFAULT_QUIC_CONNECTIONS, MAX_QUIC_CONNECTIONS};
#[cfg(feature = "hysteria2")]
pub use hysteria2_adapter::{Hy2Adapter, Hy2HopInterval, Hy2Obfs, Hy2Options};
/// WireGuard outbound (`type: wireguard`), userspace boringtun + smoltcp.
#[cfg(feature = "wireguard")]
pub mod wireguard;
#[cfg(feature = "wireguard")]
pub use wireguard::{WireGuardAdapter, WireGuardConfig};

#[cfg(feature = "vless")]
pub(crate) mod vless;
#[cfg(feature = "vless")]
pub mod vless_adapter;
#[cfg(all(feature = "vless", feature = "hysteria2"))]
pub mod xhttp_h3;

pub use direct::DirectAdapter;
pub use dns_adapter::DnsAdapter;
pub use group::dialer_proxy::DialerProxyAdapter;
pub use group::fallback::FallbackGroup;
pub use group::load_balance::{LbStrategy, LoadBalanceGroup};
pub use group::relay::RelayGroup;
pub use group::selector::SelectorGroup;
pub use group::selector_store::{SelectionBacking, SelectorStore, SelectorWriter};
pub use group::urltest::{UrlTestGroup, MIHOMO_PICK_TTL};
pub use http_adapter::HttpAdapter;
pub use reject::RejectAdapter;
pub use rematch::RematchAdapter;
#[cfg(feature = "ss")]
pub use shadowsocks_adapter::ShadowsocksAdapter;
pub use socks5_adapter::Socks5Adapter;
pub use stream_conn::StreamConn;
pub use transport_chain::TransportChain;
pub use unavailable::{UnavailableAdapter, UnavailableCause};

#[cfg(feature = "vless")]
pub use vless_adapter::{VlessAdapter, VlessFlow, XhttpH2DownloadOpener};
#[cfg(all(feature = "vless", feature = "hysteria2"))]
pub use xhttp_h3::XhttpH3Endpoint;

#[cfg(feature = "vless")]
pub use vless::encryption_format::validate_client_encryption_format as validate_vless_client_encryption_format;

/// Inbound (server-side) VLESS Vision protocol surface: bounded request
/// decoder, constant response header and the role-separated server padding
/// codec.  Internal modules stay crate-private behind it.
#[cfg(feature = "vless-vision")]
pub use vless::inbound as vless_inbound;

#[cfg(feature = "vless-encryption")]
pub use vless::encryption::{parse_client_encryption, ClientInstance as VlessEncryptionClient};

// ─── Stream-desync poison ────────────────────────────────────────────────────

/// Drop guard shared by stream-framed UDP packet conns (trojan, vless,
/// vmess, anytls-uot, kcptun-uot, snell).
/// Unless `complete` is set, dropping the guard — via an early `?` return
/// OR the future being cancelled mid-frame — marks the conn desynced:
/// consumed read bytes cannot be un-read and a partially written frame
/// leaves the peer parsing garbage, so either way the only safe recovery
/// is to fail fast and let the tunnel tear the session down and re-dial
/// (issue #514).
#[cfg(feature = "vless")]
pub(crate) struct PoisonOnIncomplete<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
    pub(crate) complete: bool,
}

#[cfg(feature = "vless")]
impl<'a> PoisonOnIncomplete<'a> {
    pub(crate) fn new(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        Self {
            flag,
            complete: false,
        }
    }
}

#[cfg(feature = "vless")]
impl Drop for PoisonOnIncomplete<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Fail-fast check shared by the stream-framed packet conns.
#[cfg(feature = "vless")]
pub(crate) fn check_not_desynced(
    flag: &std::sync::atomic::AtomicBool,
) -> Result<(), meow_common::MeowError> {
    if flag.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(meow_common::MeowError::Proxy(
            "udp-over-tcp: connection desynced by an earlier incomplete frame".into(),
        ));
    }
    Ok(())
}

// ─── Error bridge ────────────────────────────────────────────────────────────

/// Convert a `TransportError` into a `MeowError`.
///
/// A `From<TransportError> for MeowError` blanket impl is not possible here
/// due to Rust's orphan rules (neither type is local to `meow-proxy`).
/// Adapters call `.map_err(transport_to_proxy_err)?` at the connection
/// boundary instead — or hand-roll the identical `Io`-arm-preserving
/// match inline where a per-site context string is needed (e.g.
/// `socks5_adapter`, `anytls_adapter`).
///
/// ADR-0001 §1 invariants still hold:
/// - No adapter constructs `TransportError` variants by hand.
/// - No `anyhow::Error` crosses the `meow-transport` boundary.
#[allow(clippy::needless_pass_by_value)] // used as map_err(fn) callback — must take by value
pub(crate) fn transport_to_proxy_err(e: meow_transport::TransportError) -> meow_common::MeowError {
    // An `Io` arm carries the real io error — `raw_os_error` survives for
    // `DialFailureTracker`'s local-resource classification (issue #668);
    // stringifying it would dead-mark members for EMFILE & friends.
    match e {
        meow_transport::TransportError::Io(e) => meow_common::MeowError::Io(e),
        other => meow_common::MeowError::Proxy(other.to_string()),
    }
}
