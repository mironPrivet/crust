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
