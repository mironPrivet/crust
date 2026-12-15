//! Weak scalar decoding for `proxies:` entries, mirroring mihomo's
//! `structure.Decoder{WeaklyTypedInput: true, KeyReplacer: "_" -> "-"}`
//! (`adapter/parser.go`, `common/structure/structure.go`).
//!
//! Go decodes every proxy mapping into a typed option struct, so a field
//! declared `int` takes `'8388'`, `8388.0` and `0x20`, a `bool` field takes
//! any integer (non-zero is true), and a `string` field takes a number.
//! Subscription converters routinely emit the quoted forms. The proxy
//! parsers here read `serde_json::Value` maps with `as_u64`/`as_bool`/
//! `as_str`, so the coercion is applied once, when the map is ingested
//! (static `proxies:`, provider payloads, subscription payloads), instead of
//! in every adapter.
//!
//! Only the top-level keys of the node are coerced (the option-block keys
//! of nested structs such as `ws-opts` keep their own readers). A value the
//! Go decoder would reject is left untouched so the adapter's own error
//! still fires.

use serde_json::{Number, Value};
use std::collections::HashMap;

const INT_KEYS: &[&str] = &[
    "alterId",
    "base-nanoseconds",
    "cwnd",
    "down-speed",
    "downlink-capacity",
    "goto-location",
    "h-keep-alive-period",
    "h2-pool-size",
    "handshake-timeout",
    "heartbeat-interval",
    "idle-session-check-interval",
    "idle-session-timeout",
    "initial-connection-receive-window",
    "initial-stream-receive-window",
    "itime",
    "jc",
    "jmax",
    "jmin",
    "keep-alive-interval",
    "max-connection-receive-window",
    "max-datagram-frame-size",
    "max-early-data",
    "max-open-streams",
    "max-request-size",
    "max-simultaneous-write-connection",
    "max-stream-receive-window",
    "max-streams",
    "max-udp-relay-packet-size",
    "max-write-delay",
    "max-write-duration-ms",
    "max-write-size",
    "min-idle-session",
    "min-streams",
    "mtu",
    "obfs-max-packet-size",
    "obfs-min-packet-size",
    "packet-writing-buffer",
    "padding-max",
    "padding-min",
    "persistent-keepalive",
    "physical-mtu",
    "ping",
    "ping-interval",
    "ping-restart",
    "polling-interval-initial",
    "port",
    "primary-port",
    "read-buffer",
    "recv-window",
    "recv-window-conn",
    "refresh-server-ip-interval",
    "remote-trace-level",
    "request-timeout",
    "routing-mark",
    "s1",
    "s2",
    "s3",
    "s4",
    "secondary-port",
    "tran-window",
    "tti",
    "udp-mtu",
    "udp-over-stream-version",
    "udp-over-tcp-version",
    "uniform-random-multiplier-nanoseconds",
    "up-speed",
    "uplink-capacity",
    "version",
    "weight",
    "workers",
    "write-buffer",
];

const BOOL_KEYS: &[&str] = &[
    "accept-routes",
    "authenticated-length",
    "congestion",
    "connection-ready",
    "connection-recall-exit",
    "disable",
    "disable-cookies",
    "disable-mtu-discovery",
    "disable-reuse",
    "disable-sni",
    "enable",
    "enable-pure-downlink",
    "enabled",
    "encrypted-hello",
    "ephemeral",
    "exit-node-allow-lan-access",
    "fast-open",
    "forward",
    "global-padding",
    "h2-do-not-wait-for-download-finish",
    "health-check",
    "http-mask",
    "http-mask-tls",
    "low-bandwidth",
    "mptcp",
    "mux",
    "no-grpc-header",
    "only-tcp",
    "packet-addr",
    "padding",
    "quic",
    "random-trailers",
    "reduce-rtt",
    "remote-dns-resolve",
    "reuse",
    "sequence-watermarking-enabled",
    "skip-cert-verify",
    "statistic",
    "support-x25519mlkem768",
    "tfo",
    "tls",
    "udp",
    "udp-over-stream",
    "udp-over-tcp",
    "v2ray-http-upgrade",
    "v2ray-http-upgrade-fast-open",
    "x-padding-obfs-mode",
    "xudp",
    "zero-rtt",
];

// `dialer-proxy` is deliberately absent: a non-string value there must stay a
// hard node rejection (a coerced name that fails to resolve could otherwise
// degrade to a direct dial on remote-controlled provider content).
const STRING_KEYS: &[&str] = &[
    "name",
    "server",
    "password",
    "uuid",
    "cipher",
    "username",
    "psk",
    "flow",
    "sni",
    "servername",
    "network",
    "plugin",
    "private-key",
    "public-key",
    "short-id",
    "obfs",
    "obfs-password",
    "auth",
    "auth-str",
    "up",
    "down",
    "token",
    "fingerprint",
    "client-fingerprint",
    "interface-name",
    "ip-version",
    "packet-encoding",
    "udp-relay-mode",
    "congestion-controller",
    "protocol",
    "method",
    "ports",
    "port-range",
    "key",
];

/// Go `strconv.ParseInt(s, 0, 64)`: optional sign, `0x`/`0o`/`0b` prefix, a
/// bare leading `0` means octal, `_` separators allowed under base 0.
fn parse_go_int(s: &str) -> Option<i128> {
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let lower = rest.to_ascii_lowercase();
    let (radix, digits) = if let Some(d) = lower.strip_prefix("0x") {
        (16, d)
    } else if let Some(d) = lower.strip_prefix("0o") {
        (8, d)
    } else if let Some(d) = lower.strip_prefix("0b") {
        (2, d)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..])
    } else {
        (10, lower.as_str())
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return None;
    }
    let clean: String = digits.chars().filter(|c| *c != '_').collect();
    let v = i128::from_str_radix(&clean, radix).ok()?;
    Some(if neg { -v } else { v })
}

fn number_from_i128(v: i128) -> Option<Number> {
    i64::try_from(v)
        .ok()
        .map(Number::from)
        .or_else(|| u64::try_from(v).ok().map(Number::from))
}

/// Go `strconv.FormatFloat(f, 'E', -1, 64)` (`1.5` -> `1.5E+00`).
fn go_format_float(f: f64) -> String {
    let s = format!("{f:E}");
    match s.split_once('E') {
        Some((m, e)) => {
            let (sign, digits) = match e.strip_prefix('-') {
                Some(d) => ('-', d),
                None => ('+', e),
            };
            format!("{m}E{sign}{digits:0>2}")
        }
        None => s,
    }
}

fn coerce_int(v: &mut Value) {
    let replacement = match v {
        Value::String(s) => parse_go_int(s).and_then(number_from_i128),
        Value::Number(n) if n.is_f64() => n
            .as_f64()
            .filter(|f| f.is_finite())
            // Go converts float -> int by truncation.
            .and_then(|f| number_from_i128(f.trunc() as i128)),
        _ => None,
    };
    if let Some(n) = replacement {
        *v = Value::Number(n);
    }
}

fn coerce_bool(v: &mut Value) {
    // Go `decodeBool`: bool, or any integer (non-zero is true). Strings,
    // including "true", are a decode error there and stay untouched.
    if let Value::Number(n) = v {
        let nonzero = n
            .as_i64()
            .map(|i| i != 0)
            .or_else(|| n.as_u64().map(|u| u != 0))
            .or_else(|| n.as_f64().map(|f| f.trunc() != 0.0));
        if let Some(b) = nonzero {
            *v = Value::Bool(b);
        }
    }
}

fn coerce_string(v: &mut Value) {
    // Go `decodeString`: numbers render in decimal; floats use the `E` form.
    if let Value::Number(n) = v {
        *v = Value::String(if let Some(i) = n.as_i64() {
            i.to_string()
        } else if let Some(u) = n.as_u64() {
            u.to_string()
        } else {
            match n.as_f64() {
                Some(f) => go_format_float(f),
                None => return,
            }
        });
    }
}

/// Apply Go's weak decoding to one `proxies:` mapping in place.
pub(crate) fn weak_decode_proxy(map: &mut HashMap<String, Value>) {
    // `KeyReplacer`: `_` and `-` are interchangeable in key names.
    let renames: Vec<(String, String)> = map
        .keys()
        .filter(|k| k.contains('_'))
        .map(|k| (k.clone(), k.replace('_', "-")))
        .filter(|(_, new)| !map.contains_key(new))
        .collect();
    for (old, new) in renames {
        if let Some(v) = map.remove(&old) {
            map.insert(new, v);
        }
    }
    for (key, value) in map.iter_mut() {
        let k = key.as_str();
        if INT_KEYS.contains(&k) && !STRING_KEYS.contains(&k) {
            coerce_int(value);
        } else if BOOL_KEYS.contains(&k) {
            coerce_bool(value);
        } else if STRING_KEYS.contains(&k) && !INT_KEYS.contains(&k) {
            coerce_string(value);
        }
    }
}

/// [`weak_decode_proxy`] over every entry of a list.
pub(crate) fn weak_decode_proxies(list: &mut [HashMap<String, Value>]) {
    for node in list {
        weak_decode_proxy(node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(yaml: &str) -> HashMap<String, Value> {
        let mut m: HashMap<String, Value> = serde_saphyr::from_str(yaml).unwrap();
        weak_decode_proxy(&mut m);
        m
    }

    #[test]
    fn quoted_and_float_numbers_become_integers() {
        let m = node("{port: '8388', mtu: 1400.0, udp-over-tcp-version: '0x2', alterId: '0'}");
        assert_eq!(m["port"], 8388);
        assert_eq!(m["mtu"], 1400);
        assert_eq!(m["udp-over-tcp-version"], 2);
        assert_eq!(m["alterId"], 0);
        assert_eq!(node("{port: 8388.7}")["port"], 8388);
        assert_eq!(node("{port: '1_000'}")["port"], 1000);
        assert_eq!(
            node("{port: '010'}")["port"],
            8,
            "bare leading 0 is octal in base 0"
        );
        // Unparseable text is left for the adapter's own error.
        assert_eq!(node("{port: 'abc'}")["port"], "abc");
    }

    #[test]
    fn integers_become_bools_but_strings_do_not() {
        let m = node("{udp: 1, tls: 0, udp-over-tcp: 2, skip-cert-verify: 'true', tfo: true}");
        assert_eq!(m["udp"], true);
        assert_eq!(m["tls"], false);
        assert_eq!(m["udp-over-tcp"], true);
        // Go: `'udp' expected type 'bool', got unconvertible type 'string'`.
        assert_eq!(m["skip-cert-verify"], "true");
        assert_eq!(m["tfo"], true);
    }

    #[test]
    fn numbers_become_strings_for_string_fields() {
        let m = node("{name: 123, password: 123456, uuid: 1.5}");
        assert_eq!(m["name"], "123");
        assert_eq!(m["password"], "123456");
        assert_eq!(m["uuid"], "1.5E+00");
    }

    #[test]
    fn underscore_keys_alias_hyphen_keys() {
        let m = node("{skip_cert_verify: 1, udp_over_tcp: true, port: 1}");
        assert_eq!(m["skip-cert-verify"], true);
        assert_eq!(m["udp-over-tcp"], true);
        assert!(!m.contains_key("skip_cert_verify"));
        // The hyphen spelling wins when both are present.
        let m = node("{tfo: true, tf_o: false}");
        assert_eq!(m["tfo"], true);
    }
}
