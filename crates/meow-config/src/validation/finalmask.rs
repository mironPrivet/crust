//! Deep `finalmask:` validation for `proxies:` entries (Xray `streamSettings.finalmask`
//! carried verbatim into a crust proxy).
//!
//! The key-name inventory in the parent module only says `finalmask` is a
//! known key. This module looks inside: block shape, the mask lists
//! (`xcommon::finalmask::params::validate_masks`), `quicParams`, and whether
//! the block can act on the outbound at all. A mask the carrier would silently
//! ignore (TCP masks on Hysteria 2, UDP masks on a TCP-only VLESS) is an
//! error, not a no-op.
//!
//! Failure policy is the one of every other bad proxy key: the leaf parse
//! fails, a lenient load keeps the name bound to an unavailable node and logs
//! the reason, `strict: true` refuses the config.

use std::collections::HashMap;

use serde_json::Value;
use tracing::warn;
use xcommon::finalmask::params::{validate_masks, QuicParams, QuicTransport, Role};

/// Keys of a `finalmask:` block, exactly as Xray spells them.
const BLOCK_KEYS: &[&str] = &["tcp", "udp", "quicParams"];

/// What an outbound can do with a `finalmask:` block.
struct Carrier {
    /// Human name used in messages.
    what: String,
    tcp: bool,
    udp: bool,
    /// `quicParams` transport; `None` = no QUIC under this outbound.
    quic: Option<QuicTransport>,
    /// Hysteria 2 `obfs:` is set, which shadows a `salamander` mask.
    top_level_obfs: bool,
}

impl Carrier {
    fn tcp_only(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            tcp: true,
            udp: false,
            quic: None,
            top_level_obfs: false,
        }
    }
}

fn nonempty_str(config: &HashMap<String, Value>, key: &str) -> bool {
    config
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

fn alpn_has_h3(alpn: Option<&Value>) -> bool {
    alpn.and_then(Value::as_array).is_some_and(|list| {
        list.iter()
            .filter_map(Value::as_str)
            .any(|a| a.eq_ignore_ascii_case("h3"))
    })
}

/// The carrier of a `proxies:` entry, `None` for a type that has no
/// `finalmask` (the unknown-key warn covers it there).
fn carrier_for(proxy_type: &str, config: &HashMap<String, Value>) -> Option<Carrier> {
    Some(match proxy_type {
        "ss" => Carrier::tcp_only("a Shadowsocks outbound (TCP only)"),
        "http" => Carrier::tcp_only("an HTTP outbound (TCP only)"),
        "socks5" => Carrier::tcp_only("a SOCKS5 outbound (TCP only)"),
        "direct" => Carrier::tcp_only("a direct outbound (TCP only)"),
        "hysteria2" => Carrier {
            what: "a Hysteria 2 outbound (UDP/QUIC only)".into(),
            tcp: false,
            udp: true,
            quic: Some(QuicTransport::Hysteria),
            top_level_obfs: nonempty_str(config, "obfs"),
        },
        "vless" => vless_carrier(config),
        _ => return None,
    })
}

/// VLESS rides QUIC only for `network: xhttp` + `alpn: [h3]` + TLS and no
/// REALITY — the exact condition `proxy_parser` uses to build the HTTP/3
/// endpoint. Everything else is a TCP stream.
fn vless_carrier(config: &HashMap<String, Value>) -> Carrier {
    let network = config
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let tls = config.get("tls").and_then(Value::as_bool).unwrap_or(false);
    let h3_wanted = network == "xhttp" && alpn_has_h3(config.get("alpn"));
    if h3_wanted && tls && !config.contains_key("reality-opts") {
        return Carrier {
            what: "a VLESS xhttp outbound over HTTP/3 (UDP/QUIC only)".into(),
            tcp: false,
            udp: true,
            quic: Some(QuicTransport::XhttpH3),
            top_level_obfs: false,
        };
    }
    let mut c = Carrier::tcp_only(format!(
        "a VLESS outbound with network '{network}' (TCP stream)"
    ));
    if h3_wanted {
        c.what.push_str(
            "; `alpn: [h3]` only switches xhttp to QUIC with `tls: true` and no `reality-opts`",
        );
    } else if network == "xhttp" {
        c.what
            .push_str("; xhttp uses QUIC only with `alpn: [h3]`, `tls: true`, no `reality-opts`");
    }
    c
}

/// The `type` of every entry must be spelled exactly as the compilers look it
/// up (lower case, no padding): `validate_masks` folds case like Go does, but
/// crust's mask compilers match the literal string, so `Noise` would pass the
/// list check and then fail (or, for `fragment`, be skipped) at build time.
fn check_type_spelling(list: &str, items: &[Value]) -> Result<(), String> {
    for (i, item) in items.iter().enumerate() {
        let Some(kind) = item.get("type").and_then(Value::as_str) else {
            continue;
        };
        if kind != kind.trim().to_ascii_lowercase() {
            return Err(format!(
                "finalmask.{list}[{i}] ({kind}): type must be written lower case without \
                 surrounding spaces, e.g. '{}'",
                kind.trim().to_ascii_lowercase()
            ));
        }
    }
    Ok(())
}

/// Entries need a `type` (the list check reports a missing one as an unknown
/// empty id, which reads oddly).
fn check_type_present(list: &str, items: &[Value]) -> Result<(), String> {
    for (i, item) in items.iter().enumerate() {
        if item.is_object() && !matches!(item.get("type"), Some(Value::String(_))) {
            return Err(format!(
                "finalmask.{list}[{i}]: every mask needs a string `type` and optional `settings`"
            ));
        }
    }
    Ok(())
}

fn list_of<'a>(block: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match block.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(format!(
            "finalmask.{key} must be a list of {{type, settings}} masks"
        )),
    }
}

/// `quicParams` / `quic-params` typed wrongly or in the wrong case would be
/// dropped silently by the parsers, so unknown block keys are refused with a
/// spelling hint.
fn check_block_keys(map: &serde_json::Map<String, Value>) -> Result<(), String> {
    for key in map.keys() {
        if BLOCK_KEYS.contains(&key.as_str()) {
            continue;
        }
        let squashed: String = key
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .collect::<String>()
            .to_ascii_lowercase();
        let hint = BLOCK_KEYS
            .iter()
            .find(|k| k.to_ascii_lowercase() == squashed)
            .map(|k| format!(" (did you mean '{k}'? finalmask keys are spelled as in Xray)"))
            .unwrap_or_default();
        return Err(format!(
            "finalmask: unknown key '{key}'{hint}; allowed keys are tcp, udp, quicParams"
        ));
    }
    Ok(())
}

/// `proxy-protocol` puts its header on the wire first and unmasked, so it may
/// appear once and only as the last entry (ignoring `filter`, which never
/// touches the stream). `validate_masks` leaves this to the compiled list
/// (`xcommon` `proxy_protocol::validate_order`); the rule is mirrored here so
/// a bad order fails with the other validation errors.
fn check_proxy_protocol_order(tcp: &[Value]) -> Result<(), String> {
    let kind = |m: &Value| {
        m.get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let hops: Vec<usize> = (0..tcp.len())
        .filter(|i| kind(&tcp[*i]) == "proxy-protocol")
        .collect();
    if hops.len() > 1 {
        return Err(format!(
            "finalmask.tcp[{}] (proxy-protocol): proxy-protocol may appear only once",
            hops[1]
        ));
    }
    if let Some(&at) = hops.first() {
        let last = (0..tcp.len()).rfind(|i| kind(&tcp[*i]) != "filter");
        if last != Some(at) {
            return Err(format!(
                "finalmask.tcp[{at}] (proxy-protocol): proxy-protocol must be the last entry \
                 of finalmask.tcp (its header goes on the wire first, unmasked)"
            ));
        }
    }
    Ok(())
}

fn check_applicability(c: &Carrier, tcp: &[Value], udp: &[Value]) -> Result<(), String> {
    if !tcp.is_empty() && !c.tcp {
        return Err(format!(
            "finalmask.tcp is set but {} carries no TCP stream; the masks would be silently \
             ignored. Move them to finalmask.udp (QUIC datagram masks) or remove them",
            c.what
        ));
    }
    if !udp.is_empty() && !c.udp {
        return Err(format!(
            "finalmask.udp is set but {} carries no UDP datagrams; the masks would be silently \
             ignored. Use finalmask.tcp, or for VLESS xhttp switch to HTTP/3 \
             (`network: xhttp`, `alpn: [h3]`, `tls: true`, no `reality-opts`)",
            c.what
        ));
    }
    Ok(())
}

fn check_quic_params(c: &Carrier, block: &Value) -> Result<(), String> {
    let Some(raw) = block.get("quicParams").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let Some(transport) = c.quic else {
        return Err(format!(
            "finalmask.quicParams applies to QUIC only (hysteria2, or vless with \
             `network: xhttp` + `alpn: [h3]`); {} has no QUIC connection",
            c.what
        ));
    };
    if !raw.is_object() {
        return Err("finalmask.quicParams must be a mapping".into());
    }
    let params = QuicParams::from_value(raw).map_err(|e| format!("finalmask.quicParams: {e}"))?;
    params
        .resolve(transport, Role::Client)
        .map_err(|e| format!("finalmask.quicParams: {e}"))?;
    let unknown = QuicParams::unknown_fields(raw);
    if !unknown.is_empty() {
        warn!(
            "finalmask.quicParams: unknown keys {} are ignored (spell them as in Xray: \
             congestion, bbrProfile, brutalUp, brutalDown, maxIdleTimeout, ...)",
            unknown.join(", ")
        );
    }
    Ok(())
}

/// Hysteria 2 takes its obfuscation from `obfs:` first; a `salamander` mask
/// beside it would be skipped without a word.
fn check_obfs_conflict(c: &Carrier, udp: &[Value]) -> Result<(), String> {
    if c.top_level_obfs
        && udp
            .iter()
            .any(|m| m.get("type").and_then(Value::as_str) == Some("salamander"))
    {
        return Err(
            "finalmask.udp salamander conflicts with `obfs:` on the same hysteria2 proxy (the \
             mask would be ignored); keep one of them"
                .into(),
        );
    }
    Ok(())
}

/// Checks one `finalmask` value against the outbound `c` it sits on.
fn check_block(c: &Carrier, block: &Value) -> Result<(), String> {
    let map = match block {
        Value::Null => return Ok(()),
        Value::Object(m) => m,
        _ => {
            return Err("finalmask must be a mapping with the keys tcp, udp and quicParams".into())
        }
    };
    check_block_keys(map)?;
    let tcp = list_of(block, "tcp")?;
    let udp = list_of(block, "udp")?;
    check_type_present("tcp", tcp)?;
    check_type_present("udp", udp)?;
    check_type_spelling("tcp", tcp)?;
    check_type_spelling("udp", udp)?;
    validate_masks(tcp, udp, Role::Client).map_err(|e| e.to_string())?;
    check_proxy_protocol_order(tcp)?;
    check_applicability(c, tcp, udp)?;
    check_obfs_conflict(c, udp)?;
    check_quic_params(c, block)
}

/// Validates the `finalmask:` of a `proxies:` / provider node. `Ok` when the
/// node has none or its type takes none. The error carries the
/// `type[name]:` prefix the other leaf parse errors use.
pub(crate) fn check_node(
    proxy_type: &str,
    name: &str,
    config: &HashMap<String, Value>,
) -> Result<(), String> {
    if let Some(block) = config.get("finalmask") {
        if let Some(carrier) = carrier_for(proxy_type, config) {
            check_block(&carrier, block).map_err(|e| format!("{proxy_type}[{name}]: {e}"))?;
        }
    }
    check_xhttp_download(proxy_type, name, config)
}

/// `xhttp-opts.download-settings` (also inside `xhttp-opts.extra`) is a second
/// connection with its own `finalmask`, read with the same rules as a node of
/// its own: `alpn: [h3]` makes it QUIC.
fn check_xhttp_download(
    proxy_type: &str,
    name: &str,
    config: &HashMap<String, Value>,
) -> Result<(), String> {
    if proxy_type != "vless" {
        return Ok(());
    }
    let opts = config.get("xhttp-opts");
    let extra = match opts.and_then(|o| o.get("extra")) {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).ok(),
        Some(v @ Value::Object(_)) => Some(v.clone()),
        _ => None,
    };
    let dl = [opts, extra.as_ref()]
        .into_iter()
        .flatten()
        .flat_map(|src| ["download-settings", "downloadSettings"].map(|k| src.get(k)))
        .flatten()
        .find(|v| v.is_object());
    let Some(Value::Object(dl)) = dl else {
        return Ok(());
    };
    let Some(block) = dl.get("finalmask") else {
        return Ok(());
    };
    let primary_tls = config.get("tls").and_then(Value::as_bool).unwrap_or(false);
    let tls = match dl.get("tls").and_then(Value::as_bool) {
        Some(t) => t,
        None => match dl.get("security").and_then(Value::as_str) {
            Some("tls" | "reality") => true,
            Some("none") => false,
            _ => primary_tls,
        },
    };
    let reality = dl.contains_key("reality-opts") || dl.contains_key("realitySettings");
    let alpn = dl
        .get("alpn")
        .or_else(|| dl.get("tlsSettings").and_then(|s| s.get("alpn")));
    let c = if alpn_has_h3(alpn) && tls && !reality {
        Carrier {
            what: "the xhttp download-settings connection over HTTP/3 (UDP/QUIC only)".into(),
            tcp: false,
            udp: true,
            quic: Some(QuicTransport::XhttpH3),
            top_level_obfs: false,
        }
    } else {
        Carrier::tcp_only("the xhttp download-settings connection (TCP stream)")
    };
    check_block(&c, block).map_err(|e| format!("{proxy_type}[{name}]: download-settings: {e}"))
}

#[cfg(test)]
mod tests;
