//! `finalmask.quicParams`, `finalmask.udp[udphop]` and `finalmask.udp[salamander]`
//! for the QUIC outbounds (hysteria2, VLESS XHTTP over HTTP/3).
//!
//! Parsing and validation come from `xcommon::finalmask::params`; this module
//! reads them out of a proxy block and applies crust's precedence:
//! explicit mihomo keys > `finalmask.*` > crust defaults. The knob mapping is
//! documented in `meow_proxy::quic_params`.
//!
//! What `finalmask.udp` means per transport (decided here, once):
//!
//! | transport | `quicParams` | `salamander` / Gecko | `udphop` | other udp masks |
//! |---|---|---|---|---|
//! | hysteria2 | applied | applied (mihomo `obfs:` wins) | applied (`ports` / `hop-interval` win over its remote part) | applied |
//! | vless xhttp + h3 | applied (`brutal` rejected, as Xray) | applied | applied | applied |
//! | vless on any other transport (tcp, ws, grpc, xhttp over h2, reality) | one warn, not parsed | one warn, not parsed | one warn, not parsed | one warn, not parsed |
//!
//! A config error is returned where the masks act (hysteria2, XHTTP/3). On a
//! TCP-only vless they have no UDP path: the config still loads (subscriptions
//! carry them) and `warn_ignored` says so once.

use std::collections::HashMap;

use meow_proxy::quic_params::{
    warn_unsupported, Congestion, QuicKnobs, QuicParams, QuicTransport, UdpHopSettings, UdpObfs,
};
use serde_json::{Map, Value};

/// Everything `finalmask` says about the QUIC layer of one outbound.
#[derive(Debug, Clone, Default)]
pub(crate) struct FinalmaskQuic {
    pub knobs: QuicKnobs,
    /// `quicParams.udpHop` (hysteria2): `ports`, interval seconds.
    pub native_hop: Option<(String, u64)>,
    pub udphop: Option<UdpHopSettings>,
    pub obfs: Option<UdpObfs>,
}

impl FinalmaskQuic {
    pub(crate) fn is_empty(&self) -> bool {
        self.knobs.is_empty()
            && self.native_hop.is_none()
            && self.udphop.is_none()
            && self.obfs.is_none()
    }
}

/// Mihomo-style kebab spellings of `quicParams` keys, plus the two mihomo
/// window names. `up` / `down` are deliberately not aliased: mihomo's are
/// Mbps, `brutalUp` / `brutalDown` are bits per second (Go semantics).
fn canonical_key(key: &str) -> String {
    match key {
        "initial-stream-receive-window" => return "initStreamReceiveWindow".into(),
        "initial-connection-receive-window" => return "initConnectionReceiveWindow".into(),
        _ => {}
    }
    if !key.contains('-') {
        return key.to_string();
    }
    let mut out = String::with_capacity(key.len());
    let mut upper = false;
    for c in key.chars() {
        if c == '-' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, v) in map {
                out.insert(canonical_key(key), v.clone());
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// `mihomo_up_bytes`: the proxy's own `up` (bytes per second, 0 unset). It
/// satisfies `force-brutal`'s "requires up" when `quicParams.brutalUp` is not
/// written.
pub(crate) fn parse(
    name: &str,
    config: &HashMap<String, Value>,
    transport: QuicTransport,
    mihomo_up_bytes: u64,
) -> Result<FinalmaskQuic, String> {
    let Some(fm) = config.get("finalmask").filter(|v| !v.is_null()) else {
        return Ok(FinalmaskQuic::default());
    };
    let mut out = FinalmaskQuic::default();
    if let Some(raw) = fm.get("quicParams").or_else(|| fm.get("quic-params")) {
        let mut value = canonicalize(raw);
        let force = value
            .get("congestion")
            .and_then(Value::as_str)
            .is_some_and(|c| c.eq_ignore_ascii_case("force-brutal"));
        if mihomo_up_bytes > 0 && force {
            if let Value::Object(map) = &mut value {
                let has_up = map.keys().any(|k| k.eq_ignore_ascii_case("brutalUp"));
                if !has_up {
                    map.insert("brutalUp".into(), Value::from(mihomo_up_bytes.saturating_mul(8)));
                }
            }
        }
        let params = QuicParams::from_value(&value).map_err(|e| format!("finalmask.quicParams: {e}"))?;
        for key in QuicParams::unknown_fields(&value) {
            tracing::warn!("{name}: finalmask.quicParams.{key} is not a known field, ignored");
        }
        out.knobs = QuicKnobs::from_params(&params, transport)
            .map_err(|e| format!("finalmask.quicParams: {e}"))?;
        warn_unsupported(name, &params);
        if transport != QuicTransport::Hysteria && out.knobs.brutal_down.is_some() {
            tracing::warn!(
                "{name}: finalmask.quicParams.brutalDown only applies to Hysteria 2; ignored"
            );
        }
        if params.brutal_up > 0 && params.congestion != Some(Congestion::ForceBrutal) {
            tracing::warn!(
                "{name}: finalmask.quicParams.brutalUp only takes effect with congestion \
                 force-brutal (quiche has no negotiated Brutal); ignored"
            );
        }
        if let Some(hop) = params.udp_hop {
            if transport == QuicTransport::Hysteria {
                out.native_hop = Some((hop.ports.to_string(), hop.interval_secs));
            } else {
                tracing::warn!(
                    "{name}: finalmask.quicParams.udpHop is a Hysteria option; use \
                     finalmask.udp type udphop for XHTTP/3. Ignored"
                );
            }
        }
    }
    parse_udp_list(name, fm, &mut out)?;
    Ok(out)
}

fn parse_udp_list(name: &str, fm: &Value, out: &mut FinalmaskQuic) -> Result<(), String> {
    let Some(udp) = fm.get("udp").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let list = udp.as_array().ok_or("finalmask.udp must be a list")?;
    let kind = |entry: &Value| {
        entry
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_lowercase)
            .unwrap_or_default()
    };
    let hops: Vec<usize> = (0..list.len()).filter(|&i| kind(&list[i]) == "udphop").collect();
    let salamanders = list.iter().filter(|e| kind(e) == "salamander").count();
    if hops.len() > 1 {
        return Err("finalmask.udp: duplicate udphop".into());
    }
    if salamanders > 1 {
        return Err("finalmask.udp: duplicate salamander".into());
    }
    // udphop acts on the socket, below every other mask (Xray: "incorrect index").
    if hops.first().is_some_and(|&i| i + 1 != list.len()) {
        return Err("finalmask.udp: udphop must be the last UDP mask".into());
    }
    for entry in list {
        let settings = entry.get("settings").unwrap_or(&Value::Null);
        match kind(entry).as_str() {
            "udphop" => {
                let hop = UdpHopSettings::from_value(settings)
                    .map_err(|e| format!("finalmask.udp udphop: {e}"))?;
                if hop.remote || hop.remote_once {
                    tracing::warn!(
                        "{name}: finalmask.udp udphop intervalRemote/perConnRemote only rewrites \
                         the client side; the server must redirect the hop range \
                         (nftables/iptables), as with Xray"
                    );
                }
                out.udphop = Some(hop);
            }
            "salamander" => out.obfs = Some(parse_salamander(settings)?),
            _ => {}
        }
    }
    Ok(())
}

fn parse_salamander(settings: &Value) -> Result<UdpObfs, String> {
    let password = settings
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if password.len() < 4 {
        return Err("finalmask.udp salamander: PSK must be at least 4 bytes".into());
    }
    let gecko = match settings
        .get("packetSize")
        .or_else(|| settings.get("packet-size"))
        .filter(|v| !v.is_null())
    {
        None => None,
        Some(v) => {
            let (lo, hi) = meow_proxy::quic_params::parse_int32_range(v)
                .map_err(|e| format!("finalmask.udp salamander.packetSize: {e}"))?;
            if hi <= 0 {
                None
            } else if lo <= 0 || hi > 2048 {
                return Err("finalmask.udp salamander.packetSize: gecko: invalid min/max packet size".into());
            } else {
                Some((lo as u16, hi as u16))
            }
        }
    };
    Ok(UdpObfs {
        password: password.to_string(),
        gecko,
    })
}

/// `finalmask.udp` on a transport with no QUIC/UDP path: say so rather than
/// drop it silently. The content is not validated here.
pub(crate) fn warn_ignored(name: &str, config: &HashMap<String, Value>, transport: &str) {
    let Some(fm) = config.get("finalmask") else {
        return;
    };
    let has_udp = fm
        .get("udp")
        .and_then(Value::as_array)
        .is_some_and(|l| !l.is_empty());
    let has_quic = fm.get("quicParams").or_else(|| fm.get("quic-params")).is_some();
    if has_udp || has_quic {
        tracing::warn!(
            "{name}: finalmask.udp / quicParams do nothing on {transport} (no UDP path); ignored"
        );
    }
}

/// hysteria2 already hops destination ports itself (`ports` /
/// `hop-interval`), so finalmask's port hopping is handed to that machinery:
/// `quicParams.udpHop`, or `udphop` with `intervalRemote` and `remotePorts`
/// but no `remoteIPs`. Returns `(ports, hop interval range)` and strips the
/// consumed part from `fm.udphop`, leaving what only [`HopSocket`] can do
/// (`intervalLocal`, `perConnRemote`, `remoteIPs`).
///
/// [`HopSocket`]: meow_proxy::udp_hop::HopSocket
pub(crate) fn hy2_native_hop(fm: &mut FinalmaskQuic) -> (Option<String>, Option<(u64, u64)>) {
    if let Some((ports, secs)) = fm.native_hop.take() {
        return (Some(ports), Some((secs, secs)));
    }
    let Some(hop) = fm.udphop.as_mut() else {
        return (None, None);
    };
    if !hop.remote || hop.remote_ports.is_empty() || !hop.remote_ips.is_empty() {
        return (None, None);
    }
    let ports = hop.remote_ports.to_string();
    let interval = (hop.interval_min, hop.interval_max);
    hop.remote = false;
    hop.remote_ports = Default::default();
    if !hop.local && !hop.remote_once {
        fm.udphop = None;
    }
    (Some(ports), Some(interval))
}

/// Applies `finalmask` to a VLESS XHTTP/H3 endpoint: `quicParams`, the
/// remaining UDP masks, `salamander` / Gecko (outermost obfuscation) and
/// `udphop` (last, on the socket). `brutal` is refused as in Xray.
#[cfg(feature = "vless")]
pub(crate) fn apply_to_xhttp_h3(
    name: &str,
    config: &HashMap<String, Value>,
    layers: meow_proxy::quic_params::UdpLayers,
    mut ep: meow_proxy::XhttpH3Endpoint,
) -> Result<meow_proxy::XhttpH3Endpoint, String> {
    let fm = parse(name, config, QuicTransport::XhttpH3, 0)?;
    if !layers.is_empty() {
        ep = ep.with_finalmask_udp(layers);
    }
    Ok(ep
        .with_quic_params(fm.knobs)
        .with_obfs(fm.obfs)
        .with_udphop(fm.udphop))
}
