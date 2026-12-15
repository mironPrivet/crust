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
    #[cfg(test)]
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
                    map.insert(
                        "brutalUp".into(),
                        Value::from(mihomo_up_bytes.saturating_mul(8)),
                    );
                }
            }
        }
        let params =
            QuicParams::from_value(&value).map_err(|e| format!("finalmask.quicParams: {e}"))?;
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
    let hops: Vec<usize> = (0..list.len())
        .filter(|&i| kind(&list[i]) == "udphop")
        .collect();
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
                return Err(
                    "finalmask.udp salamander.packetSize: gecko: invalid min/max packet size"
                        .into(),
                );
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
    let has_quic = fm
        .get("quicParams")
        .or_else(|| fm.get("quic-params"))
        .is_some();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_parser::parse_hysteria2;
    use meow_proxy::quic_params::Congestion;
    use std::sync::Arc;

    fn node(yaml: &str) -> HashMap<String, Value> {
        serde_saphyr::from_str(yaml).unwrap()
    }

    const HY2: &str = "name: hy\ntype: hysteria2\nserver: 198.51.100.1\nport: 443\npassword: secret\nskip-cert-verify: true\n";

    fn hy2(extra: &str) -> Result<meow_proxy::Hy2Adapter, String> {
        let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
            Arc::new(meow_proxy::dialer::DirectDialer);
        parse_hysteria2("hy", &node(&format!("{HY2}{extra}")), &dialer, None)
    }

    fn fm(yaml: &str, t: QuicTransport) -> Result<FinalmaskQuic, String> {
        parse("n", &node(yaml), t, 0)
    }

    #[test]
    fn quic_params_camel_and_kebab_spellings_agree() {
        let camel = "finalmask:\n  quicParams:\n    maxIdleTimeout: 20\n    keepAlivePeriod: 6\n    initStreamReceiveWindow: 1048576\n    initConnectionReceiveWindow: 4194304\n    disablePathMTUDiscovery: true\n";
        let kebab = "finalmask:\n  quicParams:\n    max-idle-timeout: 20\n    keep-alive-period: 6\n    initial-stream-receive-window: 1048576\n    initial-connection-receive-window: 4194304\n    disable-path-mtu-discovery: true\n";
        let a = fm(camel, QuicTransport::Hysteria).unwrap();
        let b = fm(kebab, QuicTransport::Hysteria).unwrap();
        assert_eq!(a.knobs, b.knobs);
        assert_eq!(a.knobs.max_idle_secs, Some(20));
        assert_eq!(a.knobs.keep_alive_secs, Some(6));
        assert_eq!(a.knobs.init_stream_window, Some(1_048_576));
        assert_eq!(a.knobs.init_conn_window, Some(4_194_304));
        assert_eq!(a.knobs.discover_pmtu, Some(false));
        // `quic-params` is accepted for `quicParams`.
        let alias = fm(
            "finalmask:\n  quic-params:\n    maxIdleTimeout: 20\n",
            QuicTransport::Hysteria,
        )
        .unwrap();
        assert_eq!(alias.knobs.max_idle_secs, Some(20));
    }

    #[test]
    fn quic_params_invalid_values_are_config_errors() {
        let cases = [
            ("maxIdleTimeout: 3", "MaxIdleTimeout"),
            ("keepAlivePeriod: 1", "KeepAlivePeriod"),
            ("brutalUp: 1 kbps", "BrutalUp"),
            ("congestion: cubic", "unknown congestion"),
            ("congestion: force-brutal", "requires up"),
            ("bbrProfile: wild", "bbr profile"),
        ];
        for (field, want) in cases {
            let yaml = format!("finalmask:\n  quicParams:\n    {field}\n");
            for t in [QuicTransport::Hysteria, QuicTransport::XhttpH3] {
                let err = fm(&yaml, t).unwrap_err();
                assert!(err.contains(want), "{field}: {err}");
            }
        }
        // `brutal` has no negotiation over XHTTP/3.
        let yaml = "finalmask:\n  quicParams:\n    congestion: brutal\n";
        assert!(fm(yaml, QuicTransport::XhttpH3).is_err());
        assert!(fm(yaml, QuicTransport::Hysteria).is_ok());
    }

    #[test]
    fn udphop_and_salamander_table() {
        let ok = |udp: &str| {
            fm(
                &format!("finalmask:\n  udp:\n{udp}"),
                QuicTransport::XhttpH3,
            )
        };
        let sal = "    - type: salamander\n      settings:\n        password: swordfish\n";
        let gecko = "    - type: salamander\n      settings:\n        password: swordfish\n        packetSize: 600-1200\n";
        let hop = "    - type: udphop\n      settings:\n        mode: intervalLocal\n        interval: 5-10\n";

        let r = ok(sal).unwrap();
        assert_eq!(
            r.obfs,
            Some(UdpObfs {
                password: "swordfish".into(),
                gecko: None
            })
        );
        let r = ok(gecko).unwrap();
        assert_eq!(r.obfs.unwrap().gecko, Some((600, 1200)));
        // Order: salamander first, udphop last.
        let r = ok(&format!("{sal}{hop}")).unwrap();
        let h = r.udphop.unwrap();
        assert!(h.local && !h.remote && (h.interval_min, h.interval_max) == (5, 10));
        assert!(r.obfs.is_some());

        let errs = [
            (format!("{hop}{sal}"), "udphop must be the last"),
            (format!("{hop}{hop}"), "duplicate udphop"),
            (format!("{sal}{sal}"), "duplicate salamander"),
            ("    - type: salamander\n      settings:\n        password: abc\n".to_string(), "PSK"),
            ("    - type: salamander\n      settings:\n        password: swordfish\n        packetSize: 100-9000\n".to_string(), "gecko"),
            ("    - type: udphop\n      settings:\n        mode: intervalLocal\n        interval: 4\n".to_string(), "at least 5"),
            ("    - type: udphop\n      settings:\n        mode: sideways\n".to_string(), "invalid mode"),
        ];
        for (udp, want) in errs {
            let err = ok(&udp).unwrap_err();
            assert!(err.contains(want), "{udp}: {err}");
        }
    }

    #[test]
    fn udphop_remote_modes_parse_with_ports_and_ips() {
        let r = fm(
            "finalmask:\n  udp:\n    - type: udphop\n      settings:\n        mode: intervalLocal,intervalRemote\n        interval: 5\n        remotePorts: 20000-20100,443\n        remoteIPs: [198.51.100.0/24]\n",
            QuicTransport::XhttpH3,
        )
        .unwrap();
        let h = r.udphop.unwrap();
        assert!(h.local && h.remote && !h.remote_once);
        assert_eq!(h.remote_ports.to_string(), "20000-20100,443");
        assert_eq!(h.remote_ips.len(), 1);
    }

    #[test]
    fn quic_udp_hop_native_to_hysteria_only() {
        let y =
            "finalmask:\n  quicParams:\n    udpHop:\n      ports: 20000-20100\n      interval: 7\n";
        let r = fm(y, QuicTransport::Hysteria).unwrap();
        assert_eq!(r.native_hop, Some(("20000-20100".into(), 7)));
        let r = fm(y, QuicTransport::XhttpH3).unwrap();
        assert!(r.native_hop.is_none());
        let bad =
            "finalmask:\n  quicParams:\n    udpHop:\n      ports: 20000-20100\n      interval: 2\n";
        assert!(fm(bad, QuicTransport::Hysteria)
            .unwrap_err()
            .contains("at least 5"));
    }

    // -- precedence on a real hysteria2 block --------------------------------

    #[test]
    fn mihomo_windows_beat_quic_params() {
        let a = hy2("initial-stream-receive-window: 2000000\nfinalmask:\n  quicParams:\n    initStreamReceiveWindow: 1000000\n    maxStreamReceiveWindow: 3000000\n").unwrap();
        let w = a.config_for_test().windows;
        // Explicit mihomo key wins; the field mihomo left unset takes quicParams.
        assert_eq!(w.initial_stream, Some(2_000_000));
        assert_eq!(w.max_stream, Some(3_000_000));
        assert_eq!(w.initial_conn, None);
        // Neither set: crust's own defaults stay (None here).
        let b = hy2("").unwrap();
        assert_eq!(b.config_for_test().windows, Default::default());
    }

    #[test]
    fn mihomo_obfs_ports_and_hop_interval_beat_finalmask() {
        let y = "obfs: salamander\nobfs-password: mihomo-pw\nports: 30000-30100\nhop-interval: 11\nfinalmask:\n  quicParams:\n    udpHop:\n      ports: 40000-40100\n      interval: 9\n  udp:\n    - type: salamander\n      settings:\n        password: finalmask-pw\n";
        let a = hy2(y).unwrap();
        let c = a.config_for_test();
        assert_eq!(c.hop_ports, "30000-30100");
        assert_eq!(c.hop_interval_min_secs, 11);
        match c.obfs.as_ref().unwrap() {
            meow_proxy::ObfsConfigForTest::Salamander { password } => {
                assert_eq!(password, "mihomo-pw");
            }
            other => panic!("unexpected obfs {other:?}"),
        }
    }

    #[test]
    fn finalmask_fills_what_mihomo_left_unset() {
        let y = "finalmask:\n  quicParams:\n    udpHop:\n      ports: 40000-40100\n      interval: 9\n  udp:\n    - type: salamander\n      settings:\n        password: finalmask-pw\n        packetSize: 600-1200\n";
        let a = hy2(y).unwrap();
        let c = a.config_for_test();
        assert_eq!(c.hop_ports, "40000-40100");
        assert_eq!((c.hop_interval_min_secs, c.hop_interval_max_secs), (9, 9));
        assert!(matches!(
            c.obfs,
            Some(meow_proxy::ObfsConfigForTest::Gecko {
                min_packet_size: 600,
                max_packet_size: 1200,
                ..
            })
        ));
    }

    #[test]
    fn force_brutal_uses_mihomo_up_first_then_brutal_up() {
        // mihomo `up` (Mbps) satisfies "force-brutal requires up".
        let a = hy2("up: 40\nfinalmask:\n  quicParams:\n    congestion: force-brutal\n").unwrap();
        let q = &a.config_for_test().quic;
        assert_eq!(q.congestion, Some(Congestion::ForceBrutal));
        assert_eq!(q.rate_cap_bytes, Some(5_000_000));
        // Both written: mihomo's `up` wins over brutalUp.
        let b = hy2("up: 40\nfinalmask:\n  quicParams:\n    congestion: force-brutal\n    brutalUp: 80 mbps\n").unwrap();
        assert_eq!(b.config_for_test().quic.rate_cap_bytes, Some(5_000_000));
        // Only brutalUp.
        let c =
            hy2("finalmask:\n  quicParams:\n    congestion: force-brutal\n    brutalUp: 80 mbps\n")
                .unwrap();
        assert_eq!(c.config_for_test().quic.rate_cap_bytes, Some(10_000_000));
        // Plain `brutal` (the hysteria2 default) never caps: BBR + the old warning.
        let d = hy2("up: 40\n").unwrap();
        assert_eq!(d.config_for_test().quic.rate_cap_bytes, None);
    }

    #[test]
    fn down_and_brutal_down_set_the_advertised_rate() {
        let a = hy2("finalmask:\n  quicParams:\n    brutalDown: 80 mbps\n").unwrap();
        assert_eq!(a.config_for_test().rx_bps, 10_000_000);
        // mihomo `down` (Mbps) wins.
        let b = hy2("down: 20\nfinalmask:\n  quicParams:\n    brutalDown: 80 mbps\n").unwrap();
        assert_eq!(b.config_for_test().rx_bps, 2_500_000);
    }

    #[test]
    fn hysteria2_udphop_handoff() {
        // intervalRemote + remotePorts (no remoteIPs) rides the native hop.
        let a = hy2("finalmask:\n  udp:\n    - type: udphop\n      settings:\n        mode: intervalRemote\n        interval: 6-9\n        remotePorts: 50000-50050\n").unwrap();
        let c = a.config_for_test();
        assert_eq!(c.hop_ports, "50000-50050");
        assert_eq!((c.hop_interval_min_secs, c.hop_interval_max_secs), (6, 9));
        assert!(c.udphop.is_none(), "fully consumed by the native hop");
        // intervalLocal stays a socket rotation, with native ports beside it.
        let b = hy2("ports: 30000-30010\nfinalmask:\n  udp:\n    - type: udphop\n      settings:\n        mode: intervalLocal\n        interval: 5\n").unwrap();
        let c = b.config_for_test();
        assert_eq!(c.hop_ports, "30000-30010");
        assert!(c.udphop.as_ref().unwrap().local);
    }

    #[test]
    fn unsupported_quic_params_do_not_fail_the_config() {
        let a = hy2("finalmask:\n  quicParams:\n    bbrProfile: aggressive\n    maxIncomingStreams: 64\n    disableStatelessReset: true\n    brutalDisableLossCompensation: true\n    disableGSO: true\n").unwrap();
        assert!(a.config_for_test().quic.is_empty());
    }

    // -- vless -----------------------------------------------------------------

    #[cfg(feature = "vless")]
    const VLESS_H3: &str = "name: v\ntype: vless\nserver: 198.51.100.1\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\ntls: true\nservername: up.example.com\nalpn: [h3]\nnetwork: xhttp\nxhttp-opts:\n  path: /up\n  mode: stream-one\n";

    #[cfg(feature = "vless")]
    fn vless(yaml: &str) -> Result<Arc<dyn meow_common::Proxy>, String> {
        crate::proxy_parser::parse_proxy(&node(yaml), true)
    }

    #[cfg(feature = "vless")]
    #[test]
    fn vless_xhttp_h3_accepts_quic_params_salamander_and_udphop() {
        let y = format!(
            "{VLESS_H3}finalmask:\n  quicParams:\n    congestion: force-brutal\n    brutalUp: 60 mbps\n    maxIdleTimeout: 30\n    bbrProfile: aggressive\n  udp:\n    - type: salamander\n      settings:\n        password: swordfish\n        packetSize: 600-1200\n    - type: udphop\n      settings:\n        mode: intervalLocal\n        interval: 5-10\n"
        );
        assert!(vless(&y).is_ok());
    }

    #[cfg(feature = "vless")]
    #[test]
    fn vless_xhttp_h3_rejects_brutal_and_bad_masks() {
        let cases = [
            ("quicParams:\n    congestion: brutal\n", "force-brutal"),
            ("quicParams:\n    maxIdleTimeout: 3\n", "MaxIdleTimeout"),
            ("quicParams:\n    keepAlivePeriod: 1\n", "KeepAlivePeriod"),
            ("quicParams:\n    brutalUp: 1 kbps\n", "BrutalUp"),
            ("udp:\n    - type: udphop\n      settings:\n        mode: intervalLocal\n        interval: 4\n", "at least 5"),
            ("udp:\n    - type: salamander\n      settings:\n        password: ab\n", "PSK"),
        ];
        for (body, want) in cases {
            let err = vless(&format!("{VLESS_H3}finalmask:\n  {body}"))
                .err()
                .expect(body);
            assert!(err.contains(want), "{body}: {err}");
        }
    }

    /// No UDP path (TCP, xhttp over h2): the masks would be silently ignored,
    /// so validation refuses the config instead (see `validation::finalmask`).
    #[cfg(feature = "vless")]
    #[test]
    fn vless_without_a_udp_path_refuses_quic_masks() {
        let tcp = "name: v\ntype: vless\nserver: 198.51.100.1\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\ntls: true\nservername: a.example.com\nfinalmask:\n  quicParams:\n    maxIdleTimeout: 3\n  udp:\n    - type: udphop\n      settings:\n        mode: intervalLocal\n";
        let err = vless(tcp).err().expect("tcp vless + udp masks");
        assert!(err.contains("silently ignored"), "{err}");
        let h2 = VLESS_H3.replace("alpn: [h3]\n", "alpn: [h2]\n");
        let y = format!("{h2}finalmask:\n  udp:\n    - type: salamander\n      settings:\n        password: swordfish\n");
        let err = vless(&y).err().expect("xhttp h2 + udp masks");
        assert!(err.contains("silently ignored"), "{err}");
    }
}
