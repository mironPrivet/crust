//! Xray `finalmask.quicParams` mapped onto a quiche client [`quiche::Config`].
//!
//! Parsing, validation and Xray's defaults live in
//! [`xcommon::finalmask::params`] (shared with xrust). This module only decides
//! which crust/quiche knob each field drives and says so for the fields that
//! have none.
//!
//! # Precedence
//!
//! Explicit mihomo keys (`up`, `down`, the four `*-receive-window`, `ports`,
//! `hop-interval`, `obfs`) > `finalmask` (`quicParams`, `udp[udphop]`,
//! `udp[salamander]`) > crust's defaults. Only fields the user wrote reach a
//! knob: an absent field never replaces a crust default with Xray's (crust's
//! windows scale with RAM, its keep-alive is tuned for the hysteria2 driver).
//!
//! # Mapping
//!
//! | quicParams field | quiche / crust knob |
//! |---|---|
//! | `congestion: bbr` | `Bbr2Gcongestion` (crust's default) |
//! | `congestion: reno` | `CongestionControlAlgorithm::Reno` |
//! | `congestion: brutal` (hysteria2 default) | BBRv2: the rate is negotiated, quiche cannot; `up` is ignored with a warning, as for mihomo |
//! | `congestion: force-brutal` | BBRv2 + `set_max_pacing_rate(brutalUp)`: a rate *ceiling*, not a loss-blind fixed rate (quiche has no Brutal). hysteria2: mihomo `up` first, then `brutalUp` |
//! | `brutalUp` / `brutalDown` | hysteria2: fills `up` / `down` (`Hysteria-CC-RX`) when mihomo's are unset; XHTTP/3: the `force-brutal` ceiling |
//! | `init*/max* Stream/ConnectionReceiveWindow` | `initial_max_stream_data_*`, `set_max_stream_window`, `initial_max_data`, `set_max_connection_window` |
//! | `maxIdleTimeout` | `set_max_idle_timeout` |
//! | `keepAlivePeriod` | the driver's ack-eliciting keep-alive timer |
//! | `disablePathMTUDiscovery` | `discover_pmtu(false)` |
//! | `disableChromeParrot` | XHTTP/3: drops the default browser QUIC profile |
//! | `disableGSO` | nothing to do: crust never uses GSO (debug log) |
//! | `udpHop` (`ports`, `interval`) | hysteria2 only, as `ports` / `hop-interval` |
//! | `bbrProfile`, `brutalDisableLossCompensation`, `maxIncomingStreams`, `disableStatelessReset` | unsupported: one `tracing::warn!` per set field ([`warn_unsupported`]) |
//! | `debug` | accepted, no effect |
//!
//! Xray's Chrome parrot pins the idle timeout, windows and stream limit to
//! Chrome's values. crust's equivalent is the browser QUIC profile (always on
//! for XHTTP/3 unless `disableChromeParrot`, on hysteria2 only with
//! `client-fingerprint`). A field written in `quicParams` is applied *after*
//! the profile and overrides its value; it is the user's explicit choice.

pub use xcommon::finalmask::params::{
    parse_bandwidth, parse_int32_range, BbrProfile, Congestion, PortList, QuicParams,
    QuicTransport, QuicUdpHop, UdpHopSettings,
};
pub use xcommon::finalmask::udp::UdpLayers;

/// The knobs of one client connection that `quicParams` sets. `None` leaves
/// crust's default alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuicKnobs {
    /// Explicit congestion controller (`None`: crust's BBRv2).
    pub congestion: Option<Congestion>,
    /// Pacing ceiling in bytes per second, set for `force-brutal` only
    /// (`brutalUp`, or hysteria2's mihomo `up`). quiche has no Brutal, so
    /// this is BBRv2 held under the rate, not a loss-blind fixed rate.
    pub rate_cap_bytes: Option<u64>,
    /// Advertised receive rate (`Hysteria-CC-RX`), bytes per second.
    pub brutal_down: Option<u64>,
    pub init_stream_window: Option<u64>,
    pub max_stream_window: Option<u64>,
    pub init_conn_window: Option<u64>,
    pub max_conn_window: Option<u64>,
    pub max_idle_secs: Option<u64>,
    pub keep_alive_secs: Option<u64>,
    /// `Some(false)` when `disablePathMTUDiscovery` is set.
    pub discover_pmtu: Option<bool>,
    /// `disableChromeParrot`: the browser QUIC profile must not be used.
    pub no_chrome_parrot: bool,
}

/// What `finalmask` adds to one QUIC outbound beyond the mihomo keys.
#[derive(Debug, Clone, Default)]
pub struct QuicExtras {
    pub knobs: QuicKnobs,
    /// `finalmask.udp[type=udphop]` (client side), already stripped of the
    /// parts a mihomo key overrides.
    pub udphop: Option<UdpHopSettings>,
}

fn nonzero(v: u64) -> Option<u64> {
    (v != 0).then_some(v)
}

impl QuicKnobs {
    /// What `params` sets for `transport`. Errors where Xray refuses
    /// (`brutal` on XHTTP/3).
    pub fn from_params(params: &QuicParams, transport: QuicTransport) -> Result<Self, String> {
        // Validates the congestion/transport pair.
        let effective = params.congestion_for(transport)?;
        // Only an explicit `force-brutal` asks for a fixed rate. `brutal`
        // is negotiated with the peer (hysteria2's default), which quiche
        // cannot do: it runs BBRv2, as mihomo's ignored `up` does.
        let brutal = params.congestion == Some(Congestion::ForceBrutal);
        Ok(Self {
            congestion: params.congestion.map(|_| effective),
            rate_cap_bytes: nonzero(params.brutal_up).filter(|_| brutal),
            brutal_down: nonzero(params.brutal_down),
            init_stream_window: nonzero(params.init_stream_receive_window),
            max_stream_window: nonzero(params.max_stream_receive_window),
            init_conn_window: nonzero(params.init_connection_receive_window),
            max_conn_window: nonzero(params.max_connection_receive_window),
            max_idle_secs: nonzero(params.max_idle_timeout),
            keep_alive_secs: nonzero(params.keep_alive_period),
            discover_pmtu: params.disable_path_mtu_discovery.then_some(false),
            no_chrome_parrot: params.disable_chrome_parrot,
        })
    }

    /// The pacing ceiling in quiche's unit (Mbit/s, at least 1).
    pub fn max_pacing_mbps(&self) -> Option<u64> {
        self.rate_cap_bytes
            .map(|bytes| bytes.saturating_mul(8).div_ceil(1_000_000).max(1))
    }

    /// A configured idle timeout without a keep-alive gets one inside it
    /// (half the timeout, 2..=10 s), so an idle tunnel is not dropped by
    /// the timeout the user just set.
    pub fn fit_keep_alive(&mut self) {
        if let (Some(idle), None) = (self.max_idle_secs, self.keep_alive_secs) {
            self.keep_alive_secs = Some((idle / 2).clamp(2, 10));
        }
    }

    /// The controller to run: `Reno` or crust's BBRv2.
    pub fn cc_algorithm(&self) -> quiche::CongestionControlAlgorithm {
        match self.congestion {
            Some(Congestion::Reno) => quiche::CongestionControlAlgorithm::Reno,
            _ => quiche::CongestionControlAlgorithm::Bbr2Gcongestion,
        }
    }

    /// Whether any field is set (nothing to apply or warn about otherwise).
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Writes the set knobs onto `qcfg`, after the caller's defaults and
    /// browser profile, so an explicit value wins over both. `windows` is
    /// false for hysteria2, which merges them into its own window logic.
    pub fn apply(&self, qcfg: &mut quiche::Config, windows: bool) {
        if self.congestion.is_some() {
            qcfg.set_cc_algorithm(self.cc_algorithm());
        }
        if let Some(mbps) = self.max_pacing_mbps() {
            qcfg.set_max_pacing_rate(mbps);
        }
        if windows {
            if let Some(w) = self.init_conn_window {
                qcfg.set_initial_max_data(w);
            }
            if let Some(w) = self.init_stream_window {
                qcfg.set_initial_max_stream_data_bidi_local(w);
                qcfg.set_initial_max_stream_data_bidi_remote(w);
                qcfg.set_initial_max_stream_data_uni(w);
            }
            if let Some(w) = self.max_conn_window {
                qcfg.set_max_connection_window(w);
            }
            if let Some(w) = self.max_stream_window {
                qcfg.set_max_stream_window(w);
            }
        }
        if let Some(secs) = self.max_idle_secs {
            qcfg.set_max_idle_timeout(secs.saturating_mul(1000));
        }
        if let Some(pmtu) = self.discover_pmtu {
            qcfg.discover_pmtu(pmtu);
        }
    }
}

/// One `tracing::warn!` per `quicParams` field crust cannot honour.
/// Call once at proxy build time.
pub fn warn_unsupported(proxy: &str, params: &QuicParams) {
    for field in unsupported_fields(params) {
        tracing::warn!(
            "{proxy}: finalmask.quicParams.{field} is not supported by the quiche transport \
             and is ignored"
        );
    }
    if params.disable_gso {
        tracing::debug!("{proxy}: quicParams.disableGSO: crust never uses GSO, nothing to do");
    }
}

/// The set `quicParams` fields without a crust equivalent, by Xray's name.
pub fn unsupported_fields(params: &QuicParams) -> Vec<&'static str> {
    let mut out = Vec::new();
    if params.bbr_profile != BbrProfile::Standard {
        out.push("bbrProfile");
    }
    if params.brutal_disable_loss_compensation {
        out.push("brutalDisableLossCompensation");
    }
    if params.max_incoming_streams != 0 {
        out.push("maxIncomingStreams");
    }
    if params.disable_stateless_reset {
        out.push("disableStatelessReset");
    }
    out
}

/// `salamander` (plus Gecko `packetSize`) on a transport that has no mihomo
/// `obfs:` key (XHTTP/3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpObfs {
    pub password: String,
    /// Gecko wire-datagram size range; `None` is plain salamander.
    pub gecko: Option<(u16, u16)>,
}

impl UdpObfs {
    /// The driver-side obfuscator config; checks Gecko's size bounds.
    pub fn to_config(&self) -> Result<crate::hysteria2::ObfsConfig, String> {
        Ok(match self.gecko {
            None => crate::hysteria2::ObfsConfig::Salamander {
                password: self.password.clone(),
            },
            Some((min, max)) => {
                let (min_packet_size, max_packet_size) =
                    crate::hysteria2::gecko_packet_sizes(min, max)?;
                crate::hysteria2::ObfsConfig::Gecko {
                    password: self.password.clone(),
                    min_packet_size,
                    max_packet_size,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[allow(
        clippy::needless_pass_by_value,
        reason = "test helper takes the json! literal"
    )]
    fn params(v: serde_json::Value) -> Result<QuicParams, String> {
        QuicParams::from_value(&v)
    }

    fn knobs(v: serde_json::Value, t: QuicTransport) -> Result<QuicKnobs, String> {
        QuicKnobs::from_params(&params(v)?, t)
    }

    #[test]
    fn rejects_invalid_values() {
        // (json, message fragment). Xray's own limits, via xcommon.
        let cases = [
            (json!({"maxIdleTimeout": 3}), "MaxIdleTimeout"),
            (json!({"maxIdleTimeout": 121}), "MaxIdleTimeout"),
            (json!({"keepAlivePeriod": 1}), "KeepAlivePeriod"),
            (json!({"keepAlivePeriod": 61}), "KeepAlivePeriod"),
            (json!({"brutalUp": "1 kbps"}), "BrutalUp"),
            (json!({"brutalDown": "100 kbps"}), "BrutalDown"),
            (json!({"congestion": "cubic"}), "unknown congestion"),
            (json!({"congestion": "force-brutal"}), "requires up"),
            (json!({"bbrProfile": "wild"}), "bbr profile"),
            (json!({"initStreamReceiveWindow": 100}), "16384"),
            (json!({"maxIncomingStreams": 3}), "MaxIncomingStreams"),
        ];
        for (value, want) in cases {
            let err = params(value.clone()).unwrap_err();
            assert!(err.contains(want), "{value}: {err}");
        }
    }

    #[test]
    fn brutal_is_refused_over_xhttp_h3_only() {
        let v = json!({"congestion": "brutal"});
        assert!(knobs(v.clone(), QuicTransport::XhttpH3).is_err());
        assert_eq!(
            knobs(v, QuicTransport::Hysteria).unwrap().congestion,
            Some(Congestion::Brutal)
        );
    }

    #[test]
    fn knobs_map_each_field() {
        let k = knobs(
            json!({
                "congestion": "force-brutal", "brutalUp": "80 mbps", "brutalDown": "40 mbps",
                "initStreamReceiveWindow": 1_048_576, "maxStreamReceiveWindow": 2_097_152,
                "initConnectionReceiveWindow": 4_194_304, "maxConnectionReceiveWindow": 8_388_608,
                "maxIdleTimeout": 20, "keepAlivePeriod": 5,
                "disablePathMTUDiscovery": true, "disableChromeParrot": true,
            }),
            QuicTransport::XhttpH3,
        )
        .unwrap();
        assert_eq!(k.congestion, Some(Congestion::ForceBrutal));
        // Decimal bits -> bytes/s (Go): 80 Mbit/s = 10_000_000 B/s.
        assert_eq!(k.rate_cap_bytes, Some(10_000_000));
        assert_eq!(k.max_pacing_mbps(), Some(80));
        assert_eq!(k.brutal_down, Some(5_000_000));
        assert_eq!(
            (k.init_stream_window, k.max_stream_window),
            (Some(1_048_576), Some(2_097_152))
        );
        assert_eq!(
            (k.init_conn_window, k.max_conn_window),
            (Some(4_194_304), Some(8_388_608))
        );
        assert_eq!((k.max_idle_secs, k.keep_alive_secs), (Some(20), Some(5)));
        assert_eq!(k.discover_pmtu, Some(false));
        assert!(k.no_chrome_parrot);
    }

    #[test]
    fn unset_fields_leave_crust_defaults() {
        let k = knobs(json!({}), QuicTransport::Hysteria).unwrap();
        assert!(k.is_empty());
        // Hysteria's default `brutal` is not an explicit choice.
        assert_eq!(k.congestion, None);
    }

    #[test]
    fn brutal_rate_applies_to_force_brutal_only() {
        let rate = |c: &str| {
            knobs(
                json!({"congestion": c, "brutalUp": "8 mbps"}),
                QuicTransport::Hysteria,
            )
            .unwrap()
            .rate_cap_bytes
        };
        assert_eq!(rate("force-brutal"), Some(1_000_000));
        assert_eq!(rate("brutal"), None);
        assert_eq!(rate("bbr"), None);
        assert_eq!(rate("reno"), None);
    }

    #[test]
    fn keep_alive_fits_inside_a_short_idle_timeout() {
        let mut k = knobs(json!({"maxIdleTimeout": 8}), QuicTransport::XhttpH3).unwrap();
        k.fit_keep_alive();
        assert_eq!(k.keep_alive_secs, Some(4));
        let mut k = knobs(json!({"maxIdleTimeout": 120}), QuicTransport::XhttpH3).unwrap();
        k.fit_keep_alive();
        assert_eq!(k.keep_alive_secs, Some(10));
        // An explicit keep-alive is never overridden.
        let mut k = knobs(
            json!({"maxIdleTimeout": 8, "keepAlivePeriod": 7}),
            QuicTransport::XhttpH3,
        )
        .unwrap();
        k.fit_keep_alive();
        assert_eq!(k.keep_alive_secs, Some(7));
    }

    #[test]
    fn unsupported_fields_are_listed_by_xray_name() {
        let p = params(json!({
            "bbrProfile": "aggressive", "brutalDisableLossCompensation": true,
            "maxIncomingStreams": 64, "disableStatelessReset": true,
            "debug": true, "disableGSO": true,
        }))
        .unwrap();
        assert_eq!(
            unsupported_fields(&p),
            [
                "bbrProfile",
                "brutalDisableLossCompensation",
                "maxIncomingStreams",
                "disableStatelessReset"
            ]
        );
        assert!(unsupported_fields(&QuicParams::default()).is_empty());
    }

    #[test]
    fn udp_obfs_gecko_sizes_are_validated() {
        let ok = UdpObfs {
            password: "pw-pw".into(),
            gecko: Some((600, 1200)),
        };
        assert!(matches!(
            ok.to_config().unwrap(),
            crate::hysteria2::ObfsConfig::Gecko {
                min_packet_size: 600,
                max_packet_size: 1200,
                ..
            }
        ));
        let bad = UdpObfs {
            gecko: Some((1500, 1200)),
            ..ok.clone()
        };
        assert!(bad.to_config().is_err());
        let plain = UdpObfs { gecko: None, ..ok };
        assert!(matches!(
            plain.to_config().unwrap(),
            crate::hysteria2::ObfsConfig::Salamander { .. }
        ));
    }

    /// In-memory QUIC handshake of `client_cfg` against a plain quiche server;
    /// returns the transport parameters the server saw from the client.
    fn handshake_params(mut client_cfg: quiche::Config) -> quiche::TransportParams {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&c, cert.cert.pem()).unwrap();
        std::fs::write(&k, cert.key_pair.serialize_pem()).unwrap();
        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(c.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(k.to_str().unwrap())
            .unwrap();
        server_cfg.set_application_protos(&[b"h3"]).unwrap();
        server_cfg.set_initial_max_data(1 << 20);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_stream_data_bidi_remote(1 << 16);
        server_cfg.enable_dgram(true, 16, 16);

        let (ca, sa): (std::net::SocketAddr, std::net::SocketAddr) = (
            "127.0.0.1:1111".parse().unwrap(),
            "127.0.0.1:2222".parse().unwrap(),
        );
        let scid = quiche::ConnectionId::from_ref(&[1u8; quiche::MAX_CONN_ID_LEN]);
        let mut client =
            quiche::connect(Some("localhost"), &scid, ca, sa, &mut client_cfg).unwrap();
        let sscid = quiche::ConnectionId::from_ref(&[2u8; quiche::MAX_CONN_ID_LEN]);
        let mut server = quiche::accept(&sscid, None, sa, ca, &mut server_cfg).unwrap();
        let mut buf = vec![0u8; 65535];
        for _ in 0..50 {
            while let Ok((n, _)) = client.send(&mut buf) {
                let _ = server.recv(&mut buf[..n], quiche::RecvInfo { from: ca, to: sa });
            }
            while let Ok((n, _)) = server.send(&mut buf) {
                let _ = client.recv(&mut buf[..n], quiche::RecvInfo { from: sa, to: ca });
            }
            if server.is_established() && client.is_established() {
                break;
            }
        }
        assert!(
            server.is_established(),
            "in-memory handshake did not finish"
        );
        server
            .peer_transport_params()
            .cloned()
            .expect("client params")
    }

    #[test]
    fn xhttp_h3_quiche_config_carries_quic_params() {
        let k = knobs(
            json!({
                "maxIdleTimeout": 20, "initConnectionReceiveWindow": 3_000_000,
                "initStreamReceiveWindow": 700_000, "congestion": "reno",
                "disableChromeParrot": true,
            }),
            QuicTransport::XhttpH3,
        )
        .unwrap();
        assert_eq!(k.cc_algorithm(), quiche::CongestionControlAlgorithm::Reno);
        let cfg = crate::xhttp_h3::quiche_config_for_test(true, None, &k);
        let seen = handshake_params(cfg);
        assert_eq!(seen.max_idle_timeout, 20_000);
        assert_eq!(seen.initial_max_data, 3_000_000);
        assert_eq!(seen.initial_max_stream_data_bidi_local, 700_000);
        // Untouched fields keep the XHTTP/3 defaults.
        assert_eq!(seen.initial_max_streams_bidi, 128);
    }

    #[test]
    fn hysteria2_quiche_config_carries_quic_params() {
        let mut quic = knobs(
            json!({"maxIdleTimeout": 12, "disablePathMTUDiscovery": true}),
            QuicTransport::Hysteria,
        )
        .unwrap();
        quic.fit_keep_alive();
        let cfg = crate::hysteria2::Config {
            insecure: true,
            quic,
            ..Default::default()
        };
        let seen = handshake_params(crate::hysteria2::tls::build_quiche_config(&cfg).unwrap());
        assert_eq!(seen.max_idle_timeout, 12_000);
        // Without quicParams crust keeps its 30 s.
        let plain = crate::hysteria2::Config {
            insecure: true,
            ..Default::default()
        };
        let seen = handshake_params(crate::hysteria2::tls::build_quiche_config(&plain).unwrap());
        assert_eq!(seen.max_idle_timeout, 30_000);
    }
}
