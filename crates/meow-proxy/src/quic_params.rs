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

pub use xcommon::finalmask::udp::UdpLayers;
pub use xcommon::finalmask::params::{
    parse_bandwidth, parse_int32_range, BbrProfile, Congestion, PortList, QuicParams, QuicTransport, QuicUdpHop,
    UdpHopSettings,
};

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
