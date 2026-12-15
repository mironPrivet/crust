//! `crust_abi_params_json`: `finalmask.quicParams` and `finalmask.udp[udphop]`
//! resolved through `xcommon::finalmask::params`, and the mask-list rules
//! (`validate_masks`).
//!
//! This is what `checks.rs` wires into the validation table, and what the Go
//! side compares number for number (bytes per second, the expanded port list,
//! the interval bounds).

use serde_json::{json, Value};
use xcommon::finalmask::params::{
    validate_masks, validate_masks_for, MaskCompat, QuicParams, QuicTransport, Role, UdpHopSettings,
};

use crate::checks::Role as CheckRole;
use crate::json::{mask_list, ok, parse, Reply};

pub fn role(r: CheckRole) -> Role {
    match r {
        CheckRole::Client => Role::Client,
        CheckRole::Server => Role::Server,
    }
}

/// `quicParams`, then every `udphop` entry of `udp`, then the list rules (as
/// the xrust rule set, which is what `validate_masks` applies).
pub fn check_params(cfg: &Value, role: CheckRole) -> Result<(), String> {
    if let Some(q) = cfg.get("quicParams").filter(|v| !v.is_null()) {
        QuicParams::from_value(q)?;
    }
    validate_masks(
        &mask_list(cfg, "tcp")?,
        &mask_list(cfg, "udp")?,
        self::role(role),
    )
    .map_err(String::from)
}

/// Go-rule list check only (no xrust-only masks, no xrust ordering limits).
#[allow(
    dead_code,
    reason = "kept for the Go harness; the validate table uses the xrust rules"
)]
pub fn check_masks_xray(cfg: &Value, role: CheckRole) -> Result<(), String> {
    validate_masks_for(
        &mask_list(cfg, "tcp")?,
        &mask_list(cfg, "udp")?,
        self::role(role),
        MaskCompat::Xray,
    )
    .map_err(String::from)
}

/// The resolved values of a `finalmask` object `{quicParams, udp:[udphop]}`.
/// `compat` is `"xray"` or `"xrust"` for the list rules.
pub fn params_json(cfg_json: &str, role_name: &str, compat: &str) -> Reply {
    let role_v = match role_name {
        "client" => CheckRole::Client,
        "server" => CheckRole::Server,
        other => {
            return Err(format!(
                "role must be \"client\" or \"server\", got {other:?}"
            ))
        }
    };
    let cfg = parse(cfg_json, "finalmask")?;
    let compat = match compat {
        "xray" => MaskCompat::Xray,
        "xrust" | "" => MaskCompat::Xrust,
        other => return Err(format!("compat must be xray or xrust, got {other:?}")),
    };
    validate_masks_for(
        &mask_list(&cfg, "tcp")?,
        &mask_list(&cfg, "udp")?,
        role(role_v),
        compat,
    )
    .map_err(String::from)?;
    let quic = match cfg.get("quicParams").filter(|v| !v.is_null()) {
        None => Value::Null,
        Some(q) => quic_json(&QuicParams::from_value(q)?)?,
    };
    let mut hops = Vec::new();
    for entry in mask_list(&cfg, "udp")? {
        if entry
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_lowercase)
            .as_deref()
            == Some("udphop")
        {
            let settings = entry.get("settings").unwrap_or(&Value::Null);
            hops.push(hop_json(&UdpHopSettings::from_value(settings)?));
        }
    }
    ok(json!({ "quic": quic, "udphop": hops }))
}

fn quic_json(q: &QuicParams) -> Result<Value, String> {
    let r = q.resolve(QuicTransport::Hysteria, Role::Client)?;
    Ok(json!({
        "congestion": q.congestion.map(meow_proxy::quic_params::Congestion::as_str),
        "bbrProfile": q.bbr_profile.as_str(),
        "brutalUp": q.brutal_up,
        "brutalDown": q.brutal_down,
        "brutalDisableLossCompensation": q.brutal_disable_loss_compensation,
        "initStreamReceiveWindow": q.init_stream_receive_window,
        "maxStreamReceiveWindow": q.max_stream_receive_window,
        "initConnectionReceiveWindow": q.init_connection_receive_window,
        "maxConnectionReceiveWindow": q.max_connection_receive_window,
        "maxIdleTimeout": q.max_idle_timeout,
        "keepAlivePeriod": q.keep_alive_period,
        "maxIncomingStreams": q.max_incoming_streams,
        "disablePathMtuDiscovery": q.disable_path_mtu_discovery,
        "disableChromeParrot": q.disable_chrome_parrot,
        "disableGso": q.disable_gso,
        "disableStatelessReset": q.disable_stateless_reset,
        "hysteriaClient": {
            "congestion": r.congestion.as_str(),
            "maxIdleTimeoutSecs": r.max_idle_timeout_secs,
            "keepAliveSecs": r.keep_alive_secs,
            "maxIncomingStreams": r.max_incoming_streams,
            "chromeParrot": r.chrome_parrot,
        },
    }))
}

fn hop_json(h: &UdpHopSettings) -> Value {
    json!({
        "local": h.local,
        "remote": h.remote,
        "remoteOnce": h.remote_once,
        "intervalMin": h.interval_min,
        "intervalMax": h.interval_max,
        "remoteIPs": h.remote_ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "remotePorts": h.ports(),
    })
}
