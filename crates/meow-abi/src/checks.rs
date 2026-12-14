//! `crust_abi_finalmask_validate_json`: the checks a `finalmask` object goes
//! through, as a table so that wiring one more check (for instance the
//! `xcommon::finalmask::params` helper, when it lands) is one line in
//! [`CHECKS`].

use serde_json::{json, Value};

use crate::json::{mask_list, ok, parse, Reply};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// One check over the whole object. Errors fail the validation; notes are
/// reported back as `warnings`.
type Check = fn(&Value, Role, &mut Vec<String>) -> Result<(), String>;

/// Run in order; the first error wins.
const CHECKS: &[Check] = &[
    tcp_masks,
    fragment_masks,
    udp_layers,
    udp_obfs,
    quic_params,
    xcommon_params,
];

pub fn validate(cfg_json: &str, role: &str) -> Reply {
    let role = match role {
        "client" => Role::Client,
        "server" => Role::Server,
        other => {
            return Err(format!(
                "role must be \"client\" or \"server\", got {other:?}"
            ))
        }
    };
    let cfg = parse(cfg_json, "finalmask")?;
    if !cfg.is_object() {
        return Err("finalmask must be an object".into());
    }
    let mut warnings = Vec::new();
    for check in CHECKS {
        check(&cfg, role, &mut warnings)?;
    }
    ok(json!({
        "tcp": mask_list(&cfg, "tcp")?.len(),
        "udp": mask_list(&cfg, "udp")?.len(),
        "hasQuicParams": cfg.get("quicParams").is_some_and(|v| !v.is_null()),
        "warnings": warnings,
    }))
}

/// `xcommon::finalmask::params`: `quicParams` and `validate_masks` (types,
/// `udphop` settings, the position rules).
fn xcommon_params(cfg: &Value, role: Role, _: &mut Vec<String>) -> Result<(), String> {
    crate::params::check_params(cfg, role)
}

fn tcp_masks(cfg: &Value, _: Role, _: &mut Vec<String>) -> Result<(), String> {
    meow_transport::finalmask::compile_tcp(&mask_list(cfg, "tcp")?).map(drop)
}

/// `fragment` is skipped by `compile_tcp` (an I/O layer), so its settings are
/// checked here.
fn fragment_masks(cfg: &Value, _: Role, _: &mut Vec<String>) -> Result<(), String> {
    for entry in mask_list(cfg, "tcp")? {
        if entry.get("type").and_then(Value::as_str) == Some("fragment") {
            crate::plan::parse_fragment(&entry)
                .map_err(|e| format!("finalmask.tcp fragment: {e}"))?;
        }
    }
    Ok(())
}

fn udp_layers(cfg: &Value, role: Role, _: &mut Vec<String>) -> Result<(), String> {
    meow_transport::finalmask::compile_udp(&mask_list(cfg, "udp")?, role == Role::Client).map(drop)
}

/// `salamander` (with Gecko's `packetSize`) and `udphop` are skipped by
/// `compile_udp`; the QUIC socket owns them.
fn udp_obfs(cfg: &Value, _: Role, warnings: &mut Vec<String>) -> Result<(), String> {
    for entry in mask_list(cfg, "udp")? {
        let settings = entry.get("settings").unwrap_or(&Value::Null);
        if entry.get("type").and_then(Value::as_str) != Some("salamander") {
            continue; // `udphop` and the per-datagram layers are `compile_udp`'s
        }
        let password = settings
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("");
        if password.is_empty() {
            return Err("finalmask.udp salamander requires a non-empty password".into());
        }
        if password.len() < 4 {
            // Go's `NewSalamanderObfuscator` refuses a PSK under 4 bytes;
            // the `params` check after this one refuses it as well, so this
            // note only shows if that check is taken out of CHECKS.
            warnings.push("salamander password under 4 bytes: Go Xray rejects it".into());
        }
        if let Some(size) = settings.get("packetSize").filter(|v| !v.is_null()) {
            let r: xcommon::finalmask::Range = serde_json::from_value(size.clone())
                .map_err(|e| format!("salamander packetSize: {e}"))?;
            if r.to > 0 && (r.from == 0 || r.to > 2048) {
                return Err("gecko: invalid min/max packet size".into());
            }
        }
    }
    Ok(())
}

/// Xray's `QuicParamsConfig.Build` rules.
fn quic_params(cfg: &Value, _: Role, _: &mut Vec<String>) -> Result<(), String> {
    let Some(q) = cfg.get("quicParams").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let obj = q.as_object().ok_or("quicParams must be an object")?;
    let text = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or("");
    let int = |k: &str| obj.get(k).and_then(Value::as_i64).unwrap_or(0);

    match text("bbrProfile").to_ascii_lowercase().as_str() {
        "" | "conservative" | "standard" | "aggressive" => {}
        _ => return Err("unknown bbr profile".into()),
    }
    let up = bandwidth(text("brutalUp"))?;
    let down = bandwidth(text("brutalDown"))?;
    if up > 0 && up < 65536 {
        return Err("BrutalUp must be at least 65536 bytes per second".into());
    }
    if down > 0 && down < 65536 {
        return Err("BrutalDown must be at least 65536 bytes per second".into());
    }
    match text("congestion").to_ascii_lowercase().as_str() {
        "" | "brutal" | "reno" | "bbr" => {}
        "force-brutal" => {
            if up == 0 {
                return Err("force-brutal requires up".into());
            }
        }
        other => {
            return Err(format!(
                "unknown congestion control: {other}, valid values: reno, bbr, brutal, force-brutal"
            ))
        }
    }
    for (key, name) in [
        ("initStreamReceiveWindow", "InitStreamReceiveWindow"),
        ("maxStreamReceiveWindow", "MaxStreamReceiveWindow"),
        ("initConnectionReceiveWindow", "InitConnectionReceiveWindow"),
        ("maxConnectionReceiveWindow", "MaxConnectionReceiveWindow"),
    ] {
        let v = int(key);
        if v > 0 && v < 16384 {
            return Err(format!("{name} must be at least 16384"));
        }
    }
    let idle = int("maxIdleTimeout");
    if idle != 0 && !(4..=120).contains(&idle) {
        return Err("MaxIdleTimeout must be between 4 and 120".into());
    }
    let keep = int("keepAlivePeriod");
    if keep != 0 && !(2..=60).contains(&keep) {
        return Err("KeepAlivePeriod must be between 2 and 60".into());
    }
    let streams = int("maxIncomingStreams");
    if streams != 0 && streams < 8 {
        return Err("MaxIncomingStreams must be at least 8".into());
    }
    Ok(())
}

/// Xray's `Bandwidth.Bps`: `"100 mbps"` -> bytes per second.
fn bandwidth(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(0);
    }
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let value: f64 = s[..split]
        .parse()
        .map_err(|e| format!("bandwidth {raw:?}: {e}"))?;
    let mul: u64 = match s[split..].trim() {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1000,
        "m" | "mb" | "mbps" => 1_000_000,
        "g" | "gb" | "gbps" => 1_000_000_000,
        "t" | "tb" | "tbps" => 1_000_000_000_000,
        other => return Err(format!("unsupported unit: {other}")),
    };
    Ok((value * mul as f64) as u64 / 8)
}
