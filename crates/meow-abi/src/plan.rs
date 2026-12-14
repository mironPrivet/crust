//! `fragment`: the writes crust's fragmenter would make for one TCP write.
//!
//! crust's `meow-config` parses `fragment` settings in a `pub(crate)`
//! function this crate cannot reach without depending on the whole config
//! crate, so [`parse_fragment`] mirrors it (same keys, same defaults:
//! `packets` = `tlshello`, `length` = 10-50, `delay` = 1-5, `maxSplit` =
//! none) and builds the same [`FragmentConfig`]; the plan itself is
//! `FragmentConfig::plan_write`, the code `FragmentStream` runs. Xray's
//! `fragment` defaults differ (no `packets` means every write, no `length` is
//! an error): `abi_tests/block4_fragment_test.go` pins that down.

use meow_transport::fragment::{FragmentConfig, FragmentPackets, FragmentRange};
use serde_json::{json, Value};

use crate::json::{from_hex, ok, parse, Reply};

/// As crust's parser: an integer, or `"min-max"` text (a reversed range is an
/// error here; Xray orders it).
fn range(value: &Value, key: &str) -> Result<FragmentRange, String> {
    match value {
        Value::Number(n) => {
            let v = n
                .as_u64()
                .and_then(|u| u32::try_from(u).ok())
                .ok_or_else(|| format!("fragment.{key}: invalid integer"))?;
            Ok(FragmentRange::new(v, v))
        }
        Value::String(text) => {
            FragmentRange::parse(text).map_err(|e| format!("fragment.{key}: {e}"))
        }
        _ => Err(format!("fragment.{key} must be a string or integer")),
    }
}

fn ranges(
    settings: &Value,
    list_keys: &[&str],
    one_keys: &[&str],
    default: FragmentRange,
) -> Result<Vec<FragmentRange>, String> {
    for key in list_keys {
        if let Some(list) = settings.get(*key).and_then(Value::as_array) {
            if !list.is_empty() {
                return list.iter().map(|v| range(v, key)).collect();
            }
        }
    }
    for key in one_keys {
        if let Some(v) = settings.get(*key).filter(|v| !v.is_null()) {
            return Ok(vec![range(v, key)?]);
        }
    }
    Ok(vec![default])
}

/// `{ "type":"fragment", "settings":{...} }` or the bare settings object.
pub fn parse_fragment(cfg: &Value) -> Result<FragmentConfig, String> {
    let settings = match cfg.get("type") {
        Some(Value::String(kind)) if kind == "fragment" => {
            cfg.get("settings").unwrap_or(&Value::Null)
        }
        Some(Value::String(kind)) => return Err(format!("not a fragment mask: {kind:?}")),
        _ => cfg,
    };
    if !settings.is_object() && !settings.is_null() {
        return Err("fragment settings must be an object".into());
    }
    let packets = match settings.get("packets") {
        None | Some(Value::Null) => FragmentPackets::TlsHello,
        Some(Value::String(text)) => FragmentPackets::parse(text).map_err(|e| e.to_string())?,
        Some(Value::Number(n)) => {
            FragmentPackets::parse(&n.to_string()).map_err(|e| e.to_string())?
        }
        Some(_) => return Err("fragment.packets must be a string or integer".into()),
    };
    let max_split = match settings
        .get("max-split")
        .or_else(|| settings.get("maxSplit"))
    {
        None | Some(Value::Null) => FragmentRange::default(),
        Some(v) => range(v, "maxSplit")?,
    };
    let config = FragmentConfig {
        packets,
        lengths: ranges(
            settings,
            &["lengths"],
            &["length"],
            FragmentRange::new(10, 50),
        )?,
        delays: ranges(
            settings,
            &["delays", "intervals"],
            &["interval", "delay"],
            FragmentRange::new(1, 5),
        )?,
        max_split,
    };
    config.validate().map_err(|e| e.to_string())?;
    Ok(config)
}

/// The plan for the `writeIndex`-th write (default 1, the ClientHello) of the
/// bytes in `write_hex`. `writeIndex` is an ABI-only key next to the Xray
/// ones in the config object.
pub fn fragment_plan(cfg_json: &str, write_hex: &str) -> Reply {
    let cfg = parse(cfg_json, "fragment config")?;
    let write = from_hex(write_hex, "write")?;
    let write_index = cfg.get("writeIndex").and_then(Value::as_u64).unwrap_or(1);
    let config = parse_fragment(&cfg)?;
    let Some(plan) = config.plan_write(write_index, &write) else {
        return ok(json!({
            "fragmented": false,
            "writes": [{
                "bytes_hex": hex::encode(&write),
                "delay_ms": 0,
                "delay_ms_min": 0,
                "delay_ms_max": 0,
            }],
        }));
    };
    let writes: Vec<Value> = plan
        .iter()
        .map(|w| {
            json!({
                "bytes_hex": hex::encode(&w.bytes),
                "delay_ms": w.delay.as_millis() as u64,
                "delay_ms_min": w.delay_range.from,
                "delay_ms_max": w.delay_range.to,
            })
        })
        .collect();
    ok(json!({ "fragmented": true, "writes": writes }))
}
