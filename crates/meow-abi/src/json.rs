//! Small JSON helpers shared by every module.

use serde_json::{json, Map, Value};

/// What every safe entry point returns: the body of an `{"ok":true,...}`
/// object, or the error text.
pub type Reply = Result<Map<String, Value>, String>;

/// A `{"ok":true, ...}` object from `json!({...})` fields.
pub fn ok(fields: Value) -> Reply {
    match fields {
        Value::Object(map) => Ok(map),
        other => Err(format!("internal: reply is not an object: {other}")),
    }
}

/// Serializes a reply as the C functions return it.
pub fn render(reply: Reply) -> String {
    match reply {
        Ok(mut map) => {
            map.insert("ok".into(), Value::Bool(true));
            Value::Object(map).to_string()
        }
        Err(error) => json!({ "ok": false, "error": error }).to_string(),
    }
}

pub fn parse(text: &str, what: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("{what}: invalid JSON: {e}"))
}

pub fn from_hex(text: &str, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(text.trim()).map_err(|e| format!("{what}: invalid hex: {e}"))
}

/// `finalmask.tcp` / `finalmask.udp` as a list: a bare array, or an object
/// holding it under `key`. Absent is an empty list.
pub fn mask_list(cfg: &Value, key: &str) -> Result<Vec<Value>, String> {
    let list = match cfg {
        Value::Array(_) => cfg,
        Value::Object(map) => match map.get(key) {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(v) => v,
        },
        Value::Null => return Ok(Vec::new()),
        _ => return Err(format!("finalmask.{key} config must be an array or object")),
    };
    list.as_array()
        .cloned()
        .ok_or_else(|| format!("finalmask.{key} must be a list"))
}
