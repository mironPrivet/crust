//! `finalmask.tcp` over a sans-IO [`TcpSession`]: what Rust puts on the wire
//! and what it makes of foreign wire bytes.
//!
//! The Go side owns the socket (a `net.Pipe` end); these calls only turn
//! plaintext into wire bytes and back:
//!
//! * `tcp_new(cfg, role)`: compile the `tcp` mask list (`fragment` is skipped,
//!   it is an I/O layer, see `fragment_plan`), open a session for `client` or
//!   `server`;
//! * `tcp_preamble`: the preamble segments `(hex, delayMs)`, once;
//! * `tcp_write`: the bytes to put on the wire for one plaintext write, the
//!   preamble first if it was not taken yet;
//! * `tcp_read`: the plaintext in foreign wire bytes (partial input is fine,
//!   state is kept).

use std::sync::LazyLock;

use meow_transport::finalmask::{compile_tcp, TcpSession};
use serde_json::{json, Value};

use crate::json::{from_hex, mask_list, ok, parse, Reply};
use crate::registry::Registry;

static SESSIONS: LazyLock<Registry<TcpSession>> = LazyLock::new(Registry::new);

fn is_server(role: &str) -> Result<bool, String> {
    match role {
        "client" => Ok(false),
        "server" => Ok(true),
        other => Err(format!(
            "role must be \"client\" or \"server\", got {other:?}"
        )),
    }
}

pub fn tcp_new(cfg_json: &str, role: &str) -> Reply {
    let server = is_server(role)?;
    let cfg = parse(cfg_json, "tcp config")?;
    let list = mask_list(&cfg, "tcp")?;
    let masks = compile_tcp(&list)?;
    let session = masks.session(server);
    let has_codecs = session.has_codecs();
    let transforms_reads = session.transforms_reads();
    let handle = SESSIONS.insert(session);
    ok(json!({
        "handle": handle,
        "hasCodecs": has_codecs,
        "transformsReads": transforms_reads,
        "masks": masks.masks().len(),
    }))
}

pub fn tcp_preamble(handle: u64) -> Reply {
    let segments = SESSIONS.with(handle, TcpSession::take_preamble)?;
    ok(json!({ "segments": segments_json(&segments) }))
}

fn segments_json(segments: &[(Vec<u8>, std::time::Duration)]) -> Vec<Value> {
    segments
        .iter()
        .map(|(bytes, delay)| json!({ "hex": hex::encode(bytes), "delayMs": delay.as_millis() as u64 }))
        .collect()
}

pub fn tcp_write(handle: u64, plain_hex: &str) -> Reply {
    let plain = from_hex(plain_hex, "plain")?;
    SESSIONS.with(handle, |s| -> Reply {
        let preamble: Vec<u8> = s
            .take_preamble()
            .into_iter()
            .flat_map(|(bytes, _)| bytes)
            .collect();
        let body = if s.has_codecs() {
            s.encode(&plain).map_err(|e| e.to_string())?
        } else {
            plain
        };
        let mut wire = preamble.clone();
        wire.extend_from_slice(&body);
        ok(json!({
            "preambleHex": hex::encode(&preamble),
            "bodyHex": hex::encode(&body),
            "wireHex": hex::encode(&wire),
        }))
    })?
}

pub fn tcp_read(handle: u64, wire_hex: &str) -> Reply {
    let wire = from_hex(wire_hex, "wire")?;
    SESSIONS.with(handle, |s| -> Reply {
        let mut plain = Vec::new();
        if s.transforms_reads() {
            s.decode(&wire, &mut plain).map_err(|e| e.to_string())?;
        } else {
            plain = wire;
        }
        ok(json!({ "plainHex": hex::encode(&plain) }))
    })?
}

pub fn tcp_free(handle: u64) -> Reply {
    ok(json!({ "freed": SESSIONS.remove(handle) }))
}

/// Rust client and Rust server over the same masks, in process: runs `steps`
/// (`[{"from":"client"|"server","plainHex":"..."}]`) and returns for every step
/// the wire bytes the writer produced and the plaintext the reader decoded.
/// For the masks that are not Go-wire-compatible, where only the two crust
/// ends need to agree.
pub fn pair_script(cfg_json: &str, steps_json: &str) -> Reply {
    let cfg = parse(cfg_json, "tcp config")?;
    let list = mask_list(&cfg, "tcp")?;
    let steps = parse(steps_json, "steps")?;
    let steps = steps.as_array().ok_or("steps must be a list")?;
    let masks = compile_tcp(&list)?;
    let mut client = masks.session(false);
    let mut server = masks.session(true);
    let mut out = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let from = step.get("from").and_then(Value::as_str).unwrap_or("");
        let plain = from_hex(
            step.get("plainHex").and_then(Value::as_str).unwrap_or(""),
            "plainHex",
        )?;
        let (writer, reader) = match from {
            "client" => (&mut client, &mut server),
            "server" => (&mut server, &mut client),
            other => {
                return Err(format!(
                    "step {i}: from must be client or server, got {other:?}"
                ))
            }
        };
        let mut wire: Vec<u8> = writer
            .take_preamble()
            .into_iter()
            .flat_map(|(bytes, _)| bytes)
            .collect();
        if writer.has_codecs() {
            wire.extend(
                writer
                    .encode(&plain)
                    .map_err(|e| format!("step {i}: {e}"))?,
            );
        } else {
            wire.extend_from_slice(&plain);
        }
        let mut got = Vec::new();
        if reader.transforms_reads() {
            reader
                .decode(&wire, &mut got)
                .map_err(|e| format!("step {i}: {e}"))?;
        } else {
            got = wire.clone();
        }
        out.push(json!({
            "from": from,
            "wireHex": hex::encode(&wire),
            "plainHex": hex::encode(&got),
        }));
    }
    ok(json!({ "steps": out }))
}
