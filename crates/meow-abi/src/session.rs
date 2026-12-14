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

use std::net::SocketAddr;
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

/// State of a session after a call, for the Go driver: whether it must keep
/// feeding reads, whether the handshake failed (drop the connection after the
/// writes), and the PROXY source a server read.
fn state_json(s: &TcpSession) -> Value {
    json!({
        "pending": s.handshake_pending(),
        "failed": s.handshake_failed(),
        "proxyPending": s.proxy_header_pending(),
        "peerSource": s.peer_source().map(|a| a.to_string()),
        "transformsReads": s.transforms_reads(),
    })
}

fn reply_segments(s: &mut TcpSession, segments: Vec<(Vec<u8>, std::time::Duration)>) -> Reply {
    let mut out = ok(json!({ "segments": segments_json(&segments) }))?;
    if let Value::Object(state) = state_json(s) {
        out.extend(state);
    }
    Ok(out)
}

/// What can be written now: the preamble on the first call (PROXY header, raw
/// preambles, the `header-custom` writes up to its first read), afterwards the
/// handshake writes produced since the last call. Call it after every
/// `tcp_read` (also after one that failed) and `tcp_closed`.
pub fn tcp_preamble(handle: u64) -> Reply {
    SESSIONS.with(handle, |s| -> Reply {
        let segments = s.take_handshake_writes();
        reply_segments(s, segments)
    })?
}

/// `proxy-protocol` / `header-custom`: the socket addresses (`source` is the
/// original inbound source, `""` for none). Call before the first preamble.
pub fn tcp_set_addrs(handle: u64, local: &str, remote: &str, source: &str) -> Reply {
    let addr = |text: &str, what: &str| -> Result<SocketAddr, String> {
        text.parse()
            .map_err(|e| format!("{what} {text:?} is not ip:port: {e}"))
    };
    let (local, remote) = (addr(local, "local")?, addr(remote, "remote")?);
    let source = match source {
        "" => None,
        text => Some(addr(text, "source")?),
    };
    SESSIONS.with(handle, |s| s.set_addrs(local, remote, source))?;
    ok(json!({}))
}

/// The read side ended (EOF/timeout): the engine fails and a server queues its
/// `errors[i]`; returns the writes like [`tcp_preamble`].
pub fn tcp_closed(handle: u64) -> Reply {
    SESSIONS.with(handle, |s| -> Reply {
        s.on_read_closed();
        let segments = s.take_handshake_writes();
        reply_segments(s, segments)
    })?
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
            .take_handshake_writes()
            .into_iter()
            .flat_map(|(bytes, _)| bytes)
            .collect();
        ok_or_pending(s)?;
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

/// Payload may not be written while a `header-custom` handshake is pending
/// (also for sessions without codecs, where `encode` is not called).
fn ok_or_pending(s: &TcpSession) -> Result<(), String> {
    if s.handshake_failed() {
        return Err("header auth failed".into());
    }
    if s.handshake_pending() {
        return Err("header-custom handshake is not finished".into());
    }
    Ok(())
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
        let mut reply = ok(json!({ "plainHex": hex::encode(&plain) }))?;
        if let Value::Object(state) = state_json(s) {
            reply.extend(state);
        }
        Ok(reply)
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
