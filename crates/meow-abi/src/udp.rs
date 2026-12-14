//! `finalmask.udp` layers, one datagram at a time.
//!
//! Two shapes of the same operation:
//!
//! * a stateful pipe (`udp_new` ... `udp_free`): counters (`header-srtp`,
//!   `header-wechat`, `header-dtls`), noise resets and `header-custom`
//!   capture/reuse state live as long as the handle, which is what a real
//!   socket has;
//! * a stateless one-shot (`udp_seal_once` / `udp_open_once`): a fresh pipe per
//!   call, so a header counter is at its first value. This is what the
//!   deterministic byte-for-byte comparisons use.
//!
//! `salamander` / `udphop` entries in the list are skipped by crust's
//! `compile_udp` (the QUIC socket owns them); Salamander and Gecko are in
//! [`crate::obfs`].

use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;

use meow_transport::finalmask::{compile_udp, UdpLayer, UdpLayers};
use serde_json::json;

use crate::json::{from_hex, mask_list, ok, parse, Reply};
use crate::registry::Registry;

static PIPES: LazyLock<Registry<UdpLayers>> = LazyLock::new(Registry::new);

fn parse_peer(peer: &str) -> Result<SocketAddr, String> {
    peer.parse()
        .map_err(|e| format!("peer {peer:?} is not ip:port: {e}"))
}

fn compile(cfg_json: &str, client: bool) -> Result<UdpLayers, String> {
    let cfg = parse(cfg_json, "udp config")?;
    let list = mask_list(&cfg, "udp")?;
    compile_udp(&list, client)
}

pub fn udp_new(cfg_json: &str, client: bool) -> Reply {
    let layers = compile(cfg_json, client)?;
    let count = layers.layers.len();
    let handle = PIPES.insert(layers);
    ok(json!({ "handle": handle, "layers": count }))
}

/// The local socket address of a pipe, for the `local_*` / `dst_*` metadata of
/// `header-custom` transforms (Go's `PacketConn.LocalAddr()`).
pub fn udp_set_local(handle: u64, local: &str) -> Reply {
    let local = parse_peer(local)?;
    PIPES.with(handle, |l| {
        for layer in &mut l.layers {
            if let UdpLayer::HeaderCustom(h) = layer {
                h.set_local_addr(Some(local));
            }
        }
    })?;
    ok(json!({}))
}

pub fn udp_free(handle: u64) -> Reply {
    ok(json!({ "freed": PIPES.remove(handle) }))
}

fn seal_with(layers: &UdpLayers, peer: &str, payload_hex: &str) -> Reply {
    let peer = parse_peer(peer)?;
    let payload = from_hex(payload_hex, "payload")?;
    let (noise, wire) = layers.seal(peer, &payload).map_err(|e| e.to_string())?;
    let before: Vec<String> = noise.iter().map(hex::encode).collect();
    // `noiseHex` is the historical name; `beforeHex` is the same list: every
    // datagram that goes out ahead of `wireHex` (noise packets and the
    // handshake request of a standalone header-custom client).
    ok(json!({
        "noiseHex": before,
        "beforeHex": before,
        "wireHex": hex::encode(wire),
    }))
}

fn open_with(layers: &UdpLayers, peer: &str, wire_hex: &str) -> Reply {
    let peer = parse_peer(peer)?;
    let wire = from_hex(wire_hex, "datagram")?;
    // `dropped`: no payload came out (a malformed datagram, or one a layer
    // consumed). `consumed`: a standalone header-custom handshake datagram,
    // whose answer is in `repliesHex` (to send back to `peer`).
    match layers.open_with_replies(peer, &wire) {
        None => ok(json!({
            "dropped": true, "consumed": false, "payloadHex": "", "repliesHex": Vec::<String>::new(),
        })),
        Some(opened) => {
            let replies: Vec<String> = opened.replies.iter().map(hex::encode).collect();
            match opened.payload {
                Some(payload) => ok(json!({
                    "dropped": false, "consumed": false,
                    "payloadHex": hex::encode(payload), "repliesHex": replies,
                })),
                None => ok(json!({
                    "dropped": true, "consumed": true, "payloadHex": "", "repliesHex": replies,
                })),
            }
        }
    }
}

pub fn udp_seal(handle: u64, peer: &str, payload_hex: &str) -> Reply {
    PIPES.with(handle, |l| seal_with(l, peer, payload_hex))?
}

pub fn udp_open(handle: u64, peer: &str, wire_hex: &str) -> Reply {
    PIPES.with(handle, |l| open_with(l, peer, wire_hex))?
}

pub fn udp_seal_once(cfg_json: &str, client: bool, peer: &str, payload_hex: &str) -> Reply {
    seal_with(&compile(cfg_json, client)?, peer, payload_hex)
}

pub fn udp_open_once(cfg_json: &str, client: bool, peer: &str, wire_hex: &str) -> Reply {
    open_with(&compile(cfg_json, client)?, peer, wire_hex)
}

/// Whether the `filter` layers of `cfg` let `ip` in (the TCP and UDP
/// `filter` masks answer the same question about the connection's source).
pub fn filter_permits(cfg_json: &str, ip: &str) -> Reply {
    let layers = compile(cfg_json, true)?;
    let ip: IpAddr = ip.parse().map_err(|e| format!("ip {ip:?}: {e}"))?;
    ok(json!({ "permits": layers.permits(ip) }))
}
