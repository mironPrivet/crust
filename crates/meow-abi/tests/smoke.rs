//! Rust-side checks of the safe entry points (the Go harness covers interop).

use crust_abi::api;
use serde_json::{json, Value};

fn body(r: Result<serde_json::Map<String, Value>, String>) -> Value {
    Value::Object(r.expect("reply"))
}

#[test]
fn validate_accepts_and_refuses() {
    let good = json!({
        "tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "10-20", "delay": "1-2"}},
                {"type": "sudoku", "settings": {"password": "pw"}}],
        "udp": [{"type": "mkcp-original"}, {"type": "salamander", "settings": {"password": "secret"}}],
        "quicParams": {"congestion": "bbr", "maxIdleTimeout": 30}
    });
    let r = body(api::validate(&good.to_string(), "client"));
    assert_eq!(r["tcp"], 2);
    assert_eq!(r["udp"], 2);
    assert!(r["hasQuicParams"].as_bool().unwrap());

    for (bad, why) in [
        (json!({"tcp": [{"type": "lua"}]}), "unknown tcp"),
        (json!({"udp": [{"type": "bogus"}]}), "unknown udp"),
        (json!({"quicParams": {"congestion": "cubic"}}), "congestion"),
        (json!({"quicParams": {"maxIdleTimeout": 3}}), "idle"),
        (
            json!({"tcp": [{"type": "fragment", "settings": {"packets": "0-3"}}]}),
            "fragment packets",
        ),
        (
            json!({"udp": [{"type": "salamander", "settings": {}}]}),
            "salamander pw",
        ),
    ] {
        assert!(api::validate(&bad.to_string(), "client").is_err(), "{why}");
    }
    assert!(api::validate("{}", "peer").is_err());
}

#[test]
fn udp_one_shot_round_trips_every_layer() {
    let peer = "192.0.2.1:4000";
    let cfgs = [
        json!([{"type": "mkcp-original"}]),
        json!([{"type": "mkcp-aes128gcm", "settings": {"password": "pw"}}]),
        json!([{"type": "header-srtp"}]),
        json!([{"type": "mkcp-legacy", "settings": {"header": "dns", "value": "a.example"}}]),
        json!([{"type": "sudoku", "settings": {"password": "pw"}}]),
    ];
    for cfg in cfgs {
        for payload in ["", "00", "deadbeef", &"ab".repeat(1200)] {
            let sealed = body(api::udp_seal_once(&cfg.to_string(), true, peer, payload));
            let wire = sealed["wireHex"].as_str().unwrap();
            let opened = body(api::udp_open_once(&cfg.to_string(), false, peer, wire));
            assert_eq!(opened["payloadHex"], payload, "{cfg}");
        }
    }
}

#[test]
fn tcp_pair_script_agrees() {
    let cfg = json!([
        {"type": "header/http", "settings": {}},
        {"type": "sudoku", "settings": {"password": "pw"}}
    ]);
    let steps = json!([
        {"from": "client", "plainHex": "68656c6c6f"},
        {"from": "server", "plainHex": "776f726c64"},
        {"from": "client", "plainHex": ""},
    ]);
    let r = body(api::pair_script(&cfg.to_string(), &steps.to_string()));
    assert_eq!(r["steps"][0]["plainHex"], "68656c6c6f");
    assert_eq!(r["steps"][1]["plainHex"], "776f726c64");
}

#[test]
fn fragment_plan_splits_a_hello() {
    let mut hello = vec![0x16, 3, 1, 0x00, 0x40];
    hello.extend((0..0x40).map(|i| i as u8));
    let cfg = json!({"packets": "tlshello", "length": "10-10", "delay": "5-5"});
    let r = body(api::fragment_plan(&cfg.to_string(), &hex::encode(&hello)));
    assert!(r["fragmented"].as_bool().unwrap());
    let writes = r["writes"].as_array().unwrap();
    assert_eq!(writes.len(), 7); // 64 bytes in 10-byte records
    let total: usize = writes
        .iter()
        .map(|w| w["bytes_hex"].as_str().unwrap().len() / 2 - 5)
        .sum();
    assert_eq!(total, 0x40);
    assert_eq!(writes[0]["delay_ms"], 5);
}

#[cfg(feature = "hy2-obfs")]
#[test]
fn obfs_round_trips() {
    let tx = body(api::obfs_new("gecko", "secret", 0, 0))["handle"]
        .as_u64()
        .unwrap();
    let rx = body(api::obfs_new("gecko", "secret", 0, 0))["handle"]
        .as_u64()
        .unwrap();
    let mut pkt = vec![0xc3u8];
    pkt.extend((0..1231).map(|i| (i * 7) as u8));
    let sealed = body(api::obfs_seal(tx, &hex::encode(&pkt)));
    let dgrams = sealed["datagramsHex"].as_array().unwrap();
    assert!(dgrams.len() >= 2);
    let mut got = None;
    for d in dgrams {
        let r = body(api::obfs_open(rx, "192.0.2.1:443", d.as_str().unwrap()));
        if !r["dropped"].as_bool().unwrap() {
            got = Some(r["payloadHex"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(got.unwrap(), hex::encode(&pkt));
}

#[test]
fn tcp_session_addrs_and_proxy_header() {
    let cfg = json!([{"type": "proxy-protocol", "settings": {"version": 1}}]).to_string();
    let h = body(api::tcp_new(&cfg, "client"))["handle"]
        .as_u64()
        .unwrap();
    body(api::tcp_set_addrs(
        h,
        "192.0.2.10:40000",
        "198.51.100.1:443",
        "",
    ));
    let pre = body(api::tcp_preamble(h));
    let first = pre["segments"][0]["hex"].as_str().unwrap();
    assert_eq!(
        hex::decode(first).unwrap(),
        b"PROXY TCP4 192.0.2.10 198.51.100.1 40000 443\r\n"
    );
    assert_eq!(pre["pending"], false);
    assert!(api::tcp_set_addrs(h, "nonsense", "198.51.100.1:443", "").is_err());
    api::tcp_free(h).unwrap();
}

#[test]
fn tcp_header_custom_handshake_state() {
    let item = |s: &str| json!([{"type": "str", "packet": s}]);
    let cfg = json!([{"type": "header-custom", "settings": {
        "clients": [item("HELLO")], "servers": [item("WORLD")]}}])
    .to_string();
    let c = body(api::tcp_new(&cfg, "client"))["handle"]
        .as_u64()
        .unwrap();
    let pre = body(api::tcp_preamble(c));
    assert_eq!(pre["segments"][0]["hex"], hex::encode("HELLO"));
    assert_eq!(pre["pending"], true, "client waits for the server header");
    assert!(
        api::tcp_write(c, "00").is_err(),
        "payload held while pending"
    );
    let read = body(api::tcp_read(c, &hex::encode("WORLD")));
    assert_eq!(read["pending"], false);
    assert_eq!(read["plainHex"], "");
    body(api::tcp_write(c, "00"));
    // a wrong reply fails the handshake
    let c2 = body(api::tcp_new(&cfg, "client"))["handle"]
        .as_u64()
        .unwrap();
    body(api::tcp_preamble(c2));
    assert!(api::tcp_read(c2, &hex::encode("WORLX")).is_err());
    assert_eq!(body(api::tcp_closed(c2))["failed"], true);
}

#[test]
fn udp_standalone_header_custom_before_and_replies() {
    let item = |s: &str| json!([{"type": "hex", "packet": s}]);
    let cfg = json!([{"type": "header-custom", "settings": {
        "mode": "standalone", "client": item("aabb"), "server": item("ccdd")}}])
    .to_string();
    let peer = "192.0.2.1:4000";
    let sealed = body(api::udp_seal_once(&cfg, true, peer, "01"));
    assert_eq!(sealed["beforeHex"][0], "aabb");
    assert_eq!(sealed["wireHex"], "01");
    let opened = body(api::udp_open_once(&cfg, false, peer, "aabb"));
    assert_eq!(opened["consumed"], true);
    assert_eq!(opened["repliesHex"][0], "ccdd");
}

#[test]
fn noise_exp_and_params() {
    let r = body(api::noise_exp("<b 0d0a><c><c>", 2, 7));
    assert_eq!(r["packetsHex"][0], "0d0a0000000100000002");
    assert_eq!(r["packetsHex"][1], "0d0a0000000300000004");
    assert_eq!(r["fixedLen"], 10);
    assert!(api::noise_exp("<r 70000>", 1, 0).is_err());
    assert!(api::noise_exp("", 1, 0).is_err());

    let cfg = json!({"quicParams": {"brutalUp": "100 mbps", "maxIdleTimeout": 30},
        "udp": [{"type": "udphop", "settings": {"mode": "intervalRemote", "interval": "10-20",
            "remotePorts": "11,13,15-17", "remoteIPs": ["198.51.100.0/24"]}}]})
    .to_string();
    let p = body(api::params_json(&cfg, "client", "xray"));
    assert_eq!(p["quic"]["brutalUp"], 12_500_000);
    assert_eq!(p["udphop"][0]["intervalMin"], 10);
    assert_eq!(p["udphop"][0]["remotePorts"], json!([11, 13, 15, 16, 17]));
    assert!(
        api::params_json(&cfg, "server", "xray").is_err(),
        "udphop is client only"
    );
    assert!(api::validate(&cfg, "server").is_err());
}
