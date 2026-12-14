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
        "udp": [{"type": "salamander", "settings": {"password": "secret"}}, {"type": "mkcp-original"}],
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
