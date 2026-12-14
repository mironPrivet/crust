//! Table-driven tests of the deep `finalmask:` checks: block shape, mask
//! lists, `quicParams`, the carrier matrix and the strict / lenient policy.

use std::collections::HashMap;

use super::check_node;

/// `yaml` is a whole proxy entry; the error (if any) is `check_node`'s.
fn check(yaml: &str) -> Result<(), String> {
    let cfg: HashMap<String, serde_json::Value> = serde_saphyr::from_str(yaml).unwrap();
    let ty = cfg["type"].as_str().unwrap().to_owned();
    let name = cfg["name"].as_str().unwrap().to_owned();
    check_node(&ty, &name, &cfg)
}

const SS: &str = "name: nd\ntype: ss\nserver: s\nport: 1\npassword: p\ncipher: aes-128-gcm\n";
const VLESS: &str =
    "name: nd\ntype: vless\nserver: s\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\n";
const HY2: &str = "name: nd\ntype: hysteria2\nserver: s\nport: 443\npassword: p\n";
const H3: &str = "network: xhttp\ntls: true\nalpn: [h3]\n";

/// Asserts that `base + extra` is accepted (`needle == None`) or rejected with
/// a message containing `needle`.
fn expect(base: &str, extra: &str, needle: Option<&str>) {
    let yaml = format!("{base}{extra}");
    match (check(&yaml), needle) {
        (Ok(()), None) => {}
        (Err(e), Some(n)) => assert!(e.contains(n), "wanted {n:?} in {e:?}\n{yaml}"),
        (r, n) => panic!("got {r:?}, wanted {n:?}\n{yaml}"),
    }
}

#[test]
fn no_finalmask_or_unrelated_type_is_untouched() {
    expect(SS, "", None);
    expect(HY2, "", None);
    // A type without `finalmask` support is left to the unknown-key warn.
    expect(
        "name: nd\ntype: anytls\nserver: s\nport: 1\npassword: p\n",
        "finalmask: nonsense\n",
        None,
    );
    expect(SS, "finalmask: null\n", None);
    expect(SS, "finalmask: {}\n", None);
}

#[test]
fn block_shape_table() {
    let cases: &[(&str, Option<&str>)] = &[
        ("finalmask: [a]\n", Some("must be a mapping")),
        ("finalmask: yes\n", Some("must be a mapping")),
        ("finalmask: {tcp: {type: noise}}\n", Some("finalmask.tcp must be a list")),
        ("finalmask: {tcp: ''}\n", Some("finalmask.tcp must be a list")),
        ("finalmask: {tcp: [1]}\n", Some("mask must be an object")),
        ("finalmask: {tcp: [{settings: {}}]}\n", Some("needs a string `type`")),
        ("finalmask: {tcp: [{type: 3}]}\n", Some("needs a string `type`")),
        ("finalmask: {tcp: [{type: sudoku, settings: 1}]}\n", Some("settings must be an object")),
        ("finalmask: {tcp: [{type: nope}]}\n", Some("unknown config id: nope")),
        ("finalmask: {tcp: [{type: Fragment}]}\n", Some("lower case")),
        ("finalmask: {tcp: [{type: ' noise'}]}\n", Some("lower case")),
        ("finalmask: {quic-params: {}}\n", Some("did you mean 'quicParams'")),
        ("finalmask: {quicparams: {}}\n", Some("did you mean 'quicParams'")),
        ("finalmask: {TCP: []}\n", Some("did you mean 'tcp'")),
        ("finalmask: {extra: 1}\n", Some("unknown key 'extra'")),
        ("finalmask: {tcp: []}\n", None),
        ("finalmask: {tcp: null, udp: null}\n", None),
    ];
    for (extra, needle) in cases {
        expect(SS, extra, *needle);
    }
}

#[test]
fn error_carries_type_and_name_prefix() {
    let e = check(&format!("{SS}finalmask: {{tcp: [{{type: nope}}]}}\n")).unwrap_err();
    assert!(e.starts_with("ss[nd]: finalmask.tcp[0] (nope):"), "{e}");
}

#[test]
fn tcp_mask_lists_on_a_tcp_carrier() {
    let cases: &[(&str, Option<&str>)] = &[
        (
            "finalmask: {tcp: [{type: fragment, settings: {packets: tlshello, lengths: ['10-20'], delays: ['1-2']}}]}\n",
            None,
        ),
        // `fragment` may repeat; every TCP type is known.
        ("finalmask: {tcp: [{type: fragment}, {type: fragment}]}\n", None),
        ("finalmask: {tcp: [{type: noise}, {type: header/http}, {type: header/dns}]}\n", None),
        ("finalmask: {tcp: [{type: filter}, {type: sudoku}, {type: realm}, {type: xmc}]}\n", None),
        ("finalmask: {tcp: [{type: header-custom}, {type: proxy-protocol}]}\n", None),
        ("finalmask: {tcp: [{type: fragment}, {type: bogus}]}\n", Some("finalmask.tcp[1] (bogus)")),
        // UDP-only names are not TCP masks.
        ("finalmask: {tcp: [{type: salamander}]}\n", Some("unknown config id: salamander")),
        ("finalmask: {tcp: [{type: udphop}]}\n", Some("unknown config id: udphop")),
        ("finalmask: {tcp: [{type: mkcp-original}]}\n", Some("unknown config id: mkcp-original")),
    ];
    for (extra, needle) in cases {
        expect(SS, extra, *needle);
        expect(VLESS, extra, *needle);
    }
}

#[test]
fn udp_mask_lists_and_position_rules_on_hysteria2() {
    let pw = "settings: {password: abcd}";
    let cases: &[(String, Option<&str>)] = &[
        (format!("finalmask: {{udp: [{{type: salamander, {pw}}}]}}\n"), None),
        (
            "finalmask: {udp: [{type: salamander, settings: {password: abcd, packetSize: '512-1200'}}]}\n"
                .into(),
            None,
        ),
        (format!("finalmask: {{udp: [{{type: header-srtp}}, {{type: salamander, {pw}}}]}}\n"), Some("after salamander").filter(|_| false)),
        (format!("finalmask: {{udp: [{{type: salamander, {pw}}}, {{type: header-srtp}}]}}\n"), Some("after salamander")),
        (format!("finalmask: {{udp: [{{type: salamander, {pw}}}, {{type: salamander, {pw}}}]}}\n"), Some("duplicate salamander")),
        ("finalmask: {udp: [{type: salamander, settings: {password: ab}}]}\n".into(), Some("PSK must be at least 4 bytes")),
        (
            "finalmask: {udp: [{type: salamander, settings: {password: abcd, packetSize: '0-4000'}}]}\n".into(),
            Some("gecko: invalid min/max packet size"),
        ),
        (
            format!("finalmask: {{udp: [{{type: salamander, {pw.replace('}', ", packetSize: '100-200'}")}}}, {{type: noise}}]}}\n"),
            Some("cannot be combined"),
        ),
        ("finalmask: {udp: [{type: noise}, {type: header-dtls}, {type: mkcp-aes128gcm}]}\n".into(), None),
        ("finalmask: {udp: [{type: xicmp}, {type: noise}]}\n".into(), Some("xicmp must be the last")),
        ("finalmask: {udp: [{type: noise}, {type: xicmp}]}\n".into(), None),
        ("finalmask: {udp: [{type: nope}]}\n".into(), Some("finalmask.udp[0] (nope)")),
        ("finalmask: {udp: [{type: header-custom}, {type: sudoku}, {type: xmc}, {type: realm}, {type: xdns}]}\n".into(), None),
    ];
    for (extra, needle) in cases {
        expect(HY2, extra, *needle);
    }
}
