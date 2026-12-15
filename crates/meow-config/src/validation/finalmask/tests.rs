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
        (
            "finalmask: {tcp: {type: noise}}\n",
            Some("finalmask.tcp must be a list"),
        ),
        (
            "finalmask: {tcp: ''}\n",
            Some("finalmask.tcp must be a list"),
        ),
        ("finalmask: {tcp: [1]}\n", Some("mask must be an object")),
        (
            "finalmask: {tcp: [{settings: {}}]}\n",
            Some("needs a string `type`"),
        ),
        (
            "finalmask: {tcp: [{type: 3}]}\n",
            Some("needs a string `type`"),
        ),
        (
            "finalmask: {tcp: [{type: sudoku, settings: 1}]}\n",
            Some("settings must be an object"),
        ),
        (
            "finalmask: {tcp: [{type: nope}]}\n",
            Some("unknown config id: nope"),
        ),
        ("finalmask: {tcp: [{type: Fragment}]}\n", None),
        (
            "finalmask: {tcp: [{type: ' noise'}]}\n",
            Some("surrounding spaces"),
        ),
        (
            "finalmask: {quic-params: {}}\n",
            Some("did you mean 'quicParams'"),
        ),
        (
            "finalmask: {quicparams: {}}\n",
            Some("did you mean 'quicParams'"),
        ),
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
        (format!("finalmask: {{udp: [{{type: header-srtp}}, {{type: salamander, {pw}}}]}}\n"), None),
        (format!("finalmask: {{udp: [{{type: salamander, {pw}}}, {{type: header-srtp}}]}}\n"), Some("after salamander")),
        (format!("finalmask: {{udp: [{{type: salamander, {pw}}}, {{type: salamander, {pw}}}]}}\n"), Some("duplicate salamander")),
        ("finalmask: {udp: [{type: salamander, settings: {password: ab}}]}\n".into(), Some("PSK must be at least 4 bytes")),
        (
            "finalmask: {udp: [{type: salamander, settings: {password: abcd, packetSize: '0-4000'}}]}\n".into(),
            Some("gecko: invalid min/max packet size"),
        ),
        (
            "finalmask: {udp: [{type: salamander, settings: {password: abcd, packetSize: '100-200'}}, {type: noise}]}\n".into(),
            Some("after salamander"),
        ),
        (
            "finalmask: {udp: [{type: noise}, {type: salamander, settings: {password: abcd, packetSize: '100-200'}}]}\n".into(),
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

#[test]
fn udphop_settings_table() {
    let hop = |s: &str| format!("finalmask: {{udp: [{{type: udphop, settings: {s}}}]}}\n");
    let cases: &[(String, Option<&str>)] = &[
        (hop("{mode: intervalLocal}"), None),
        (hop("{mode: 'intervalLocal,intervalRemote', interval: '10-20', remotePorts: '20000-30000', remoteIPs: ['203.0.113.0/24']}"), None),
        (hop("{mode: perConnRemote, remotePorts: '443,8443'}"), None),
        (hop("{mode: bogus}"), Some("invalid mode bogus")),
        (hop("{mode: intervalLocal, interval: 4}"), Some("interval must be at least 5")),
        (hop("{mode: intervalLocal, remoteIPs: ['not-an-ip']}"), Some("invalid ip not-an-ip")),
        (hop("{mode: intervalLocal, remotePorts: '30000-20000'}"), Some("remotePorts")),
        (hop("{mode: intervalLocal, remotePorts: '0'}"), Some("remotePorts")),
        (hop("{}"), Some("invalid mode")),
        (
            "finalmask: {udp: [{type: udphop, settings: {mode: intervalLocal}}, {type: noise}]}\n".into(),
            Some("udphop must be the last"),
        ),
        (
            "finalmask: {udp: [{type: udphop, settings: {mode: intervalLocal}}, {type: udphop, settings: {mode: intervalLocal}}]}\n".into(),
            Some("incorrect index"),
        ),
        (
            "finalmask: {udp: [{type: noise}, {type: udphop, settings: {mode: intervalLocal}}]}\n".into(),
            None,
        ),
        (
            "finalmask: {udp: [{type: salamander, settings: {password: abcd}}, {type: udphop, settings: {mode: intervalLocal}}]}\n".into(),
            None,
        ),
    ];
    for (extra, needle) in cases {
        expect(HY2, extra, *needle);
    }
}

#[test]
fn quic_params_table() {
    let q = |s: &str| format!("finalmask: {{quicParams: {s}}}\n");
    let cases: &[(String, Option<&str>)] = &[
        (q("{}"), None),
        (q("null"), None),
        (q("{congestion: bbr, bbrProfile: aggressive, maxIdleTimeout: 60, keepAlivePeriod: 10}"), None),
        (q("{brutalUp: '100 mbps', brutalDown: '20 mb'}"), None),
        (q("{congestion: force-brutal, brutalUp: '100 mbps'}"), None),
        (q("{udpHop: {ports: '20000-50000,443', interval: 10}}"), None),
        (q("[1]"), Some("quicParams must be a mapping")),
        (q("'bbr'"), Some("quicParams must be a mapping")),
        (q("{bbrProfile: turbo}"), Some("unknown bbr profile")),
        (q("{brutalUp: '100 kbps'}"), Some("BrutalUp must be at least 65536")),
        (q("{congestion: cubic}"), Some("unknown congestion control: cubic")),
        (q("{congestion: force-brutal}"), Some("force-brutal requires up")),
        (q("{maxIdleTimeout: 3}"), Some("MaxIdleTimeout must be between 4 and 120")),
        (q("{keepAlivePeriod: 61}"), Some("KeepAlivePeriod must be between 2 and 60")),
        (q("{maxIncomingStreams: 7}"), Some("MaxIncomingStreams must be at least 8")),
        (q("{initStreamReceiveWindow: 100}"), Some("InitStreamReceiveWindow must be at least 16384")),
        (q("{udpHop: {ports: ''}}"), Some("udpHop")),
        (q("{udpHop: {ports: '1000', interval: 2}}"), Some("udpHop interval must be at least 5")),
        // Unknown inner keys are a warn (Go drops them), not an error.
        (q("{congestoin: bbr}"), None),
    ];
    for (extra, needle) in cases {
        expect(HY2, extra, *needle);
        expect(&format!("{VLESS}{H3}"), extra, *needle);
    }
}

#[test]
fn quic_params_transport_rules() {
    // `brutal` is for Hysteria; xhttp over HTTP/3 refuses it (Go: "use force-brutal, bbr or reno").
    let brutal = "finalmask: {quicParams: {congestion: brutal, brutalUp: '10 mbps'}}\n";
    expect(HY2, brutal, None);
    expect(&format!("{VLESS}{H3}"), brutal, Some("force-brutal"));
    let fb = "finalmask: {quicParams: {congestion: force-brutal, brutalUp: '10 mbps'}}\n";
    expect(&format!("{VLESS}{H3}"), fb, None);
}

const TCP_MASK: &str = "finalmask: {tcp: [{type: noise}]}\n";
const UDP_MASK: &str = "finalmask: {udp: [{type: noise}]}\n";
const QUIC: &str = "finalmask: {quicParams: {congestion: bbr}}\n";

#[test]
fn applicability_matrix() {
    let vless_h3 = format!("{VLESS}{H3}");
    let vless_h3_reality = format!("{vless_h3}reality-opts: {{public-key: k, short-id: ''}}\n");
    let vless_h3_notls = format!("{VLESS}network: xhttp\nalpn: [h3]\n");
    let vless_xhttp = format!("{VLESS}network: xhttp\ntls: true\n");
    let vless_ws = format!("{VLESS}network: ws\n");
    let vless_grpc = format!("{VLESS}network: grpc\ntls: true\n");
    let vless_h2 = format!("{VLESS}network: h2\ntls: true\n");
    let vless_tcp_h3_alpn = format!("{VLESS}tls: true\nalpn: [h3]\n");
    let http = "name: nd\ntype: http\nserver: s\nport: 1\n";
    let socks = "name: nd\ntype: socks5\nserver: s\nport: 1\n";
    let direct = "name: nd\ntype: direct\n";

    let tcp_err = Some("finalmask.tcp is set but");
    let udp_err = Some("finalmask.udp is set but");
    let quic_err = Some("quicParams applies to QUIC only");
    // (proxy, tcp masks, udp masks, quicParams)
    type Row<'a> = (&'a str, Option<&'a str>, Option<&'a str>, Option<&'a str>);
    let rows: &[Row<'_>] = &[
        (SS, None, udp_err, quic_err),
        (http, None, udp_err, quic_err),
        (socks, None, udp_err, quic_err),
        (direct, None, udp_err, quic_err),
        (VLESS, None, udp_err, quic_err),
        (&vless_ws, None, udp_err, quic_err),
        (&vless_grpc, None, udp_err, quic_err),
        (&vless_h2, None, udp_err, quic_err),
        (&vless_xhttp, None, udp_err, quic_err),
        (&vless_tcp_h3_alpn, None, udp_err, quic_err),
        // REALITY / plain-text h3 stay on TCP: the h3 endpoint is not built.
        (&vless_h3_reality, None, udp_err, quic_err),
        (&vless_h3_notls, None, udp_err, quic_err),
        // The QUIC carriers.
        (HY2, tcp_err, None, None),
        (&vless_h3, tcp_err, None, None),
    ];
    for (base, tcp, udp, quic) in rows {
        expect(base, TCP_MASK, *tcp);
        expect(base, UDP_MASK, *udp);
        expect(base, QUIC, *quic);
    }
}

#[test]
fn applicability_error_names_the_fix() {
    let e = check(&format!("{VLESS}{UDP_MASK}")).unwrap_err();
    assert!(e.contains("alpn: [h3]") && e.contains("network '"), "{e}");
    let e = check(&format!("{HY2}{TCP_MASK}")).unwrap_err();
    assert!(
        e.contains("Hysteria 2") && e.contains("finalmask.udp"),
        "{e}"
    );
}

#[test]
fn hysteria2_obfs_and_salamander_conflict() {
    let sal = "finalmask: {udp: [{type: salamander, settings: {password: abcd}}]}\n";
    expect(HY2, sal, None);
    expect(
        &format!("{HY2}obfs: salamander\nobfs-password: pw\n"),
        sal,
        Some("conflicts with `obfs:`"),
    );
    // A different mask beside `obfs:` is fine.
    expect(
        &format!("{HY2}obfs: salamander\nobfs-password: pw\n"),
        UDP_MASK,
        None,
    );
}

#[test]
fn xhttp_download_settings_finalmask() {
    let dl = |inner: &str| {
        format!(
            "{VLESS}network: xhttp\ntls: true\nxhttp-opts:\n  download-settings:\n    server: d\n{inner}"
        )
    };
    // TCP download connection: tcp masks fine, udp masks refused.
    expect(&dl("    finalmask: {tcp: [{type: noise}]}\n"), "", None);
    expect(
        &dl("    finalmask: {udp: [{type: noise}]}\n"),
        "",
        Some("download-settings: finalmask.udp is set but"),
    );
    // HTTP/3 download connection: the other way around.
    expect(
        &dl("    alpn: [h3]\n    finalmask: {udp: [{type: noise}]}\n"),
        "",
        None,
    );
    expect(
        &dl("    alpn: [h3]\n    finalmask: {tcp: [{type: noise}]}\n"),
        "",
        Some("download-settings: finalmask.tcp is set but"),
    );
    expect(
        &dl("    finalmask: {tcp: [{type: nope}]}\n"),
        "",
        Some("download-settings: finalmask.tcp[0] (nope)"),
    );
}

fn rebuild(yaml: &str) -> Result<crate::RebuildResult, anyhow::Error> {
    let raw: crate::raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
    crate::rebuild_from_raw(&raw)
}

const BAD_NODE: &str =
    "proxies:\n  - {name: bad, type: ss, server: 1.2.3.4, port: 8388, password: p, \
     cipher: aes-128-gcm, finalmask: {udp: [{type: noise}]}}\n  - {name: ok, type: direct}\n\
     rules:\n  - MATCH,ok\n";

#[test]
fn bad_finalmask_follows_the_bad_proxy_key_policy() {
    use crate::test_support::{install_global_discard_subscriber, WarnCapture};
    install_global_discard_subscriber();
    // Lenient: the config loads, the node stays bound as an unavailable
    // placeholder (dials fail closed) and the reason is logged.
    let cap = WarnCapture::start();
    let result = rebuild(BAD_NODE).expect("lenient mode keeps the config");
    let log = cap.take();
    assert!(result.proxies.contains_key("bad"), "name stays bound");
    assert!(result.proxies.contains_key("ok"));
    assert!(log.contains("proxies: 'bad' failed to parse"), "{log}");
    assert!(log.contains("finalmask.udp is set but"), "{log}");
    // Strict: the same defect refuses the config.
    let Err(err) = rebuild(&format!("strict: true\n{BAD_NODE}")) else {
        panic!("strict must refuse");
    };
    let err = err.to_string();
    assert!(err.contains("failed to parse 'bad' (strict mode)"), "{err}");
    assert!(err.contains("finalmask.udp is set but"), "{err}");
}

#[test]
fn good_finalmask_loads_under_strict() {
    let yaml = "strict: true\nproxies:\n  - {name: a, type: ss, server: 1.2.3.4, port: 8388, \
         password: p, cipher: aes-128-gcm, finalmask: {tcp: [{type: noise}]}}\n\
         rules:\n  - MATCH,a\n";
    let result = rebuild(yaml).expect("valid finalmask under strict");
    assert!(result.proxies.contains_key("a"));
}

#[test]
fn proxy_protocol_must_be_last_and_single() {
    let pp = "{type: proxy-protocol, settings: {version: 2}}";
    let ok = [
        format!("finalmask: {{tcp: [{pp}]}}\n"),
        format!("finalmask: {{tcp: [{{type: sudoku}}, {pp}]}}\n"),
        format!("finalmask: {{tcp: [{{type: sudoku}}, {pp}, {{type: filter}}]}}\n"),
    ];
    for extra in &ok {
        expect(SS, extra, None);
    }
    expect(
        SS,
        &format!("finalmask: {{tcp: [{pp}, {{type: sudoku}}]}}\n"),
        Some("must be the last entry"),
    );
    expect(
        SS,
        &format!("finalmask: {{tcp: [{pp}, {pp}]}}\n"),
        Some("only once"),
    );
}

#[test]
fn bad_finalmask_on_direct_with_resolver_slot_is_refused() {
    // `type: direct` with a resolver slot is parsed by its own arm, which must
    // run the same check.
    let cfg: HashMap<String, serde_json::Value> = serde_saphyr::from_str(&format!(
        "{}finalmask: {{udp: [{{type: noise}}]}}\n",
        "name: dd\ntype: direct\n"
    ))
    .unwrap();
    let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        false,
    ));
    let slot = meow_dns::new_resolver_slot(resolver);
    let err = crate::proxy_parser::parse_static_proxy(&cfg, false, Some(&slot), None, None)
        .err()
        .expect("must fail");
    assert!(
        err.message().contains("finalmask.udp is set but"),
        "{}",
        err.message()
    );
}
