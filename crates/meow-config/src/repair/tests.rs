//! Table-driven repair tests: input yaml -> repaired value + the captured
//! `config repaired:` warning.

use crate::test_support::{install_global_discard_subscriber, WarnCapture};

fn load(yaml: &str) -> (crate::raw::RawConfig, String) {
    install_global_discard_subscriber();
    let cap = WarnCapture::start();
    let raw = crate::parse_raw_yaml_from(yaml, Some("/etc/crust/config.yaml")).unwrap();
    (raw, cap.take())
}

fn proxy_names(raw: &crate::raw::RawConfig) -> Vec<String> {
    raw.proxies
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn proxy_name_repairs() {
    // (yaml, expected names, warning needle)
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "proxies:\n  - {name: '', type: direct}\n",
            &["proxy-0"],
            "empty/missing name -> default name \"proxy-0\"",
        ),
        (
            "proxies:\n  - {type: direct}\n",
            &["proxy-0"],
            "proxies[0]: empty/missing name",
        ),
        (
            "proxies:\n  - {name: '  a  ', type: direct}\n",
            &["a"],
            "name \"  a  \" -> \"a\"",
        ),
    ];
    for (yaml, want, needle) in cases {
        let (raw, log) = load(yaml);
        assert_eq!(proxy_names(&raw), *want, "{yaml}");
        assert!(log.contains("config repaired:"), "{yaml}: {log}");
        assert!(log.contains(needle), "{yaml}: {log}");
        assert!(log.contains("/etc/crust/config.yaml"), "origin: {log}");
    }
}

#[test]
fn proxy_value_repairs() {
    let (raw, log) = load(
        "proxies:\n  - {name: a, type: direct, ip-version: bogus}\n  - {name: b, type: socks5, server: ' 1.2.3.4 ', port: ' 1080 ', ip-version: IPv4}\n",
    );
    let ps = raw.proxies.unwrap();
    assert!(!ps[0].contains_key("ip-version"));
    assert_eq!(ps[1]["server"], "1.2.3.4");
    assert_eq!(ps[1]["port"], 1080);
    assert_eq!(ps[1]["ip-version"], "ipv4");
    assert!(log.contains("unknown `ip-version` \"bogus\""), "{log}");
    assert!(log.contains("`port` \" 1080 \" -> 1080"), "{log}");
}

#[test]
fn dialer_proxy_repairs() {
    let cases: &[(&str, bool, &str)] = &[
        // unknown -> dropped
        (
            "proxies:\n  - {name: d, type: direct, dialer-proxy: nope}\n",
            false,
            "names no proxy or group",
        ),
        // self -> dropped
        (
            "proxies:\n  - {name: d, type: direct, dialer-proxy: d}\n",
            false,
            "points to itself",
        ),
        // untrimmed -> trimmed and kept
        (
            "proxies:\n  - {name: f, type: direct}\n  - {name: d, type: direct, dialer-proxy: ' f '}\n",
            true,
            "`dialer-proxy` \" f \" -> \"f\"",
        ),
    ];
    for (yaml, kept, needle) in cases {
        let (raw, log) = load(yaml);
        let d = raw
            .proxies
            .as_deref()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "d")
            .unwrap();
        assert_eq!(d.contains_key("dialer-proxy"), *kept, "{yaml}");
        assert!(log.contains(needle), "{yaml}: {log}");
    }
    // cycle: exactly one edge is cut, the other survives
    let (raw, log) = load(
        "proxies:\n  - {name: d, type: direct, dialer-proxy: e}\n  - {name: e, type: direct, dialer-proxy: d}\n",
    );
    let edges = raw
        .proxies
        .as_deref()
        .unwrap()
        .iter()
        .filter(|p| p.contains_key("dialer-proxy"))
        .count();
    assert_eq!(edges, 1);
    assert!(log.contains("closes a cycle"), "{log}");
}

#[test]
fn address_and_auth_repairs() {
    let (raw, log) =
        load("external-controller: nonsense\nauthentication: ['nocolon', ':p', 'u:p']\n");
    assert_eq!(raw.external_controller, None);
    assert_eq!(raw.authentication.as_deref().unwrap(), ["u:p"]);
    assert!(log.contains("external-controller: \"nonsense\""), "{log}");
    assert!(log.contains("malformed entry"), "{log}");
    assert!(log.contains("empty username"), "{log}");

    let (raw, log) = load("external-controller: ' 127.0.0.1:9090 '\ndns:\n  listen: nonsense\n");
    assert_eq!(raw.external_controller.as_deref(), Some("127.0.0.1:9090"));
    assert_eq!(raw.dns.unwrap().listen, None);
    assert!(log.contains("dns.listen"), "{log}");

    let (raw, log) = load("dns:\n  enable: true\n  nameserver: ['1.1.1.1:99999', '8.8.8.8']\n");
    assert_eq!(raw.dns.unwrap().nameserver.unwrap(), ["8.8.8.8"]);
    assert!(log.contains("not a usable nameserver"), "{log}");
    assert!(log.contains("invalid port in nameserver"), "{log}");

    let (raw, log) = load("dns:\n  enable: true\n  nameserver: ['ftp://1.1.1.1', '8.8.8.8']\n");
    assert_eq!(raw.dns.unwrap().nameserver.unwrap(), ["8.8.8.8"]);
    assert!(log.contains("ftp://1.1.1.1"), "{log}");
}

#[test]
fn listener_repairs() {
    let (raw, log) = load("mixed-port: 17890\nsocks-port: 17890\n");
    assert_eq!((raw.mixed_port, raw.socks_port), (Some(17890), None));
    assert!(
        log.contains("socks-port: port 17890 is already used by mixed-port"),
        "{log}"
    );

    let (raw, log) = load(
        "listeners:\n  - {name: l1, type: mixed, port: 0, proxy: nonexistent, rule: nonexistent}\n",
    );
    let l = &raw.listeners.unwrap()[0];
    assert_eq!(l.proxy.as_deref(), Some("REJECT"));
    assert_eq!(l.rule, None);
    assert!(log.contains("-> REJECT"), "{log}");
    assert!(log.contains("names no sub-rules block"), "{log}");
}

#[test]
fn strict_mode_keeps_refusals() {
    install_global_discard_subscriber();
    let cap = WarnCapture::start();
    let raw = crate::parse_raw_yaml(
        "strict: true\nproxies:\n  - {name: '', type: direct}\nexternal-controller: nonsense\n",
    )
    .unwrap();
    assert_eq!(proxy_names(&raw), [""]);
    assert!(!cap.take().contains("config repaired:"));
}

fn group_of(raw: &crate::raw::RawConfig, name: &str) -> crate::raw::RawProxyGroup {
    raw.proxy_groups
        .as_deref()
        .unwrap()
        .iter()
        .find(|g| g.name == name)
        .unwrap_or_else(|| panic!("group {name} missing"))
        .clone()
}

const PD: &str = "proxies:\n  - {name: d, type: direct}\nproxy-groups:\n";

#[test]
fn group_repairs() {
    // (group yaml, check on the repaired group, warning needle)
    type Check = fn(&crate::raw::RawProxyGroup) -> bool;
    let cases: &[(&str, Check, &str)] = &[
        (
            "  - {name: g, type: bogus, proxies: [d]}",
            |g| g.group_type == "select",
            "unknown `type` \"bogus\" -> \"select\"",
        ),
        (
            "  - {name: g, type: Select, proxies: [d]}",
            |g| g.group_type == "select",
            "`type` \"Select\" -> \"select\"",
        ),
        (
            "  - {name: g, type: URL-Test, proxies: [d]}",
            |g| g.group_type == "url-test",
            "`type` \"URL-Test\" -> \"url-test\"",
        ),
        (
            "  - {name: g, type: select, proxies: [d, zz]}",
            |g| g.proxies.as_deref() == Some(&["d".to_string()][..]),
            "member \"zz\" names no proxy, group or built-in -> dropped",
        ),
        (
            "  - {name: g, type: select, proxies: [' d ']}",
            |g| g.proxies.as_deref() == Some(&["d".to_string()][..]),
            "member \" d \" -> \"d\"",
        ),
        (
            "  - {name: g, type: select, proxies: []}",
            |g| g.proxies.as_deref() == Some(&["REJECT".to_string()][..]),
            "no valid member left -> single member REJECT",
        ),
        (
            "  - {name: g, type: select}",
            |g| g.proxies.as_deref() == Some(&["REJECT".to_string()][..]),
            "no valid member left -> single member REJECT",
        ),
        (
            "  - {name: g, type: select, proxies: [zz]}",
            |g| g.proxies.as_deref() == Some(&["REJECT".to_string()][..]),
            "single member REJECT",
        ),
        (
            "  - {name: g, type: select, use: [nope]}",
            |g| g.use_providers.as_deref() == Some(&[][..]) && g.proxies.is_some(),
            "`use` \"nope\" names no proxy-provider -> dropped",
        ),
        (
            "  - {name: g, type: load-balance, proxies: [d], strategy: bogus}",
            |g| g.strategy.is_none(),
            "unknown `strategy` \"bogus\"",
        ),
        (
            "  - {name: g, type: url-test, proxies: [d], url: 'not a url'}",
            |g| g.url.is_none(),
            "`url` \"not a url\" is not an http(s) URL",
        ),
        (
            "  - {name: g, type: url-test, proxies: [d], expected-status: abc}",
            |g| g.expected_status.is_none(),
            "`expected-status` \"abc\"",
        ),
        (
            "  - {name: g, type: select, proxies: [d], filter: '('}",
            |g| g.filter.is_none(),
            "`filter` \"(\" is not a valid regex",
        ),
        (
            "  - {name: '', type: select, proxies: [d]}",
            |g| g.name == "group-0",
            "empty name -> default name \"group-0\"",
        ),
        (
            "  - {name: d, type: select, proxies: [d]}",
            |g| g.name == "d-2",
            "duplicate name \"d\"",
        ),
    ];
    for (group, check, needle) in cases {
        let (raw, log) = load(&format!("{PD}{group}\n"));
        let g = raw.proxy_groups.as_deref().unwrap()[0].clone();
        assert!(check(&g), "{group}: {g:?}\n{log}");
        assert!(log.contains("config repaired:"), "{group}: {log}");
        assert!(log.contains(needle), "{group}: wanted {needle}\n{log}");
    }
}

#[test]
fn group_with_dynamic_members_is_left_alone() {
    // Go accepts `use`/include-all groups; nothing to repair (mihomo parity).
    let (raw, log) = load(
        "proxy-providers:\n  p: {type: inline, payload: []}\nproxy-groups:\n  - {name: a, type: select, use: [p]}\n  - {name: b, type: select, include-all: true}\n",
    );
    assert!(group_of(&raw, "a").proxies.is_none());
    assert!(!log.contains("config repaired:"), "{log}");
}

#[test]
fn group_cycles_are_broken_at_the_closing_member() {
    let (raw, log) = load(
        "proxies:\n  - {name: d, type: direct}\nproxy-groups:\n  - {name: g1, type: select, proxies: [g2, d]}\n  - {name: g2, type: select, proxies: [g1]}\n  - {name: self, type: select, proxies: [self, d]}\n",
    );
    assert_eq!(group_of(&raw, "g1").proxies.unwrap(), ["g2", "d"]);
    assert_eq!(group_of(&raw, "g2").proxies.unwrap(), ["REJECT"]);
    assert_eq!(group_of(&raw, "self").proxies.unwrap(), ["d"]);
    assert!(
        log.contains("closes a group cycle (g1 -> g2 -> g1)"),
        "{log}"
    );
    assert!(log.contains("closes a group cycle (self -> self)"), "{log}");
}

#[test]
fn group_scalar_defects_report_the_file_line() {
    let (raw, log) = load(
        "proxies:\n  - {name: d, type: direct}\nproxy-groups:\n  - name: g\n    type: url-test\n    proxies: [d]\n    interval: abc\n    tolerance: -5\n",
    );
    let g = group_of(&raw, "g");
    assert_eq!((g.interval, g.tolerance), (None, None));
    assert!(
        log.contains("/etc/crust/config.yaml:7: proxy-groups[0] 'g': `interval` \"abc\""),
        "{log}"
    );
    assert!(log.contains("config.yaml:8:"), "{log}");
}

#[test]
fn proxy_entries_that_cannot_work_leave_the_set_and_dependents_are_repaired() {
    install_global_discard_subscriber();
    let cap = WarnCapture::start();
    let raw = crate::parse_raw_yaml_from(
        "proxies:\n  - {name: ok, type: direct}\n  - {name: bogus, type: nosuch}\n  - {name: nt}\n  - {name: nosrv, type: ss, port: 1, cipher: aes-128-gcm, password: x}\n  - {name: noport, type: socks5, server: 1.1.1.1}\nproxy-groups:\n  - {name: g, type: select, proxies: [ok, bogus, nosrv]}\n  - {name: only-bad, type: select, proxies: [bogus, noport]}\nrules:\n  - DOMAIN,a.test,bogus\n  - DOMAIN,b.test,only-bad\n  - MATCH,ok\n",
        Some("c.yaml"),
    )
    .unwrap();
    let log = cap.take();
    assert_eq!(proxy_names(&raw), ["ok"]);
    assert_eq!(group_of(&raw, "g").proxies.unwrap(), ["ok"]);
    assert_eq!(group_of(&raw, "only-bad").proxies.unwrap(), ["REJECT"]);
    for needle in [
        "proxy \"bogus\" (proxies[1]): unknown proxy type \"nosuch\" -> entry kept OUT",
        "proxy \"nt\" (proxies[2]): missing/non-string `type`",
        "proxy \"nosrv\" (proxies[3], type \"ss\"): mandatory `server` missing",
        "proxy \"noport\" (proxies[4], type \"socks5\"): mandatory `port` missing",
        "member \"bogus\" names no proxy, group or built-in -> dropped",
    ] {
        assert!(log.contains(needle), "wanted {needle}\n{log}");
    }
    // the rules are repaired at build time against the built set
    let r = crate::rebuild_from_raw(&raw).expect("builds");
    assert_eq!(r.rules[0].adapter(), "REJECT");
}

#[test]
fn proxy_value_case_and_space_repairs() {
    let (raw, log) = load(
        "proxies:\n  - {name: a, type: SS, server: ' 1.2.3.4 ', port: 8388, cipher: AES-128-GCM, password: x}\n  - {name: b, type: vless, server: h, port: 443, uuid: ' 11111111-1111-1111-1111-111111111111 ', network: WS}\n",
    );
    let ps = raw.proxies.unwrap();
    assert_eq!(ps[0]["type"], "ss");
    assert_eq!(ps[0]["server"], "1.2.3.4");
    assert_eq!(ps[0]["cipher"], "aes-128-gcm");
    assert_eq!(ps[1]["uuid"], "11111111-1111-1111-1111-111111111111");
    assert_eq!(ps[1]["network"], "ws");
    assert!(log.contains("`type` \"SS\" -> \"ss\""), "{log}");
    assert!(
        log.contains("`cipher` \"AES-128-GCM\" -> \"aes-128-gcm\""),
        "{log}"
    );
}

#[test]
fn unparseable_known_type_stays_a_fail_closed_placeholder_and_t_lists_it() {
    // ss with a cipher nothing implements: loads (placeholder), warns.
    install_global_discard_subscriber();
    let cap = WarnCapture::start();
    let raw = crate::parse_raw_yaml(
        "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: nope, password: x}\nrules:\n  - MATCH,a\n",
    )
    .unwrap();
    let r = crate::rebuild_from_raw(&raw).expect("must start");
    assert!(!r.proxies["a"].alive(), "fail-closed placeholder");
    assert!(cap.take().contains("failed to parse"));
}
