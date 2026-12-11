//! RT-05: the `type` / `payload` strings a rule reports (`GET /rules`, a
//! connection's `rule` / `rulePayload`) equal mihomo's
//! `rule.RuleType().String()` / `rule.Payload()` for every rule type.
//!
//! Expected values are what mihomo v1.19.x prints for the same config line
//! (`rules/common/*.go`, `rules/logic/logic.go`, `constant/rule.go`).

use std::collections::HashMap;
use std::sync::Arc;

use meow_rules::rule_set::DomainRuleSet;
use meow_rules::{parse_rule, parse_rule_with_rule_sets, ParserContext, RuleSets};

fn shown(line: &str) -> (String, String) {
    let rule = parse_rule(line, &ParserContext::empty()).unwrap_or_else(|e| panic!("{line}: {e}"));
    (
        rule.rule_type().mihomo_name().to_string(),
        rule.payload().to_string(),
    )
}

#[test]
fn rule_type_and_payload_strings_match_mihomo() {
    // (config line, Go RuleType.String(), Go Payload())
    let table: &[(&str, &str, &str)] = &[
        // Lower-cased by the constructor.
        ("DOMAIN,Example.COM,DIRECT", "Domain", "example.com"),
        ("DOMAIN-SUFFIX,Ex.COM,DIRECT", "DomainSuffix", "ex.com"),
        (
            "DOMAIN-SUFFIX,ПРИМЕР.РФ,DIRECT",
            "DomainSuffix",
            "пример.рф",
        ),
        ("DOMAIN-KEYWORD,KeyWord,DIRECT", "DomainKeyword", "keyword"),
        (
            "DOMAIN-WILDCARD,*.EX.com,DIRECT",
            "DomainWildcard",
            "*.ex.com",
        ),
        // Regex: `regex.String()`, the expression as written.
        (
            "DOMAIN-REGEX,^A{1,3}\\.Test$,DIRECT",
            "DomainRegex",
            "^A{1,3}\\.Test$",
        ),
        // GEOSITE keeps its case; GEOIP lower-cases.
        ("GEOSITE,CN,DIRECT", "GeoSite", "CN"),
        (
            "GEOSITE,Category-Ads@Ads,DIRECT",
            "GeoSite",
            "Category-Ads@Ads",
        ),
        ("GEOIP,LAN,DIRECT", "GeoIP", "lan"),
        ("GEOIP,LAN,DIRECT,no-resolve", "GeoIP", "lan"),
        ("GEOIP,LAN,DIRECT,src", "SrcGeoIP", "lan"),
        ("SRC-GEOIP,LAN,DIRECT", "SrcGeoIP", "lan"),
        // IP-CIDR: `ipnet.String()`; flags never reach the payload.
        ("IP-CIDR,10.0.0.0/8,DIRECT", "IPCIDR", "10.0.0.0/8"),
        (
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IPCIDR",
            "10.0.0.0/8",
        ),
        ("IP-CIDR,10.1.2.3/8,DIRECT", "IPCIDR", "10.1.2.3/8"),
        ("IP-CIDR,FD00::/8,DIRECT", "IPCIDR", "fd00::/8"),
        (
            "IP-CIDR6,2001:DB8::/32,DIRECT,no-resolve",
            "IPCIDR",
            "2001:db8::/32",
        ),
        ("IP-CIDR,10.0.0.0/8,DIRECT,src", "SrcIPCIDR", "10.0.0.0/8"),
        (
            "SRC-IP-CIDR,192.168.0.0/16,DIRECT",
            "SrcIPCIDR",
            "192.168.0.0/16",
        ),
        // IP-SUFFIX: payload as written.
        ("IP-SUFFIX,0.0.0.9/24,DIRECT", "IPSuffix", "0.0.0.9/24"),
        ("IP-SUFFIX,::1/64,DIRECT,no-resolve", "IPSuffix", "::1/64"),
        (
            "SRC-IP-SUFFIX,0.0.0.9/24,DIRECT",
            "SrcIPSuffix",
            "0.0.0.9/24",
        ),
        // Ports: the raw string.
        ("DST-PORT,80,DIRECT", "DstPort", "80"),
        ("DST-PORT,1000-2000,DIRECT", "DstPort", "1000-2000"),
        (
            "DST-PORT,8000/8080/8443,DIRECT",
            "DstPort",
            "8000/8080/8443",
        ),
        ("SRC-PORT,40100-40200,DIRECT", "SrcPort", "40100-40200"),
        ("IN-PORT,7890,DIRECT", "InPort", "7890"),
        // IN-*: names/users as written, types upper-cased.
        ("IN-NAME,In-A,DIRECT", "InName", "In-A"),
        ("IN-USER,Alice,DIRECT", "InUser", "Alice"),
        ("IN-TYPE,socks5,DIRECT", "InType", "SOCKS5"),
        ("IN-TYPE,http/https,DIRECT", "InType", "HTTP/HTTPS"),
        // NETWORK: `NetWork.String()` is lower-case whatever was written.
        ("NETWORK,TCP,DIRECT", "Network", "tcp"),
        ("NETWORK,udp,DIRECT", "Network", "udp"),
        ("NETWORK,Udp,DIRECT", "Network", "udp"),
        // Process rules: as written.
        ("PROCESS-NAME,Curl,DIRECT", "ProcessName", "Curl"),
        (
            "PROCESS-PATH,/usr/bin/Curl,DIRECT",
            "ProcessPath",
            "/usr/bin/Curl",
        ),
        (
            "PROCESS-NAME-REGEX,^Cu.*$,DIRECT",
            "ProcessNameRegex",
            "^Cu.*$",
        ),
        (
            "PROCESS-PATH-REGEX,^/Usr/.*$,DIRECT",
            "ProcessPathRegex",
            "^/Usr/.*$",
        ),
        (
            "PROCESS-NAME-WILDCARD,Cu*,DIRECT",
            "ProcessNameWildcard",
            "Cu*",
        ),
        (
            "PROCESS-PATH-WILDCARD,/Usr/*,DIRECT",
            "ProcessPathWildcard",
            "/Usr/*",
        ),
        ("DSCP,46,DIRECT", "DSCP", "46"),
        ("UID,1000,DIRECT", "Uid", "1000"),
        (
            "REMATCH-NAME,Stage1/Stage2,DIRECT",
            "RematchName",
            "Stage1/Stage2",
        ),
        // MATCH: empty payload.
        ("MATCH,DIRECT", "Match", ""),
        // Logic: `(Type,payload)` members, `&&` / `||`, NOT `(!(Type,payload))`.
        (
            "AND,((DOMAIN,A.test),(DST-PORT,80)),DIRECT",
            "AND",
            "((Domain,a.test) && (DstPort,80))",
        ),
        (
            "OR,((DOMAIN-SUFFIX,A.test),(NETWORK,UDP)),DIRECT",
            "OR",
            "((DomainSuffix,a.test) || (Network,udp))",
        ),
        ("NOT,((DOMAIN,A.test)),DIRECT", "NOT", "(!(Domain,a.test))"),
        (
            "AND,((NETWORK,UDP),(DST-PORT,53)),DIRECT",
            "AND",
            "((Network,udp) && (DstPort,53))",
        ),
        (
            "AND,((DOMAIN-SUFFIX,n.test),(OR,((DST-PORT,80),(DST-PORT,8080)))),DIRECT",
            "AND",
            "((DomainSuffix,n.test) && (OR,((DstPort,80) || (DstPort,8080))))",
        ),
        (
            "OR,((IP-CIDR,10.0.0.0/8,no-resolve),(GEOIP,LAN)),DIRECT",
            "OR",
            "((IPCIDR,10.0.0.0/8) || (GeoIP,lan))",
        ),
        ("AND,((DOMAIN,a.test)),DIRECT", "AND", "((Domain,a.test))"),
        (
            "NOT,((AND,((DOMAIN,a.test),(DST-PORT,80)))),DIRECT",
            "NOT",
            "(!(AND,((Domain,a.test) && (DstPort,80))))",
        ),
    ];
    for (line, ty, payload) in table {
        let (got_ty, got_payload) = shown(line);
        assert_eq!(&got_ty, ty, "{line}: type");
        assert_eq!(&got_payload, payload, "{line}: payload");
    }
}

#[test]
fn rule_set_payload_is_the_provider_name() {
    let mut sets: RuleSets = HashMap::new();
    sets.insert(
        "rp-dom".to_string(),
        Arc::new(DomainRuleSet::from_entries(&["+.a.test".to_string()])),
    );
    for line in [
        "RULE-SET,rp-dom,DIRECT",
        "RULE-SET,rp-dom,DIRECT,no-resolve",
    ] {
        let rule = parse_rule_with_rule_sets(line, &ParserContext::empty(), &sets).unwrap();
        assert_eq!(rule.rule_type().mihomo_name(), "RuleSet", "{line}");
        assert_eq!(rule.payload(), "rp-dom", "{line}");
    }
    let rule = parse_rule_with_rule_sets(
        "AND,((RULE-SET,rp-dom),(NETWORK,TCP)),DIRECT",
        &ParserContext::empty(),
        &sets,
    )
    .unwrap();
    assert_eq!(rule.payload(), "((RuleSet,rp-dom) && (Network,tcp))");
}
