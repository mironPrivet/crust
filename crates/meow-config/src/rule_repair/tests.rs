//! Table-driven CF-06 tests: input rule -> repaired text / placeholder /
//! REJECT target, with the captured `config repaired:` warning.

use crate::test_support::{install_global_discard_subscriber, WarnCapture};

fn rules_of(yaml: &str) -> (Vec<(String, String, String)>, String) {
    install_global_discard_subscriber();
    let cap = WarnCapture::start();
    let raw = crate::parse_raw_yaml(yaml).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = crate::rebuild_from_raw(&raw);
    drop(rt);
    let r = r.expect("a repairable config must build");
    let v = r
        .rules
        .iter()
        .map(|r| {
            (
                r.rule_type().as_str().to_string(),
                r.payload().to_string(),
                r.adapter().to_string(),
            )
        })
        .collect();
    (v, cap.take())
}

const BASE: &str = "proxies:\n  - {name: d, type: direct}\nrules:\n";

#[test]
fn typo_level_rules_are_repaired() {
    // (rule, expected (type,payload,adapter) of rule 0, warning needle)
    let cases: &[(&str, (&str, &str, &str), &str)] = &[
        (
            "  - 'AND,((DOMAIN,a.test),(NETWORK,tcp)),d,'",
            ("AND", "", "d"),
            "trailing-comma",
        ),
        (
            "  - 'domain-suffix,example.com,d'",
            ("DOMAIN-SUFFIX", "example.com", "d"),
            "-> 'DOMAIN-SUFFIX,example.com,d'",
        ),
        (
            "  - 'IP-CIDR,10.0.0.0/8,no-resolve,d'",
            ("IP-CIDR", "10.0.0.0/8", "d"),
            "-> 'IP-CIDR,10.0.0.0/8,d,no-resolve'",
        ),
        (
            "  - 'IP-CIDR,1.2.3.4,d'",
            ("IP-CIDR", "1.2.3.4/32", "d"),
            "-> 'IP-CIDR,1.2.3.4/32,d'",
        ),
        (
            "  - 'and, ( (domain,a.test) , (Network,TCP) ) ,d'",
            ("AND", "", "d"),
            "AND,((DOMAIN,a.test),(Network,TCP)),d",
        ),
        ("  - 'MATCH,D'", ("MATCH", "", "d"), "target 'D' -> 'd'"),
    ];
    for (rule, want, needle) in cases {
        let yaml = format!("{BASE}{rule}\n  - MATCH,d\n");
        let (rules, log) = rules_of(&yaml);
        let got = &rules[0];
        assert_eq!(got.0, want.0, "{rule}: {log}");
        if !want.1.is_empty() {
            assert_eq!(got.1, want.1, "{rule}: {log}");
        }
        if want.2 != "d" || *rule != "  - 'MATCH,D'" {
            assert_eq!(got.2, want.2, "{rule}: {log}");
        }
        assert!(log.contains("config repaired:"), "{rule}: {log}");
        assert!(log.contains(needle), "{rule}: wanted {needle}\n{log}");
        assert!(log.contains("rules[0]"), "{rule}: {log}");
    }
}

#[test]
fn unknown_target_becomes_reject() {
    for rule in [
        "DOMAIN,a.test,nonexist",
        "MATCH,nonexist",
        "AND,((DOMAIN,a.test),(NETWORK,tcp)),nonexist",
        "DOMAIN-REGEX,a{1,3}.test,nonexist",
    ] {
        let yaml = format!("{BASE}  - '{rule}'\n  - MATCH,d\n");
        let (rules, log) = rules_of(&yaml);
        assert_eq!(rules[0].2, "REJECT", "{rule}: {log}");
        assert_eq!(rules.len(), 2, "slot count stays stable: {rule}");
        assert!(
            log.contains("target 'nonexist' does not exist -> REJECT"),
            "{rule}: {log}"
        );
        assert!(log.contains(&format!("'{rule}'")), "{rule}: {log}");
    }
}

#[test]
fn plain_whitespace_is_already_tolerated_without_a_repair() {
    let yaml = format!("{BASE}  - 'DOMAIN, example.com ,d'\n  - MATCH,d\n");
    let (rules, log) = rules_of(&yaml);
    assert_eq!(
        rules[0],
        ("DOMAIN".into(), "example.com".into(), "d".into())
    );
    assert!(!log.contains("config repaired:"), "{log}");
}

#[test]
fn unrepairable_rules_keep_their_slot_as_dead() {
    for rule in [
        "FOO,bar,DIRECT",
        "DOMAIN,a.test",
        "MATCH",
        "IP-CIDR,300.1.1.1/8,DIRECT",
        "DST-PORT,abc,DIRECT",
        "NETWORK,icmp,DIRECT",
        "DSCP,64,DIRECT",
        "IN-TYPE,BOGUS,DIRECT",
        "AND,((DOMAIN,a.test),DIRECT",
        "RULE-SET,nope,DIRECT",
        "SUB-RULE,(DOMAIN,a.test),nope",
        "DOMAIN-REGEX,(,DIRECT",
        "DOMAIN-SUFFIX,,DIRECT",
    ] {
        let yaml = format!("{BASE}  - '{rule}'\n  - MATCH,d\n");
        let (rules, log) = rules_of(&yaml);
        assert_eq!(rules.len(), 2, "{rule}: slot kept: {log}");
        let dead = rules[0].1.starts_with("<invalid rule:");
        let fixed = log.contains("-> REJECT")
            || log.contains("'MATCH,REJECT'")
            || log.contains(",REJECT' (fail closed)");
        assert!(dead || fixed, "{rule}: {rules:?}\n{log}");
        assert!(log.contains("config repaired:"), "{rule}: {log}");
        assert!(log.contains(&format!("'{rule}'")), "{rule}: {log}");
        assert!(log.contains("rules[0]"), "{rule}: {log}");
    }
}

#[test]
fn dead_placeholder_never_matches() {
    use meow_common::{Metadata, Rule, RuleMatchHelper};
    let d = super::DeadRule::new("FOO,bar,DIRECT");
    assert!(d.never_matches());
    assert!(!d.match_metadata(&Metadata::default(), &RuleMatchHelper));
}

#[test]
fn sub_rule_block_lines_are_repaired_too() {
    let yaml = "proxies:\n  - {name: d, type: direct}\nsub-rules:\n  blk:\n    - 'DOMAIN,a.test,nonexist'\n    - 'FOO,x,DIRECT'\n    - MATCH,d\nrules:\n  - 'SUB-RULE,blk'\n  - SUB-RULE,nope\n  - MATCH,d\n";
    install_global_discard_subscriber();
    let cap = WarnCapture::start();
    let raw = crate::parse_raw_yaml(yaml).unwrap();
    let r = crate::rebuild_from_raw(&raw).expect("builds");
    let log = cap.take();
    assert_eq!(r.rules.len(), 3);
    assert_eq!(r.sub_rules["blk"].len(), 3);
    assert_eq!(r.sub_rules["blk"][0].adapter(), "REJECT");
    assert!(log.contains("sub-rules.blk[0]"), "{log}");
    assert!(log.contains("sub-rules.blk[1]"), "{log}");
    assert!(log.contains("rules[1] 'SUB-RULE,nope'"), "{log}");
}

#[test]
fn strict_keeps_refusal() {
    install_global_discard_subscriber();
    let raw =
        crate::parse_raw_yaml(&format!("strict: true\n{BASE}  - 'FOO,bar,DIRECT'\n")).unwrap();
    assert!(crate::rebuild_from_raw(&raw).is_err());
}
