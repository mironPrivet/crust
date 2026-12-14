//! DOMAIN-WILDCARD rule — glob match on `Metadata.rule_host`.
//!
//! Semantics (1:1 with upstream `rules/common/domain_wildcard.go` and
//! `component/wildcard/wildcard.go`):
//! - `*` matches zero or more characters (including dots).
//! - `?` matches any single character (byte).
//! - Case-insensitive; `payload()` returns the lowercased pattern.

use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use smol_str::SmolStr;

pub struct DomainWildcardRule {
    pattern: SmolStr,
    adapter: Adapter,
}

impl DomainWildcardRule {
    /// Store `pattern` lowercased for linear-time wildcard matching.
    ///
    /// upstream: `rules/common/domain_wildcard.go::NewDomainWildcard`
    pub fn new(pattern: &str, adapter: &str) -> Result<Self, String> {
        Ok(Self {
            pattern: pattern.to_lowercase().into(),
            adapter: intern_adapter(adapter),
        })
    }
}

/// Iterative two-pointer wildcard matcher matching upstream
/// `component/wildcard/wildcard.go::Match`, with ASCII case-insensitive
/// comparison against a pre-lowercased `pattern`.
fn wildcard_match_ignore_ascii_case(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    if pattern == b"*" {
        return true;
    }
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (usize::MAX, 0usize);
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star_p = p;
            star_t = t;
            p += 1;
        } else if p < pattern.len()
            && (pattern[p] == b'?' || pattern[p] == text[t].to_ascii_lowercase())
        {
            p += 1;
            t += 1;
        } else if star_p != usize::MAX {
            p = star_p + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

impl Rule for DomainWildcardRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainWildcard
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        wildcard_match_ignore_ascii_case(self.pattern.as_bytes(), metadata.rule_host().as_bytes())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper() -> RuleMatchHelper {
        RuleMatchHelper
    }

    fn meta_host(host: &str) -> Metadata {
        Metadata {
            host: host.into(),
            ..Default::default()
        }
    }

    #[test]
    fn domain_wildcard_single_label_match() {
        let r = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        assert!(r.match_metadata(&meta_host("foo.example.com"), &helper()));
    }

    /// `*` matches zero or more characters including dots (upstream `component/wildcard`).
    #[test]
    fn domain_wildcard_matches_multi_label() {
        let r = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        assert!(r.match_metadata(&meta_host("foo.bar.example.com"), &helper()));
        assert!(r.match_metadata(&meta_host(".example.com"), &helper()));
        assert!(!r.match_metadata(&meta_host("example.com"), &helper()));
    }

    #[test]
    fn domain_wildcard_case_insensitive() {
        let r = DomainWildcardRule::new("*.EXAMPLE.COM", "PROXY").unwrap();
        assert_eq!(r.payload(), "*.example.com");
        assert!(r.match_metadata(&meta_host("foo.example.com"), &helper()));

        let r2 = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        assert!(r2.match_metadata(&meta_host("FOO.EXAMPLE.COM"), &helper()));
    }

    #[test]
    fn domain_wildcard_no_match_wrong_parent() {
        let r = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        assert!(!r.match_metadata(&meta_host("foo.notexample.com"), &helper()));
    }

    /// `?` matches any single byte (upstream `component/wildcard`).
    #[test]
    fn domain_wildcard_question_mark_support() {
        let r = DomainWildcardRule::new("?.example.com", "PROXY").unwrap();
        assert!(r.match_metadata(&meta_host("a.example.com"), &helper()));
        assert!(!r.match_metadata(&meta_host("ab.example.com"), &helper()));
        assert!(!r.match_metadata(&meta_host(".example.com"), &helper()));
    }

    #[test]
    fn domain_wildcard_double_wildcard() {
        let r = DomainWildcardRule::new("*.*.example.com", "PROXY").unwrap();
        assert!(r.match_metadata(&meta_host("a.b.example.com"), &helper()));
        assert!(r.match_metadata(&meta_host("a.b.c.example.com"), &helper()));
        assert!(!r.match_metadata(&meta_host("a.example.com"), &helper()));
    }

    #[test]
    fn domain_wildcard_rule_type_and_payload() {
        let r = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        assert_eq!(r.rule_type(), RuleType::DomainWildcard);
        assert_eq!(r.payload(), "*.example.com");
        assert_eq!(r.adapter(), "PROXY");
    }

    #[test]
    fn domain_wildcard_empty_host_no_match() {
        let r = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        assert!(!r.match_metadata(&meta_host(""), &helper()));
    }

    #[test]
    fn domain_wildcard_uses_sniff_host() {
        let r = DomainWildcardRule::new("*.example.com", "PROXY").unwrap();
        let mut m = meta_host("fake.com");
        m.sniff_host = "real.example.com".into();
        assert!(r.match_metadata(&m, &helper()));
    }

    /// Ported from upstream `component/wildcard/wildcard_test.go::TestMatch`.
    #[test]
    fn domain_wildcard_upstream_matrix() {
        let cases: &[(&str, &str, bool)] = &[
            ("", "", true),
            ("", "*", true),
            ("", "**", true),
            ("", "?", false),
            ("", "?*", false),
            ("", "*?", false),
            ("a", "", false),
            ("a", "a", true),
            ("a", "*", true),
            ("a", "**", true),
            ("a", "?", true),
            ("a", "?*", true),
            ("a", "*?", true),
            ("abc.edf.hjg", "abc.edf.hjg", true),
            ("abc.edf.hjg", "ab.cedf.hjg", false),
            ("abc.edf.hjg", "abc.*.hjg", true),
            ("abc.edf.hjg", "abc.*.hjq", false),
            ("abc.edf.hjg", "abc*hjg", true),
            ("abc.edf.hjg", "abc*hjq", false),
            ("abc.edf.hjg", "a*g", true),
            ("abc.edf.hjg", "a*q", false),
            ("abc.edf.hjg", "ab?.edf.hjg", true),
            ("abc.edf.hjg", "?b?.edf.hjg", true),
            ("abc.edf.hjg", "??c.edf.hjg", true),
            ("abc.edf.hjg", "a??.edf.hjg", true),
            ("abc.edf.hjg", "ab??.edf.hjg", false),
            ("abc.edf.hjg", "??.edf.hjg", false),
        ];
        for &(host, pattern, expected) in cases {
            let r = DomainWildcardRule::new(pattern, "PROXY").unwrap();
            assert_eq!(
                r.match_metadata(&meta_host(host), &helper()),
                expected,
                "pattern={pattern:?} host={host:?}"
            );
        }
    }
}
