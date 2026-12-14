use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use regex::{Regex, RegexBuilder};
use smol_str::SmolStr;

/// The engine a `DOMAIN-REGEX` pattern compiled to. mihomo compiles with
/// regexp2 (a PCRE-like backtracking engine: look-around, backreferences,
/// atomic groups). The `regex` crate is linear-time and much faster, so a
/// pattern it accepts keeps it; only one it rejects (look-around,
/// backreferences) falls back to `fancy-regex`.
enum Engine {
    Fast(Regex),
    Backtracking(fancy_regex::Regex),
}

impl Engine {
    fn is_match(&self, host: &str) -> bool {
        match self {
            Self::Fast(re) => re.is_match(host),
            // A blown backtrack limit is "no match" (the flow falls
            // through to the next rule) rather than a panic or a hang.
            Self::Backtracking(re) => re.is_match(host).unwrap_or(false),
        }
    }
}

/// A `DOMAIN-REGEX` payload neither engine accepts.
#[derive(Debug)]
pub struct DomainRegexError(String);

impl std::fmt::Display for DomainRegexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DomainRegexError {}

pub struct DomainRegexRule {
    regex: Engine,
    pattern: SmolStr,
    adapter: Adapter,
}

impl DomainRegexRule {
    pub fn new(pattern: &str, adapter: &str) -> Result<Self, DomainRegexError> {
        // upstream: `rules/common/domain_regex.go` compiles with `regexp2.IgnoreCase`.
        let regex = match RegexBuilder::new(pattern).case_insensitive(true).build() {
            Ok(re) => Engine::Fast(re),
            Err(fast_err) => fancy_regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .map(Engine::Backtracking)
                // Neither engine takes it: report the `regex` crate's
                // diagnosis, the one operators already know.
                .map_err(|_| DomainRegexError(fast_err.to_string()))?,
        };
        Ok(Self {
            regex,
            pattern: pattern.into(),
            adapter: intern_adapter(adapter),
        })
    }
}

impl Rule for DomainRegexRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainRegex
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        self.regex.is_match(metadata.rule_host())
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

    /// `Regex::new("")` is a zero-width match — `is_match` is true on
    /// every `rule_host()` including `""`, so an empty payload silently
    /// swallows every flow. The config-time `domain_payload_defect`
    /// match-all reason depends on this contract (issue #869).
    #[test]
    fn empty_regex_payload_matches_every_flow() {
        let rule = DomainRegexRule::new("", "X").unwrap();
        assert!(rule.match_metadata(&Metadata::default(), &RuleMatchHelper));
        let named = Metadata {
            host: "example.com".into(),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&named, &RuleMatchHelper));
    }

    fn host(name: &str) -> Metadata {
        Metadata {
            host: name.into(),
            ..Metadata::default()
        }
    }

    /// regexp2 takes look-ahead / look-behind / backreferences; the plain
    /// `regex` crate rejects them, so those patterns run on the
    /// backtracking engine (and stay case-insensitive).
    #[test]
    fn lookaround_and_backreference_patterns_compile_and_match() {
        let helper = RuleMatchHelper;
        let cases: &[(&str, &str, bool)] = &[
            (r"^(?!a)", "bcd.example", true),
            (r"^(?!a)", "abc.example", false),
            (r"^(?!www\.).+\.example\.com$", "api.example.com", true),
            (r"^(?!www\.).+\.example\.com$", "WWW.example.com", false),
            (r"(?<=cdn)\.example\.com$", "cdn.example.com", true),
            (r"(?<!cdn)\.example\.com$", "cdn.example.com", false),
            (r"^(\w+)\.\1\.test$", "foo.foo.test", true),
            (r"^(\w+)\.\1\.test$", "foo.bar.test", false),
        ];
        for (pattern, name, expected) in cases {
            let rule = DomainRegexRule::new(pattern, "X")
                .unwrap_or_else(|e| panic!("{pattern} must compile: {e}"));
            assert_eq!(
                rule.match_metadata(&host(name), &helper),
                *expected,
                "{pattern} on {name}"
            );
        }
    }

    /// A pattern the `regex` crate compiles keeps the fast engine.
    #[test]
    fn plain_patterns_keep_the_linear_engine() {
        let rule = DomainRegexRule::new(r"^ads?\.", "X").unwrap();
        assert!(matches!(rule.regex, Engine::Fast(_)));
        let rule = DomainRegexRule::new(r"^(?!a)", "X").unwrap();
        assert!(matches!(rule.regex, Engine::Backtracking(_)));
    }

    /// A pattern neither engine accepts is still an error.
    #[test]
    fn invalid_patterns_are_still_rejected() {
        assert!(DomainRegexRule::new(r"[invalid", "X").is_err());
        assert!(DomainRegexRule::new(r"(?!a", "X").is_err());
    }
}
