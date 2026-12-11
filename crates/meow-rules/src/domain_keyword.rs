use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use smol_str::SmolStr;

pub struct DomainKeywordRule {
    keyword: SmolStr,
    adapter: Adapter,
}

impl DomainKeywordRule {
    pub fn new(keyword: &str, adapter: &str) -> Self {
        Self {
            // Go: `strings.ToLower` (Unicode), as `payload` reports it.
            keyword: keyword.to_lowercase().into(),
            adapter: intern_adapter(adapter),
        }
    }
}

impl Rule for DomainKeywordRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainKeyword
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        let host = metadata.rule_host().as_bytes();
        let needle = self.keyword.as_bytes();
        if needle.is_empty() {
            return true;
        }
        if host.len() < needle.len() {
            return false;
        }
        let first = needle[0];
        let tail = &needle[1..];
        let max_start = host.len() - needle.len();
        for i in 0..=max_start {
            if host[i].to_ascii_lowercase() == first
                && host[i + 1..i + needle.len()].eq_ignore_ascii_case(tail)
            {
                return true;
            }
        }
        false
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.keyword
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The empty-needle fast path returns true for every `rule_host()`
    /// including `""` — `DOMAIN-KEYWORD,,X` silently swallows every flow.
    /// The config-time `domain_payload_defect` match-all reason depends
    /// on this contract (issue #869).
    #[test]
    fn empty_keyword_payload_matches_every_flow() {
        let rule = DomainKeywordRule::new("", "X");
        assert!(rule.match_metadata(&Metadata::default(), &RuleMatchHelper));
        let named = Metadata {
            host: "example.com".into(),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&named, &RuleMatchHelper));
    }
}
