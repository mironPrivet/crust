//! CF-06: in-memory repair of `rules:` / `sub-rules:` lines (owner
//! decision). A rule with a typo-level defect is repaired; a rule that
//! cannot be repaired is NEVER silently dropped:
//!
//! - unknown / missing target (proxy or group that does not exist) ->
//!   target replaced with `REJECT` (fail closed);
//! - unknown rule type, missing or invalid payload -> the slot is kept as
//!   a never-matching [`DeadRule`] so numbering and hit counts stay
//!   stable, with a loud warning.
//!
//! Every repair is one `config repaired:` WARN line naming the rule index
//! (0-based, as Go prints `rules[N]`), the original text and the result.
//! The user's file is never rewritten.

use std::collections::HashMap;
use std::sync::Arc;

use meow_common::{Metadata, Proxy, Rule, RuleMatchHelper, RuleType};
use smol_str::SmolStr;

use crate::repair::note;

pub(crate) type TargetMap = HashMap<SmolStr, Arc<dyn Proxy>>;

/// A rule slot that could not be repaired into something meaningful. It
/// never matches (and reports so, so the rule IR prunes it), but keeps its
/// position in the list.
pub struct DeadRule {
    payload: String,
}

impl DeadRule {
    pub(crate) fn new(original: &str) -> Self {
        Self {
            payload: format!("<invalid rule: {original}>"),
        }
    }
}

impl Rule for DeadRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Domain
    }
    fn match_metadata(&self, _metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        false
    }
    fn adapter(&self) -> &str {
        "REJECT"
    }
    fn payload(&self) -> &str {
        &self.payload
    }
    fn never_matches(&self) -> bool {
        true
    }
}

const FLAGS: [&str; 2] = ["no-resolve", "src"];
const LOGIC: [&str; 3] = ["AND", "OR", "NOT"];
const REGEX_TYPES: [&str; 3] = ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"];
const CIDR_TYPES: [&str; 3] = ["IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"];

fn is_flag(s: &str) -> bool {
    FLAGS.iter().any(|f| s.eq_ignore_ascii_case(f))
}

/// Index of the `)` matching the `(` at the start of `s`.
fn matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split `(a)(b) , (c)` into its top-level `(...)` groups; `None` on junk.
fn paren_groups(s: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        rest = rest.trim_start_matches([',', ' ', '\t']);
        if rest.is_empty() {
            break;
        }
        if !rest.starts_with('(') {
            return None;
        }
        let end = matching_paren(rest)?;
        out.push(&rest[..=end]);
        rest = &rest[end + 1..];
    }
    Some(out)
}

/// Normalize a `(...)` logic payload recursively: every leaf gets its type
/// upper-cased and its fields trimmed.
fn normalize_logic_payload(group: &str) -> Option<String> {
    let inner = group.trim().strip_prefix('(')?.strip_suffix(')')?.trim();
    if inner.starts_with('(') {
        let items = paren_groups(inner)?;
        let parts: Option<Vec<String>> = items.into_iter().map(normalize_logic_payload).collect();
        Some(format!("({})", parts?.join(",")))
    } else {
        Some(format!("({})", normalize_rule(inner)))
    }
}

/// Typo-level normalization of one rule line: trailing commas, whitespace
/// around fields, rule-type case, `no-resolve`/`src` flag case and
/// position, bare IPs for `IP-CIDR`, spaces inside logic payloads.
pub(crate) fn normalize_rule(line: &str) -> String {
    let mut t = line.trim();
    while let Some(stripped) = t.strip_suffix(',') {
        t = stripped.trim_end();
    }
    let Some((ty, rest)) = t.split_once(',') else {
        return t.to_ascii_uppercase_if_rule_type();
    };
    let ty = ty.trim();
    let ty = if meow_common::RuleType::from_mihomo_name(ty).is_some() {
        ty.to_string()
    } else {
        ty.to_ascii_uppercase()
    };
    if LOGIC.contains(&ty.as_str()) {
        let rest = rest.trim_start();
        if rest.starts_with('(') {
            if let Some(end) = matching_paren(rest) {
                if let Some(payload) = normalize_logic_payload(&rest[..=end]) {
                    let mut tail: Vec<&str> = rest[end + 1..]
                        .split(',')
                        .map(str::trim)
                        .filter(|f| !f.is_empty())
                        .collect();
                    // Logic rules take the LAST comma field as the target;
                    // a trailing flag would be misread as one.
                    while tail.len() >= 2 && tail.last().is_some_and(|f| is_flag(f)) {
                        tail.pop();
                    }
                    let mut out = format!("{ty},{payload}");
                    for f in tail {
                        out.push(',');
                        out.push_str(f);
                    }
                    return out;
                }
            }
        }
        return format!("{ty},{}", rest.trim());
    }
    if ty == "SUB-RULE" || REGEX_TYPES.contains(&ty.as_str()) {
        return format!("{ty},{}", rest.trim());
    }
    let mut fields: Vec<String> = rest.split(',').map(|f| f.trim().to_string()).collect();
    while fields.last().is_some_and(String::is_empty) {
        fields.pop();
    }
    if ty == "MATCH" {
        fields.truncate(1);
    } else {
        // `TYPE,payload,no-resolve,TARGET` -> flag after the target.
        if fields.len() >= 3 && is_flag(&fields[1]) && !is_flag(&fields[2]) {
            fields.swap(1, 2);
        }
        if fields.len() >= 3 && is_flag(&fields[1]) {
            // payload slot holding a flag cannot be fixed here
        } else if fields.len() >= 3
            && is_flag(&fields[2])
            && fields.len() >= 4
            && !is_flag(&fields[3])
        {
            fields.swap(2, 3);
        }
        for f in fields.iter_mut().skip(3) {
            if is_flag(f) {
                *f = f.to_ascii_lowercase();
            }
        }
        if CIDR_TYPES.contains(&ty.as_str()) {
            if let Some(p) = fields.first_mut() {
                if !p.contains('/') {
                    if let Ok(ip) = p.parse::<std::net::IpAddr>() {
                        p.push_str(if ip.is_ipv4() { "/32" } else { "/128" });
                    }
                }
            }
        }
    }
    let mut out = ty;
    for f in &fields {
        out.push(',');
        out.push_str(f);
    }
    out
}

trait UpperIfRuleType {
    fn to_ascii_uppercase_if_rule_type(&self) -> String;
}
impl UpperIfRuleType for str {
    fn to_ascii_uppercase_if_rule_type(&self) -> String {
        let up = self.to_ascii_uppercase();
        if up == "MATCH" {
            up
        } else {
            self.to_string()
        }
    }
}

/// `(target text, rewrite fn)` view of a rule line: where the routing
/// target sits. `None` for rules without a proxy target (`SUB-RULE`).
struct TargetSlot {
    /// Byte range of the target inside the (already trimmed) line.
    range: std::ops::Range<usize>,
}

fn trimmed_range(line: &str, start: usize, end: usize) -> std::ops::Range<usize> {
    let seg = &line[start..end];
    let lead = seg.len() - seg.trim_start().len();
    let trail = seg.len() - seg.trim_end().len();
    (start + lead)..(end - trail).max(start + lead)
}

fn find_target(line: &str) -> Option<TargetSlot> {
    let comma_positions: Vec<usize> = line
        .char_indices()
        .filter_map(|(i, c)| (c == ',').then_some(i))
        .collect();
    let ty = line.split(',').next()?.trim().to_ascii_uppercase();
    let field = |idx: usize| -> Option<std::ops::Range<usize>> {
        // idx-th comma field (0-based) as a range into `line`.
        let start = if idx == 0 {
            0
        } else {
            comma_positions.get(idx - 1)? + 1
        };
        let end = comma_positions.get(idx).copied().unwrap_or(line.len());
        Some(trimmed_range(line, start, end))
    };
    if ty == "SUB-RULE" {
        return None;
    }
    if LOGIC.contains(&ty.as_str()) {
        let rest_off = line.find(',')? + 1;
        let rest = &line[rest_off..];
        let lead = rest.len() - rest.trim_start().len();
        let rest_t = &rest[lead..];
        let end = matching_paren(rest_t)?;
        let tail_start = rest_off + lead + end + 1;
        let last_comma = line[tail_start..].rfind(',').map(|i| tail_start + i)?;
        return Some(TargetSlot {
            range: trimmed_range(line, last_comma + 1, line.len()),
        });
    }
    if REGEX_TYPES.contains(&ty.as_str()) {
        let last = *comma_positions.last()?;
        if comma_positions.len() < 2 {
            return None;
        }
        return Some(TargetSlot {
            range: trimmed_range(line, last + 1, line.len()),
        });
    }
    if ty == "MATCH" {
        return Some(TargetSlot { range: field(1)? });
    }
    field(2).map(|range| TargetSlot { range })
}

fn lookup_target(name: &str, targets: &TargetMap) -> Option<String> {
    if targets.contains_key(name) || crate::proxy_parser::is_dropped_unsupported(name) {
        return Some(name.to_string());
    }
    let mut ci = targets
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .map(SmolStr::to_string);
    match (ci.next(), ci.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// Parse one rule line with repair. `parse` is the plain parser;
/// `targets` is the built proxy/group map (None = no target check).
/// `index`/`scope` only feed the warning text. Returns `None` for a line
/// that is empty or a comment.
pub(crate) fn repair_and_parse(
    raw_line: &str,
    index: usize,
    scope: &str,
    targets: Option<&TargetMap>,
    parse: &dyn Fn(&str) -> Result<Box<dyn Rule>, String>,
    mentions_rematch: bool,
) -> Result<Option<Box<dyn Rule>>, String> {
    let orig = raw_line.trim();
    if orig.starts_with('#') {
        return Ok(None);
    }
    if orig.is_empty() {
        note(&format!(
            "{scope}[{index}]: empty rule ignored (a rule slot with no text)"
        ));
        return Ok(None);
    }
    let mut text = orig.to_string();
    // `TYPE,payload,no-resolve,TARGET`: the flag sits where the target
    // belongs, so the plain parse "succeeds" with target `no-resolve`.
    if !mentions_rematch {
        if let Some(slot) = find_target(&text) {
            if is_flag(&text[slot.range]) {
                let fixed = normalize_rule(&text);
                if fixed != text && parse(&fixed).is_ok() {
                    note(&format!(
                        "{scope}[{index}] '{orig}' -> '{fixed}' (flag moved after the target)"
                    ));
                    text = fixed;
                }
            }
        }
    }
    let mut parsed = parse(&text);
    if parsed.is_err() && !mentions_rematch {
        let fixed = normalize_rule(&text);
        if fixed != text {
            let retry = parse(&fixed);
            if retry.is_ok() {
                note(&format!(
                    "{scope}[{index}] '{orig}' -> '{fixed}' (whitespace/case/flag/trailing-comma normalized)"
                ));
                text = fixed;
                parsed = retry;
            }
        }
    }
    // Missing target on an otherwise valid shape: `MATCH` alone.
    if parsed.is_err() && !mentions_rematch {
        let upper = normalize_rule(&text);
        if upper == "MATCH" {
            note(&format!(
                "{scope}[{index}] '{orig}' has no target -> 'MATCH,REJECT' (fail closed)"
            ));
            text = "MATCH,REJECT".into();
            parsed = parse(&text);
        } else if let Some(fixed) = add_missing_target(&upper) {
            if let Ok(r) = parse(&fixed) {
                note(&format!(
                    "{scope}[{index}] '{orig}' has no target -> '{fixed}' (fail closed)"
                ));
                text = fixed;
                parsed = Ok(r);
            }
        }
    }
    // An empty payload on a domain type parses (crust has always kept it
    // with a warning) but silently matches every IP-literal destination
    // (or everything, for KEYWORD/REGEX): Go refuses it. Missing payload
    // = never-matching placeholder, never a catch-all.
    if let Ok(rule) = &parsed {
        if rule.payload().is_empty()
            && matches!(
                rule.rule_type(),
                RuleType::Domain
                    | RuleType::DomainSuffix
                    | RuleType::DomainKeyword
                    | RuleType::DomainRegex
                    | RuleType::DomainWildcard
            )
        {
            parsed = Err("missing payload".to_string());
        }
    }
    match parsed {
        Ok(rule) => {
            // Target check against the built proxy map.
            if let (Some(targets), Some(slot)) = (targets, find_target(&text)) {
                let t = text[slot.range.clone()].to_string();
                if !t.is_empty() && lookup_target(&t, targets).as_deref() != Some(t.as_str()) {
                    let (new_t, how) = match lookup_target(&t, targets) {
                        Some(ci) => (ci.clone(), format!("-> '{ci}' (case-insensitive match)")),
                        None => (
                            "REJECT".to_string(),
                            "-> REJECT (fail closed: traffic would otherwise fall through to a later rule)"
                                .to_string(),
                        ),
                    };
                    let mut fixed = text.clone();
                    fixed.replace_range(slot.range, &new_t);
                    if let Ok(r) = parse(&fixed) {
                        if new_t == "REJECT" {
                            note(&format!(
                                "{scope}[{index}] '{orig}' target '{t}' does not exist {how}"
                            ));
                        } else {
                            note(&format!("{scope}[{index}] '{orig}' target '{t}' {how}"));
                        }
                        return Ok(Some(r));
                    }
                }
            }
            Ok(Some(rule))
        }
        Err(e) => {
            if mentions_rematch {
                return Err(e);
            }
            note(&format!(
                "{scope}[{index}] '{orig}' is invalid ({e}) -> kept as a NEVER-MATCHING placeholder; \
                 fix or remove it: traffic it was meant to catch now falls through to later rules"
            ));
            Ok(Some(Box::new(DeadRule::new(orig))))
        }
    }
}

/// `DOMAIN,a.test` -> `DOMAIN,a.test,REJECT`: payload present, target
/// absent. Only for the plain 2-field shape of types whose payload is a
/// single field.
fn add_missing_target(normalized: &str) -> Option<String> {
    let (ty, rest) = normalized.split_once(',')?;
    if LOGIC.contains(&ty) || ty == "SUB-RULE" || ty == "MATCH" || REGEX_TYPES.contains(&ty) {
        return None;
    }
    if rest.contains(',') || rest.trim().is_empty() {
        return None;
    }
    Some(format!("{ty},{},REJECT", rest.trim()))
}

#[cfg(test)]
mod tests;
