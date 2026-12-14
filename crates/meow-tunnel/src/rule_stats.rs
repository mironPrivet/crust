//! Per-rule runtime state behind mihomo's `/rules` `extra` object and
//! `PATCH /rules/disable` (`constant.RuleWrapper`): hit and miss counters,
//! the last hit/miss times, and the disabled switch dashboards toggle.
//!
//! One instance per rule list. A rebuilt list (any config commit,
//! subscription refresh) carries each rule's state over by (type, payload,
//! target), the n-th equal rule taking the n-th one's, so a disabled rule
//! stays disabled and the counters keep counting.
//!
//! # Misses without evaluating
//!
//! `RuleWrapper.Match` upstream counts a miss every time an enabled rule
//! is evaluated and does not match, and the linear walk evaluates every
//! rule *before* the one that decided the lookup. The compiled matcher
//! skips most of those rules, so nothing is evaluated here. Instead a
//! lookup records only where the walk ended: `term[i]` for an accepted
//! match at rule `i`, `nomatch` when nothing matched. A rule `j` was
//! walked past by every lookup that ended after it, so
//!
//! ```text
//! passed(j) = nomatch + Σ_{i>j} term[i]
//! miss(j)   = base[j] + passed(j) − unevaluated[j]
//! ```
//!
//! where `unevaluated[j]` removes the passes that were not misses: rule
//! `j` *matched* but its target was skipped (PASS / absent / no UDP — a
//! hit upstream, the loop `continue`s), or `j` was disabled at the time.
//! The lookup costs two relaxed adds on the terminal rule's cache line;
//! the suffix sum happens on read (`GET /rules`) and on the rare disable
//! toggle.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use meow_common::atomic::{AtomicU, Uint};

#[derive(Default)]
struct RuleStat {
    hits: AtomicU,
    /// Unix seconds of the last hit, 0 when never.
    hit_at: AtomicU32,
    disabled: AtomicBool,
    /// Lookups (of this generation) whose accepted match was this rule.
    term: AtomicU,
    /// Unix seconds of the last lookup of this generation that evaluated
    /// this rule's match (terminal or skipped): every rule before it was
    /// evaluated by the same lookup. Separate from `hit_at`, which a
    /// rebuilt list carries over.
    last_walk_at: AtomicU32,
    /// Passes over this rule that were not misses: its match was skipped
    /// (a hit), or it was disabled.
    unevaluated: AtomicU,
    /// While disabled: `passed(j)` when the switch went off, so the walks
    /// since count as unevaluated on read.
    frozen: AtomicU,
    /// Misses (and their time) carried over from the generation this
    /// rule's state came from — a rebuilt list starts new `term`s.
    miss_base: AtomicU,
    miss_at_base: AtomicU32,
}

/// Snapshot of one rule's state for the API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleStatView {
    pub hits: u64,
    pub hit_at: u32,
    pub disabled: bool,
}

/// One rule's derived miss statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleMissView {
    pub misses: u64,
    /// Unix seconds of the last miss, 0 when never.
    pub miss_at: u32,
}

#[derive(Default)]
pub struct RuleStats {
    entries: Box<[RuleStat]>,
    /// Fast path: matching consults the per-rule switch only while any
    /// rule is disabled. A re-enable decrements back to 0 — a one-way
    /// latch would leave the slow path on forever after one disable cycle.
    disabled_count: AtomicUsize,
    /// Lookups that matched nothing: every enabled rule missed.
    nomatch: AtomicU,
    nomatch_at: AtomicU32,
}

fn now_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}

#[allow(
    clippy::useless_conversion,
    reason = "AtomicU is AtomicU32 on targets without 64-bit atomics (mipsel)"
)]
fn wide(v: Uint) -> u64 {
    u64::from(v)
}

#[allow(
    clippy::useless_conversion,
    clippy::unnecessary_fallible_conversions,
    reason = "Uint is u32 on targets without 64-bit atomics (mipsel)"
)]
fn narrow(v: u64) -> Uint {
    Uint::try_from(v).unwrap_or(Uint::MAX)
}

impl RuleStats {
    pub fn new(rule_count: usize) -> Self {
        Self {
            entries: (0..rule_count).map(|_| RuleStat::default()).collect(),
            disabled_count: AtomicUsize::new(0),
            nomatch: AtomicU::new(0),
            nomatch_at: AtomicU32::new(0),
        }
    }

    /// Move rule state `from` (whose derived misses are `miss`) into the
    /// fresh slot `to`.
    fn carry_one(&self, from: &RuleStat, miss: RuleMissView, to: &RuleStat) {
        to.hits.store(from.hits.load(Relaxed), Relaxed);
        to.hit_at.store(from.hit_at.load(Relaxed), Relaxed);
        to.miss_base.store(narrow(miss.misses), Relaxed);
        to.miss_at_base.store(miss.miss_at, Relaxed);
        if from.disabled.load(Relaxed) {
            to.disabled.store(true, Relaxed);
            self.disabled_count.fetch_add(1, Relaxed);
        }
    }

    /// Stats for `new_rules`, carrying over the state of equal rules
    /// (type, payload, target; the n-th equal one takes the n-th's) from
    /// `old_rules` / `old`.
    pub fn carried<'a>(
        old_rules: &'a [Box<dyn meow_common::Rule>],
        old: &Self,
        new_rules: &'a [Box<dyn meow_common::Rule>],
    ) -> Self {
        let fresh = Self::new(new_rules.len());
        if old.is_empty() || new_rules.is_empty() {
            return fresh;
        }
        let old_misses = old.misses();
        type Key<'a> = (meow_common::RuleType, &'a str, &'a str);
        fn key(r: &dyn meow_common::Rule) -> Key<'_> {
            (r.rule_type(), r.payload(), r.adapter())
        }
        // Fast path — the common reload is the same list verbatim: equal
        // keys in equal positions copy state slot-for-slot and skip the
        // map + VecDeque allocation entirely.
        if old_rules.len() == new_rules.len()
            && old_rules
                .iter()
                .zip(new_rules.iter())
                .all(|(a, b)| key(a.as_ref()) == key(b.as_ref()))
        {
            for ((from, miss), to) in old
                .entries
                .iter()
                .zip(old_misses.iter())
                .zip(fresh.entries.iter())
            {
                fresh.carry_one(from, *miss, to);
            }
            return fresh;
        }
        let mut by_key: std::collections::HashMap<Key<'a>, std::collections::VecDeque<usize>> =
            std::collections::HashMap::new();
        for (i, r) in old_rules.iter().enumerate() {
            by_key.entry(key(r.as_ref())).or_default().push_back(i);
        }
        for (i, r) in new_rules.iter().enumerate() {
            let Some(j) = by_key
                .get_mut(&key(r.as_ref()))
                .and_then(std::collections::VecDeque::pop_front)
            else {
                continue;
            };
            let (Some(from), Some(to)) = (old.entries.get(j), fresh.entries.get(i)) else {
                continue;
            };
            fresh.carry_one(from, old_misses.get(j).copied().unwrap_or_default(), to);
        }
        fresh
    }

    /// Whether rule `index` is switched off.
    pub fn is_disabled(&self, index: usize) -> bool {
        !self.is_enabled(index)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn is_enabled(&self, index: usize) -> bool {
        self.disabled_count.load(Relaxed) == 0
            || !self
                .entries
                .get(index)
                .is_some_and(|e| e.disabled.load(Relaxed))
    }

    /// `nomatch + Σ_{i>index} term[i]`: the lookups that walked past
    /// `index`. O(n); read-side and toggle-side only.
    fn passed(&self, index: usize) -> u64 {
        let mut passed = wide(self.nomatch.load(Relaxed));
        for e in self.entries.iter().skip(index + 1) {
            passed += wide(e.term.load(Relaxed));
        }
        passed
    }

    /// Returns `false` for an index past the end (mihomo skips those).
    /// `disabled_count` moves only on an actual transition — rewriting the
    /// same value must not unbalance it.
    pub fn set_disabled(&self, index: usize, disabled: bool) -> bool {
        let Some(e) = self.entries.get(index) else {
            return false;
        };
        if e.disabled.swap(disabled, Relaxed) == disabled {
            return true;
        }
        // A disabled rule is not evaluated, so the walks that pass it
        // while it is off are no misses: freeze the pass count going off,
        // and fold the interval into `unevaluated` coming back on.
        if disabled {
            e.frozen.store(narrow(self.passed(index)), Relaxed);
            self.disabled_count.fetch_add(1, Relaxed);
        } else {
            self.disabled_count.fetch_sub(1, Relaxed);
            let off_for = self
                .passed(index)
                .saturating_sub(wide(e.frozen.load(Relaxed)));
            e.unevaluated.fetch_add(narrow(off_for), Relaxed);
        }
        true
    }

    /// A lookup accepted rule `index` — the walk upstream ends there: a
    /// hit for it and, derived on read, a miss for every enabled rule
    /// before it that was not itself a (skipped) hit.
    #[inline]
    pub fn record_hit(&self, index: usize) {
        if let Some(e) = self.entries.get(index) {
            let now = now_secs();
            e.hits.fetch_add(1, Relaxed);
            e.term.fetch_add(1, Relaxed);
            e.hit_at.store(now, Relaxed);
            e.last_walk_at.store(now, Relaxed);
        }
    }

    /// Rule `index` matched but its target was skipped (PASS, absent from
    /// the registry, no UDP): upstream's wrapper counted the hit before
    /// the loop's `continue`, and the walk went on — so it is a hit, not
    /// a miss, and rules before it were still evaluated.
    pub fn record_skipped_hit(&self, index: usize) {
        if let Some(e) = self.entries.get(index) {
            let now = now_secs();
            e.hits.fetch_add(1, Relaxed);
            e.unevaluated.fetch_add(1, Relaxed);
            e.hit_at.store(now, Relaxed);
            e.last_walk_at.store(now, Relaxed);
        }
    }

    /// A lookup walked the whole list without an accepted match: every
    /// enabled rule missed.
    pub fn record_no_match(&self) {
        self.nomatch.fetch_add(1, Relaxed);
        self.nomatch_at.store(now_secs(), Relaxed);
    }

    /// Every rule's derived misses — one O(n) suffix pass.
    pub fn misses(&self) -> Vec<RuleMissView> {
        let mut out = vec![RuleMissView::default(); self.entries.len()];
        let mut passed = wide(self.nomatch.load(Relaxed));
        let mut at = if passed > 0 {
            self.nomatch_at.load(Relaxed)
        } else {
            0
        };
        for (e, slot) in self.entries.iter().zip(out.iter_mut()).rev() {
            let mut unevaluated = wide(e.unevaluated.load(Relaxed));
            if e.disabled.load(Relaxed) {
                unevaluated += passed.saturating_sub(wide(e.frozen.load(Relaxed)));
            }
            let misses = wide(e.miss_base.load(Relaxed)) + passed.saturating_sub(unevaluated);
            *slot = RuleMissView {
                misses,
                miss_at: if misses == 0 {
                    0
                } else {
                    at.max(e.miss_at_base.load(Relaxed))
                },
            };
            passed += wide(e.term.load(Relaxed));
            at = at.max(e.last_walk_at.load(Relaxed));
        }
        out
    }

    #[allow(
        clippy::useless_conversion,
        reason = "AtomicU is AtomicU32 on targets without 64-bit atomics (mipsel)"
    )]
    pub fn view(&self, index: usize) -> RuleStatView {
        self.entries
            .get(index)
            .map(|e| RuleStatView {
                hits: e.hits.load(Relaxed).into(),
                hit_at: e.hit_at.load(Relaxed),
                disabled: e.disabled.load(Relaxed),
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_hits_and_bounds() {
        let s = RuleStats::new(2);
        assert!(s.is_enabled(0) && s.is_enabled(1) && s.is_enabled(9));
        assert!(s.set_disabled(1, true));
        assert!(!s.set_disabled(2, true), "past the end");
        assert!(s.is_enabled(0) && !s.is_enabled(1));
        s.record_hit(0);
        s.record_hit(0);
        s.record_hit(5);
        let v = s.view(0);
        assert_eq!(v.hits, 2);
        assert!(v.hit_at > 0 && !v.disabled);
        assert!(s.view(1).disabled);
        assert!(s.set_disabled(1, false));
        assert!(s.is_enabled(1));
    }

    /// The count gates `is_enabled`'s fast path: it must move only on a
    /// real transition and return to 0 once nothing is disabled, not
    /// latch on after the first disable (issue #882 review).
    #[test]
    fn disabled_count_tracks_transitions() {
        let s = RuleStats::new(2);
        s.set_disabled(0, true);
        s.set_disabled(1, true);
        assert_eq!(s.disabled_count.load(Relaxed), 2);
        // Rewriting the same value is not a transition.
        s.set_disabled(0, true);
        assert_eq!(s.disabled_count.load(Relaxed), 2);
        s.set_disabled(0, false);
        assert_eq!(s.disabled_count.load(Relaxed), 1);
        assert!(!s.is_enabled(1) && s.is_enabled(0));
        s.set_disabled(1, false);
        assert_eq!(s.disabled_count.load(Relaxed), 0);
        assert!(s.is_enabled(0) && s.is_enabled(1));
    }

    /// A rebuilt list keeps the switch of an equal rule, the n-th equal
    /// rule taking the n-th one's; new rules start enabled.
    #[test]
    fn carried_follows_equal_rules() {
        use meow_rules::domain_suffix::DomainSuffixRule;
        let r = |p: &str, t: &str| -> Box<dyn meow_common::Rule> {
            Box::new(DomainSuffixRule::new(p, t))
        };
        let old = vec![r("a.com", "P"), r("b.com", "P"), r("b.com", "P")];
        let stats = RuleStats::new(old.len());
        stats.set_disabled(0, true);
        stats.set_disabled(2, true);
        stats.record_hit(1);
        let new = vec![
            r("new.com", "P"),
            r("b.com", "P"),
            r("a.com", "P"),
            r("b.com", "P"),
        ];
        let c = RuleStats::carried(&old, &stats, &new);
        assert!(c.is_enabled(0));
        assert!(c.is_enabled(1) && c.view(1).hits == 1);
        assert!(c.is_disabled(2));
        assert!(c.is_disabled(3));
    }

    /// The same list rebuilt verbatim hits the positional fast path —
    /// same semantics as the map walk (issue #882 review).
    #[test]
    fn carried_identical_list_copies_positionally() {
        use meow_rules::domain_suffix::DomainSuffixRule;
        let r = |p: &str| -> Box<dyn meow_common::Rule> { Box::new(DomainSuffixRule::new(p, "P")) };
        let old = vec![r("a.com"), r("b.com")];
        let stats = RuleStats::new(old.len());
        stats.set_disabled(1, true);
        stats.record_hit(0);
        let new = vec![r("a.com"), r("b.com")];
        let c = RuleStats::carried(&old, &stats, &new);
        assert_eq!(c.view(0).hits, 1);
        assert!(c.is_enabled(0) && c.is_disabled(1));
        assert_eq!(c.disabled_count.load(Relaxed), 1);
    }

    fn miss_counts(s: &RuleStats) -> Vec<u64> {
        s.misses().iter().map(|m| m.misses).collect()
    }

    /// `RuleWrapper.Match` upstream: every enabled rule before the
    /// accepted one is evaluated once and misses; the accepted one hits;
    /// later rules are never reached.
    #[test]
    fn misses_are_the_rules_walked_past() {
        let s = RuleStats::new(4);
        s.record_hit(2);
        s.record_hit(2);
        s.record_hit(0);
        // rule 0 hit once (last), rule 1 walked past by both hits at 2: 2
        // misses, rule 2 is only ever the terminal.
        assert_eq!(miss_counts(&s), vec![2, 2, 0, 0]);
        assert_eq!(s.view(2).hits, 2);
        s.record_no_match();
        assert_eq!(miss_counts(&s), vec![3, 3, 1, 1]);
        assert!(s.misses()[3].miss_at > 0 && s.misses()[0].miss_at > 0);
    }

    /// A rule that matched but whose target was skipped is a hit upstream
    /// (the `continue` follows the wrapper), not a miss — and the rules
    /// before it were still evaluated.
    #[test]
    fn skipped_match_is_a_hit_not_a_miss() {
        let s = RuleStats::new(3);
        // lookup: rule 0 misses, rule 1 matches but PASS, rule 2 accepted.
        s.record_skipped_hit(1);
        s.record_hit(2);
        assert_eq!(s.view(1).hits, 1);
        assert_eq!(miss_counts(&s), vec![1, 0, 0]);
    }

    /// A disabled rule is never evaluated: walks past it while it is off
    /// are no misses, before and after the toggle.
    #[test]
    fn disabled_rule_does_not_miss() {
        let s = RuleStats::new(3);
        s.record_hit(2); // 0 and 1 miss once
        s.set_disabled(1, true);
        s.record_hit(2);
        s.record_hit(2);
        assert_eq!(miss_counts(&s), vec![3, 1, 0]);
        s.set_disabled(1, false);
        s.record_hit(2);
        assert_eq!(miss_counts(&s), vec![4, 2, 0]);
    }

    /// A rebuilt list keeps the misses its rules had accrued.
    #[test]
    fn carried_keeps_misses() {
        use meow_rules::domain_suffix::DomainSuffixRule;
        let r = |p: &str| -> Box<dyn meow_common::Rule> { Box::new(DomainSuffixRule::new(p, "P")) };
        let old = vec![r("a.com"), r("b.com")];
        let stats = RuleStats::new(2);
        stats.record_hit(1);
        stats.record_hit(1);
        let new = vec![r("b.com"), r("a.com"), r("c.com")];
        let c = RuleStats::carried(&old, &stats, &new);
        assert_eq!(miss_counts(&c), vec![0, 2, 0]);
        c.record_hit(2);
        assert_eq!(miss_counts(&c), vec![1, 3, 0]);
        assert!(c.misses()[1].miss_at > 0);
    }
}
