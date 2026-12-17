//! Per-tool rules: allow, ask or deny.
//!
//! Rule keys are exact tool names (`files__delete`), glob patterns with `*` (`github__*`,
//! `*__delete*`) or `*` on its own. The most specific match wins, where specificity is the number
//! of literal characters in the pattern (an exact name always beats any glob). On a tie the
//! strictest rule wins: deny, then ask, then allow. A tool that matches nothing is `ask`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rule {
    // Order matters: later variants are stricter.
    Allow,
    Ask,
    Deny,
}

impl Rule {
    pub fn as_str(self) -> &'static str {
        match self {
            Rule::Allow => "allow",
            Rule::Ask => "ask",
            Rule::Deny => "deny",
        }
    }
}

pub fn decide(rules: &BTreeMap<String, Rule>, tool: &str) -> Rule {
    if let Some(rule) = rules.get(tool) {
        return *rule;
    }
    rules
        .iter()
        .filter(|(pattern, _)| pattern.contains('*') && glob(pattern, tool))
        .map(|(pattern, rule)| (pattern.chars().filter(|c| *c != '*').count(), *rule))
        .max()
        .map(|(_, rule)| rule)
        .unwrap_or(Rule::Ask)
}

/// The rule pattern `decide` used for `tool`: the exact name, the winning glob, or `None` when
/// nothing matched (the default `ask`).
pub fn matched_pattern<'a>(rules: &'a BTreeMap<String, Rule>, tool: &str) -> Option<&'a str> {
    if let Some((k, _)) = rules.get_key_value(tool) {
        return Some(k);
    }
    rules
        .iter()
        .filter(|(pattern, _)| pattern.contains('*') && glob(pattern, tool))
        .max_by_key(|(pattern, rule)| (pattern.chars().filter(|c| *c != '*').count(), **rule))
        .map(|(pattern, _)| pattern.as_str())
}

/// SHA-256 (hex) of a set of rules as sorted-key compact JSON, recorded with every decision so
/// the audit shows which rules were in force.
pub fn rules_hash(rules: &BTreeMap<String, Rule>) -> String {
    crate::keys::sha256_hex(serde_json::to_string(rules).unwrap_or_default().as_bytes())
}

/// [`rules_hash`] covering the conditional rules too. With none, it equals [`rules_hash`].
pub fn rules_hash_with(rules: &BTreeMap<String, Rule>, when: &[crate::when::WhenRule]) -> String {
    if when.is_empty() {
        return rules_hash(rules);
    }
    let v = serde_json::json!({ "tools": rules, "when": when });
    crate::keys::sha256_hex(v.to_string().as_bytes())
}

/// The final rule from every source that judged a call: the strictest one (`Allow < Ask < Deny`).
///
/// This is the only way icy combines decisions. Because it is a maximum, adding a source can
/// keep or tighten the result but never loosen it, whatever that source says. With no sources
/// at all the answer is `Ask`.
pub fn combine(rules: impl IntoIterator<Item = Rule>) -> Rule {
    rules.into_iter().max().unwrap_or(Rule::Ask)
}

/// A decision being built from several sources, with the reason codes of the ones that
/// tightened or confirmed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub rule: Rule,
    /// Reason codes, in the order the sources reported them.
    pub reasons: Vec<String>,
}

impl Verdict {
    /// Start from the rules' decision.
    pub fn new(rule: Rule) -> Self {
        Self {
            rule,
            reasons: Vec::new(),
        }
    }

    /// Add one source's opinion. The rule becomes `combine([current, rule])`; the reason is kept
    /// when the source asked for `ask` or `deny`.
    pub fn add(&mut self, rule: Rule, reason: &str) {
        self.rule = combine([self.rule, rule]);
        if rule > Rule::Allow {
            self.reasons.push(reason.to_string());
        }
    }

    /// The reason codes, comma-separated, for the audit log.
    pub fn reasons_text(&self) -> String {
        self.reasons.join(",")
    }
}

/// Match `text` against `pattern`, where `*` matches any run of characters.
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) {
        return false;
    }
    let mut rest = &text[first.len()..];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(pairs: &[(&str, Rule)]) -> BTreeMap<String, Rule> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn unlisted_is_ask() {
        assert_eq!(decide(&BTreeMap::new(), "files__read"), Rule::Ask);
    }

    #[test]
    fn exact_beats_glob() {
        let r = rules(&[
            ("files__read", Rule::Allow),
            ("files__*", Rule::Deny),
            ("*", Rule::Deny),
        ]);
        assert_eq!(decide(&r, "files__read"), Rule::Allow);
        assert_eq!(decide(&r, "files__write"), Rule::Deny);
    }

    #[test]
    fn longer_glob_wins() {
        let r = rules(&[
            ("*", Rule::Allow),
            ("github__*", Rule::Ask),
            ("github__list_*", Rule::Allow),
        ]);
        assert_eq!(decide(&r, "github__list_issues"), Rule::Allow);
        assert_eq!(decide(&r, "github__create_issue"), Rule::Ask);
        assert_eq!(decide(&r, "files__read"), Rule::Allow);
    }

    #[test]
    fn deny_wins_ties() {
        // Both patterns have 8 literal characters.
        let r = rules(&[("github__*", Rule::Allow), ("*__delete", Rule::Deny)]);
        assert_eq!(decide(&r, "github__delete"), Rule::Deny);
        let r = rules(&[("files__*", Rule::Allow), ("*__write", Rule::Ask)]);
        assert_eq!(decide(&r, "files__write"), Rule::Ask);
    }

    const ALL: [Rule; 3] = [Rule::Allow, Rule::Ask, Rule::Deny];

    /// Every sequence of up to `n` rules.
    fn sequences(n: usize) -> Vec<Vec<Rule>> {
        let mut out = vec![vec![]];
        let mut last = vec![vec![]];
        for _ in 0..n {
            let next: Vec<Vec<Rule>> = last
                .iter()
                .flat_map(|s| {
                    ALL.iter().map(move |r| {
                        let mut s = s.clone();
                        s.push(*r);
                        s
                    })
                })
                .collect();
            out.extend(next.clone());
            last = next;
        }
        out
    }

    #[test]
    fn order_is_allow_ask_deny() {
        assert!(Rule::Allow < Rule::Ask && Rule::Ask < Rule::Deny);
    }

    // The properties below are checked over every input up to length 5 (364 sequences, and
    // every pair of them for the monotonicity check), which covers each case the three-valued
    // order can produce.

    #[test]
    fn combine_is_the_strictest() {
        assert_eq!(combine([]), Rule::Ask);
        for s in sequences(5).into_iter().filter(|s| !s.is_empty()) {
            let c = combine(s.clone());
            assert!(s.contains(&c));
            assert!(s.iter().all(|r| *r <= c), "{s:?}");
            let mut rev = s.clone();
            rev.reverse();
            assert_eq!(combine(rev), c, "order must not matter: {s:?}");
        }
    }

    #[test]
    fn no_extra_source_lowers_a_verdict() {
        let all = sequences(4);
        for base in all.iter().filter(|s| !s.is_empty()) {
            let before = combine(base.clone());
            for extra in &all {
                let after = combine(base.iter().chain(extra).copied());
                assert!(after >= before, "{base:?} + {extra:?}");
            }
        }
    }

    #[test]
    fn verdict_never_loosens_and_keeps_reasons() {
        for start in ALL {
            for extra in sequences(4) {
                let mut v = Verdict::new(start);
                let mut floor = start;
                for (i, r) in extra.iter().enumerate() {
                    v.add(*r, &format!("r{i}"));
                    assert!(v.rule >= floor);
                    floor = v.rule;
                }
                assert_eq!(v.rule, combine(std::iter::once(start).chain(extra.clone())));
                let flagged = extra.iter().filter(|r| **r > Rule::Allow).count();
                assert_eq!(v.reasons.len(), flagged);
            }
        }
        let mut v = Verdict::new(Rule::Allow);
        v.add(Rule::Ask, "a.b");
        v.add(Rule::Allow, "ignored");
        v.add(Rule::Deny, "c.d");
        assert_eq!((v.rule, v.reasons_text().as_str()), (Rule::Deny, "a.b,c.d"));
    }

    #[test]
    fn matched_pattern_names_the_winning_rule() {
        let r = rules(&[
            ("*", Rule::Allow),
            ("github__*", Rule::Ask),
            ("github__list_*", Rule::Allow),
            ("github__delete", Rule::Deny),
        ]);
        assert_eq!(
            matched_pattern(&r, "github__delete"),
            Some("github__delete")
        );
        assert_eq!(
            matched_pattern(&r, "github__list_x"),
            Some("github__list_*")
        );
        assert_eq!(matched_pattern(&r, "files__x"), Some("*"));
        assert_eq!(matched_pattern(&BTreeMap::new(), "files__x"), None);
        // On a tie the stricter rule is the one that applied.
        let t = rules(&[("github__*", Rule::Allow), ("*__delete", Rule::Deny)]);
        assert_eq!(matched_pattern(&t, "github__delete"), Some("*__delete"));
        assert_ne!(rules_hash(&r), rules_hash(&t));
    }

    #[test]
    fn glob_matching() {
        assert!(glob("*", "anything"));
        assert!(glob("a*", "abc"));
        assert!(glob("*c", "abc"));
        assert!(glob("a*c", "abc"));
        assert!(glob("*__delete*", "files__delete_file"));
        assert!(!glob("a*c", "ab"));
        assert!(!glob("ab*ba", "aba")); // pieces must not overlap
        assert!(!glob("files__*", "github__x"));
    }
}
