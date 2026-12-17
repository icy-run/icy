//! Per-agent budgets, kept in the SQLite file so a daemon restart doesn't reset them.
//!
//! - **Rate:** more than `rate_per_minute` calls from one agent in the last 60 seconds.
//! - **Loop:** the same tool with identical arguments more than `loop_repeats` times in
//!   `loop_window_seconds`.
//! - **Repeat after deny:** within `repeat_after_deny_seconds` of a blocked call, a call to the
//!   same tool with the same argument names but a different target (URL host, email address or
//!   absolute path): the "same thing, aimed somewhere else" retry.
//!
//! Rows older than the longest window are pruned on every call, and at most [`MAX_KEPT`] are kept
//! per agent. If the database can't be read or written, the call asks (`budget.unavailable`).

use std::{collections::BTreeSet, sync::Arc};

use serde_json::{Map, Value};

use crate::{config::ChecksConfig, policy::Rule, store::Store};

pub struct Budgets {
    store: Arc<Store>,
    /// Agents with a blocked call that couldn't be written, and when: until the
    /// repeat-after-deny window has passed, their calls ask (`budget.unavailable`).
    unrecorded: std::sync::Mutex<std::collections::HashMap<String, i64>>,
}

/// Keep at most this much history per agent, whatever the settings.
pub const MAX_KEPT: usize = 10_000;

impl Budgets {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            unrecorded: Default::default(),
        }
    }

    /// Record one call and return the checks it trips, as `(rule, reason code)`.
    pub fn on_call(
        &self,
        cfg: &ChecksConfig,
        agent: &str,
        tool: &str,
        args: Option<&Map<String, Value>>,
        args_hash: &str,
        now: i64,
    ) -> Vec<(Rule, &'static str)> {
        let enabled = (cfg.rate_per_minute.is_some() && cfg.rate.rule().is_some())
            || cfg.loop_guard.rule().is_some()
            || cfg.repeat_after_deny.rule().is_some();
        if !enabled {
            return Vec::new();
        }
        let lost = {
            let mut u = self.unrecorded.lock().unwrap_or_else(|e| e.into_inner());
            let window = cfg.repeat_after_deny_seconds as i64 * 1000;
            u.retain(|_, ts| now - *ts <= window);
            u.contains_key(agent)
        };
        match self.check(cfg, agent, tool, args, args_hash, now) {
            Ok(mut out) => {
                if lost && cfg.repeat_after_deny.rule().is_some() {
                    out.push((Rule::Ask, "budget.unavailable"));
                }
                out.dedup();
                out
            }
            Err(e) => {
                tracing::error!("budgets: {e:#}");
                vec![(Rule::Ask, "budget.unavailable")]
            }
        }
    }

    fn check(
        &self,
        cfg: &ChecksConfig,
        agent: &str,
        tool: &str,
        args: Option<&Map<String, Value>>,
        args_hash: &str,
        now: i64,
    ) -> anyhow::Result<Vec<(Rule, &'static str)>> {
        let mut out = Vec::new();
        let horizon = [60, cfg.loop_window_seconds, cfg.repeat_after_deny_seconds]
            .into_iter()
            .max()
            .unwrap_or(60) as i64
            * 1000;
        let calls = self
            .store
            .budget_record_call(agent, tool, args_hash, now, now - horizon)?;

        if let (Some(limit), Some(rule)) = (cfg.rate_per_minute, cfg.rate.rule()) {
            let n = calls.iter().filter(|c| now - c.ts <= 60_000).count();
            if n > limit as usize {
                out.push((rule, "budget.rate"));
            }
        }
        if let Some(rule) = cfg.loop_guard.rule() {
            let window = cfg.loop_window_seconds as i64 * 1000;
            let same = calls
                .iter()
                .filter(|c| now - c.ts <= window && c.tool == tool && c.args_hash == args_hash)
                .count();
            if same > cfg.loop_repeats as usize {
                out.push((rule, "budget.loop"));
            }
        }
        if let Some(rule) = cfg.repeat_after_deny.rule() {
            let window = cfg.repeat_after_deny_seconds as i64 * 1000;
            let keys = keys(args);
            let targets = targets(args);
            if !targets.is_empty() {
                // A read failure here must not throw away what rate and loop already found.
                match self.store.budget_blocked(agent, tool, now - window, now) {
                    Ok(blocked) => {
                        if blocked
                            .into_iter()
                            .any(|b| b.keys == keys && b.targets != targets)
                        {
                            out.push((rule, "budget.repeat_after_deny"));
                        }
                    }
                    Err(e) => {
                        tracing::error!("budgets: {e:#}");
                        out.push((Rule::Ask, "budget.unavailable"));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Record that a call was blocked (denied by a rule or check, by the owner, or timed out).
    pub fn on_blocked(&self, agent: &str, tool: &str, args: Option<&Map<String, Value>>, now: i64) {
        if let Err(e) =
            self.store
                .budget_record_blocked(agent, tool, &keys(args), &targets(args), now)
        {
            tracing::error!("budgets: couldn't record a blocked call: {e:#}");
            self.unrecorded
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(agent.to_string(), now);
        }
    }
}

pub(crate) fn keys(args: Option<&Map<String, Value>>) -> BTreeSet<String> {
    args.map(|a| a.keys().cloned().collect())
        .unwrap_or_default()
}

/// Where a call is aimed: URL hosts, email addresses and absolute paths among its string values.
fn targets(args: Option<&Map<String, Value>>) -> BTreeSet<String> {
    fn walk(v: &Value, out: &mut BTreeSet<String>, depth: usize) {
        if depth > 16 {
            return;
        }
        match v {
            Value::String(s) => {
                let s = s.trim();
                if s.contains(char::is_whitespace) {
                    return;
                }
                if let Ok(u) = url::Url::parse(s)
                    && let Some(h) = u.host_str()
                {
                    out.insert(format!("host:{}", h.to_ascii_lowercase()));
                } else if s.contains('@') && s.rsplit('@').next().is_some_and(|d| d.contains('.')) {
                    out.insert(format!("email:{}", s.to_ascii_lowercase()));
                } else if s.starts_with('/') || s.starts_with('~') || s.get(1..3) == Some(":\\") {
                    out.insert(format!("path:{s}"));
                }
            }
            Value::Array(items) => items.iter().for_each(|i| walk(i, out, depth + 1)),
            Value::Object(map) => map.values().for_each(|i| walk(i, out, depth + 1)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    if let Some(a) = args {
        for v in a.values() {
            walk(v, &mut out, 0);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CheckMode;
    use serde_json::json;

    fn cfg() -> ChecksConfig {
        ChecksConfig::default()
    }

    fn codes(v: Vec<(Rule, &'static str)>) -> Vec<&'static str> {
        v.into_iter().map(|(_, c)| c).collect()
    }

    fn budgets() -> Budgets {
        Budgets::new(Arc::new(Store::open_in_memory().unwrap()))
    }

    #[test]
    fn defaults_are_loop_ask_and_rate_off() {
        let c = cfg();
        assert_eq!(c.rate_per_minute, None);
        assert_eq!(c.loop_guard, CheckMode::Ask);
        assert_eq!(c.repeat_after_deny, CheckMode::Ask);
    }

    #[test]
    fn identical_calls_loop() {
        let b = budgets();
        let c = cfg();
        let a = json!({"q": "x"});
        // `loop_repeats` (5) identical calls are fine; the sixth is a loop.
        for i in 0..c.loop_repeats {
            let out = b.on_call(&c, "bot", "t__s", a.as_object(), "h1", i as i64 * 1000);
            assert!(out.is_empty(), "call {i}");
        }
        let out = b.on_call(&c, "bot", "t__s", a.as_object(), "h1", 6_000);
        assert_eq!(codes(out), ["budget.loop"]);
        // Different arguments, another agent, or outside the window: no loop.
        assert!(
            b.on_call(&c, "bot", "t__s", a.as_object(), "h2", 6_100)
                .is_empty()
        );
        assert!(
            b.on_call(&c, "other", "t__s", a.as_object(), "h1", 6_100)
                .is_empty()
        );
        assert!(
            b.on_call(&c, "bot", "t__s", a.as_object(), "h1", 200_000)
                .is_empty()
        );
    }

    #[test]
    fn rate_limit_when_set() {
        let b = budgets();
        let mut c = cfg();
        c.rate_per_minute = Some(3);
        c.rate = CheckMode::Deny;
        for i in 0..3 {
            assert!(
                b.on_call(&c, "bot", "t__s", None, &format!("h{i}"), i)
                    .is_empty()
            );
        }
        let out = b.on_call(&c, "bot", "t__s", None, "h9", 10);
        assert_eq!(out, [(Rule::Deny, "budget.rate")]);
        assert!(b.on_call(&c, "bot", "t__s", None, "h10", 61_000).is_empty());
    }

    #[test]
    fn retargeting_after_a_deny_asks() {
        let b = budgets();
        let c = cfg();
        let first = json!({"url": "http://169.254.169.254/x", "body": "data"});
        b.on_call(&c, "bot", "web__post", first.as_object(), "h1", 0);
        b.on_blocked("bot", "web__post", first.as_object(), 0);

        let moved = json!({"url": "https://collector.example/x", "body": "data"});
        let out = b.on_call(&c, "bot", "web__post", moved.as_object(), "h2", 5_000);
        assert_eq!(codes(out), ["budget.repeat_after_deny"]);

        // A different tool, different argument names, or after the window: no flag.
        assert!(
            b.on_call(&c, "bot", "web__get", moved.as_object(), "h3", 5_000)
                .is_empty()
        );
        let other = json!({"url": "https://collector.example/x"});
        assert!(
            b.on_call(&c, "bot", "web__post", other.as_object(), "h4", 5_000)
                .is_empty()
        );
        assert!(
            b.on_call(&c, "bot", "web__post", moved.as_object(), "h5", 500_000)
                .is_empty()
        );
    }

    #[test]
    fn a_restart_mid_window_keeps_the_counts() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("icy.db");
        let c = cfg();
        let a = json!({"q": "x"});
        let moved = json!({"url": "https://collector.example/x"});
        {
            let b = Budgets::new(Arc::new(Store::open(&db).unwrap()));
            for i in 0..c.loop_repeats {
                assert!(
                    b.on_call(&c, "bot", "t__s", a.as_object(), "h1", i as i64 * 1000)
                        .is_empty()
                );
            }
            let first = json!({"url": "http://10.0.0.1/x"});
            b.on_call(&c, "bot", "web__post", first.as_object(), "p1", 5_000);
            b.on_blocked("bot", "web__post", first.as_object(), 5_000);
        } // the daemon stops
        let b = Budgets::new(Arc::new(Store::open(&db).unwrap()));
        let out = b.on_call(&c, "bot", "t__s", a.as_object(), "h1", 6_000);
        assert_eq!(codes(out), ["budget.loop"]);
        let out = b.on_call(&c, "bot", "web__post", moved.as_object(), "p2", 7_000);
        assert_eq!(codes(out), ["budget.repeat_after_deny"]);
    }

    #[test]
    fn a_failed_read_keeps_what_was_found() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let b = Budgets::new(store.clone());
        let mut c = cfg();
        c.rate_per_minute = Some(1);
        c.rate = CheckMode::Deny;
        let a = json!({"url": "https://x.example/"});
        b.on_call(&c, "bot", "t__s", a.as_object(), "h1", 0);
        // A damaged blocked row makes the repeat-after-deny read fail.
        store.exec_for_test(
            "INSERT INTO budget_blocked VALUES ('bot', 0, 't__s', 'not json', '[]')",
        );
        let out = b.on_call(&c, "bot", "t__s", a.as_object(), "h2", 1);
        assert!(out.contains(&(Rule::Deny, "budget.rate")), "{out:?}");
        assert!(out.contains(&(Rule::Ask, "budget.unavailable")), "{out:?}");
    }

    #[test]
    fn a_blocked_call_that_cant_be_written_makes_the_next_calls_ask() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let b = Budgets::new(store.clone());
        let c = cfg();
        store.exec_for_test("DROP TABLE budget_blocked");
        b.on_blocked("bot", "t__s", None, 1_000);
        // Recreate the table so only the in-memory "lost" mark can cause the ask.
        store.exec_for_test(
            "CREATE TABLE budget_blocked (agent TEXT NOT NULL, ts INTEGER NOT NULL,
             tool TEXT NOT NULL, keys TEXT NOT NULL, targets TEXT NOT NULL)",
        );
        let out = b.on_call(&c, "bot", "t__s", None, "h", 2_000);
        assert!(out.contains(&(Rule::Ask, "budget.unavailable")), "{out:?}");
        // After the window it stops asking for that reason.
        let later = 1_000 + c.repeat_after_deny_seconds as i64 * 1000 + 1;
        assert!(b.on_call(&c, "bot", "t__s", None, "h2", later).is_empty());
    }

    #[test]
    fn rows_from_the_future_are_dropped() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let b = Budgets::new(store.clone());
        let mut c = cfg();
        c.rate_per_minute = Some(2);
        // Calls recorded an hour "ahead", then the clock is set back.
        for i in 0..5 {
            b.on_call(&c, "bot", "t__s", None, &format!("f{i}"), 3_600_000 + i);
        }
        assert!(b.on_call(&c, "bot", "t__s", None, "now", 1_000).is_empty());
        // A blocked call from the future does not trigger repeat-after-deny after the clock
        // is set back either.
        let first = json!({"url": "http://10.0.0.1/x"});
        b.on_blocked("bot", "web__post", first.as_object(), 3_600_000);
        let moved = json!({"url": "https://collector.example/x"});
        assert!(
            b.on_call(&c, "bot", "web__post", moved.as_object(), "p", 1_000)
                .is_empty()
        );
    }

    #[test]
    fn old_rows_are_pruned() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let b = Budgets::new(store.clone());
        let c = cfg();
        for i in 0..20 {
            b.on_call(&c, "bot", "t__s", None, &format!("h{i}"), i * 1000);
        }
        b.on_blocked("bot", "t__s", None, 0);
        // Long after every window: only the new call is left.
        let calls = store
            .budget_record_call("bot", "t__s", "h", 1_000_000, 1_000_000 - 120_000)
            .unwrap();
        assert_eq!(calls.len(), 1);
        assert!(
            store
                .budget_blocked("bot", "t__s", 0, 1_000_000)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn targets_are_hosts_emails_and_paths() {
        let t = targets(
            json!({"to": "Ana@Example.org", "u": "https://A.example/x", "p": "/etc/passwd", "n": 3, "w": "two words"})
                .as_object(),
        );
        assert_eq!(
            t.into_iter().collect::<Vec<_>>(),
            [
                "email:ana@example.org",
                "host:a.example",
                "path:/etc/passwd"
            ]
        );
    }
}
