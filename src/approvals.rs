//! The approval flow: send a question to every configured channel, wait for a verified answer,
//! and treat silence as "no".
//!
//! Each request gets two tokens, `HMAC(key, "icy1|<id>|approve")` and the same for deny, where
//! the key is random per daemon run and never leaves memory. An answer counts only if its token
//! verifies; each request can be decided once; a frozen agent's pending requests are denied.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::{mpsc, oneshot};

use serde_json::{Map, Value};

use crate::{
    adapters::{Adapter, ApprovalRequest, Decision},
    keys,
    store::Store,
};

/// What an approval is bound to: SHA-256 (hex) of `{"arguments": …, "tool": …}` as compact JSON
/// with sorted keys. The owner approves this exact call; icy checks the digest again right
/// before running it.
pub fn digest(tool: &str, arguments: Option<&Map<String, Value>>) -> String {
    let v = serde_json::json!({
        "arguments": Value::Object(arguments.cloned().unwrap_or_default()),
        "tool": tool,
    });
    keys::sha256_hex(v.to_string().as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Approved {
        by: String,
    },
    Denied {
        by: String,
    },
    TimedOut,
    Frozen,
    /// No channel could deliver the question.
    NoChannel,
}

impl Outcome {
    pub fn approved(&self) -> bool {
        matches!(self, Outcome::Approved { .. })
    }
    /// The word written to the audit log.
    pub fn decision(&self) -> &'static str {
        match self {
            Outcome::Approved { .. } => "approved",
            Outcome::Denied { .. } => "denied",
            Outcome::TimedOut => "timeout",
            Outcome::Frozen => "frozen",
            Outcome::NoChannel => "no-channel",
        }
    }
    pub fn by(&self) -> Option<String> {
        match self {
            Outcome::Approved { by } | Outcome::Denied { by } => Some(by.clone()),
            _ => None,
        }
    }
    /// What the agent is told when the answer is not yes.
    pub fn refusal(&self) -> &'static str {
        match self {
            Outcome::Approved { .. } => "approved",
            Outcome::Denied { .. } => "denied by owner",
            Outcome::TimedOut => "no answer from owner in time; treated as deny",
            Outcome::Frozen => "frozen by owner",
            Outcome::NoChannel => {
                "needs approval, but no approval channel is configured or reachable"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
    UnknownOrDecided,
    BadToken,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInfo {
    pub id: String,
    pub agent: String,
    pub tool: String,
    pub summary: String,
    pub waiting_ms: u128,
}

struct Pending {
    digest: String,
    agent: String,
    tool: String,
    summary: String,
    since: SystemTime,
    tx: oneshot::Sender<Outcome>,
}

pub struct Approvals {
    key: [u8; 32],
    timeout: Duration,
    adapters: Vec<Arc<dyn Adapter>>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Where approval ids are recorded, so each is decided at most once, across restarts.
    store: Option<Arc<Store>>,
}

impl Approvals {
    /// Approvals kept in memory only (tests and tools that have no database).
    pub fn new(adapters: Vec<Arc<dyn Adapter>>, timeout: Duration) -> Arc<Self> {
        Self::with_store(adapters, timeout, None)
    }

    /// Approvals whose ids are recorded in `store`. Ids an earlier run left open are closed as
    /// expired, so a restart can never accept an old answer.
    pub fn with_store(
        adapters: Vec<Arc<dyn Adapter>>,
        timeout: Duration,
        store: Option<Arc<Store>>,
    ) -> Arc<Self> {
        if let Some(s) = &store {
            match s.approvals_expire_open() {
                Ok(0) => {}
                Ok(n) => tracing::info!("closed {n} approval(s) left open by an earlier run"),
                Err(e) => tracing::error!("couldn't expire old approvals: {e}"),
            }
        }
        Arc::new(Self {
            key: keys::random_bytes(),
            timeout,
            adapters,
            pending: Mutex::new(HashMap::new()),
            store,
        })
    }

    fn mac(&self, id: &str, digest: &str, approve: bool) -> Hmac<Sha256> {
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("any key length works");
        let verb = if approve { "approve" } else { "deny" };
        mac.update(format!("icy2|{id}|{digest}|{verb}").as_bytes());
        mac
    }

    fn token(&self, id: &str, digest: &str, approve: bool) -> String {
        keys::hex(&self.mac(id, digest, approve).finalize().into_bytes())
    }

    /// Record the end of an approval in the store (a no-op if it was already decided).
    fn close(&self, id: &str, outcome: &str) {
        if let Some(s) = &self.store
            && let Err(e) = s.approval_close(id, outcome)
        {
            tracing::error!("couldn't record approval outcome: {e}");
        }
    }

    fn verify(&self, d: &Decision, digest: &str) -> bool {
        // Tokens are 64 hex characters; decode by pairs, rejecting anything else.
        if d.token.len() != 64 {
            return false;
        }
        let bytes: Option<Vec<u8>> = (0..32)
            .map(|i| u8::from_str_radix(d.token.get(i * 2..i * 2 + 2)?, 16).ok())
            .collect();
        match bytes {
            Some(b) => self.mac(&d.id, digest, d.approve).verify_slice(&b).is_ok(),
            None => false,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask the owner about the call with `digest` (see [`digest`]) and wait. Anything but an
    /// explicit, verified yes is a no.
    pub async fn request(
        &self,
        agent: &str,
        tool: &str,
        summary: &str,
        args_preview: &str,
        digest: &str,
    ) -> Outcome {
        if self.adapters.is_empty() {
            return Outcome::NoChannel;
        }
        let id = keys::new_id();
        if let Some(s) = &self.store
            && let Err(e) = s.approval_open(&id, digest, agent, tool)
        {
            tracing::error!("couldn't record approval request; failing closed: {e}");
            return Outcome::NoChannel;
        }
        let (tx, rx) = oneshot::channel();
        self.lock().insert(
            id.clone(),
            Pending {
                digest: digest.into(),
                agent: agent.into(),
                tool: tool.into(),
                summary: summary.into(),
                since: SystemTime::now(),
                tx,
            },
        );
        let req = ApprovalRequest {
            id: id.clone(),
            agent: agent.into(),
            tool: tool.into(),
            summary: summary.into(),
            args_preview: args_preview.into(),
            expires_at: SystemTime::now() + self.timeout,
            digest: digest.into(),
            approve_token: self.token(&id, digest, true),
            deny_token: self.token(&id, digest, false),
        };
        let mut delivered = 0;
        for a in &self.adapters {
            match a.send(&req).await {
                Ok(()) => delivered += 1,
                Err(e) => tracing::warn!("{}: couldn't deliver approval request: {e}", a.name()),
            }
        }
        if delivered == 0 {
            self.lock().remove(&id);
            self.close(&id, Outcome::NoChannel.decision());
            return Outcome::NoChannel;
        }
        let outcome = match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(outcome)) => outcome,
            _ => Outcome::TimedOut,
        };
        self.lock().remove(&id);
        self.close(&id, outcome.decision());
        outcome
    }

    /// Apply an answer from a channel. Forged, replayed and late answers are dropped.
    pub fn decide(&self, d: &Decision) -> Result<(), Rejected> {
        let digest = self
            .lock()
            .get(&d.id)
            .map(|p| p.digest.clone())
            .ok_or(Rejected::UnknownOrDecided)?;
        if !self.verify(d, &digest) {
            return Err(Rejected::BadToken);
        }
        // The store decides whether this id is still open, so an answer counts once, even if
        // a second copy of it arrives from another channel at the same moment.
        if let Some(s) = &self.store {
            let outcome = if d.approve { "approved" } else { "denied" };
            match s.approval_close(&d.id, outcome) {
                Ok(true) => {}
                Ok(false) => return Err(Rejected::UnknownOrDecided),
                Err(e) => {
                    tracing::error!("couldn't record approval; ignoring the answer: {e}");
                    return Err(Rejected::UnknownOrDecided);
                }
            }
        }
        let pending = self
            .lock()
            .remove(&d.id)
            .ok_or(Rejected::UnknownOrDecided)?;
        let outcome = if d.approve {
            Outcome::Approved { by: d.by.clone() }
        } else {
            Outcome::Denied { by: d.by.clone() }
        };
        let _ = pending.tx.send(outcome);
        Ok(())
    }

    /// Deny every pending request for `agent` (or for everyone when `None`) as frozen.
    pub fn freeze(&self, agent: Option<&str>) -> usize {
        let mut map = self.lock();
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, p)| agent.is_none_or(|a| p.agent == a))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            if let Some(p) = map.remove(id) {
                let _ = p.tx.send(Outcome::Frozen);
                self.close(id, Outcome::Frozen.decision());
            }
        }
        ids.len()
    }

    pub fn pending(&self) -> Vec<PendingInfo> {
        let mut out: Vec<PendingInfo> = self
            .lock()
            .iter()
            .map(|(id, p)| PendingInfo {
                id: id[..8].to_string(),
                agent: p.agent.clone(),
                tool: p.tool.clone(),
                summary: p.summary.clone(),
                waiting_ms: p.since.elapsed().map(|d| d.as_millis()).unwrap_or(0),
            })
            .collect();
        out.sort_by_key(|p| std::cmp::Reverse(p.waiting_ms));
        out
    }

    /// Run every adapter's listener and apply the answers they bring back.
    pub fn spawn_listeners(self: &Arc<Self>) {
        let (tx, mut rx) = mpsc::channel::<Decision>(64);
        for a in &self.adapters {
            let (a, tx) = (a.clone(), tx.clone());
            tokio::spawn(async move {
                if let Err(e) = a.listen(tx).await {
                    tracing::error!("{}: listener stopped: {e}", a.name());
                }
            });
        }
        let me = self.clone();
        tokio::spawn(async move {
            while let Some(d) = rx.recv().await {
                match me.decide(&d) {
                    Ok(()) => tracing::info!(
                        "approval {}: {} via {}",
                        &d.id[..d.id.len().min(8)],
                        if d.approve { "approved" } else { "denied" },
                        d.by
                    ),
                    Err(Rejected::BadToken) => {
                        tracing::warn!("dropped an answer with a bad token (from {})", d.by)
                    }
                    Err(Rejected::UnknownOrDecided) => {
                        tracing::debug!("dropped an answer for an unknown or decided request")
                    }
                }
            }
        });
    }

    #[cfg(test)]
    pub(crate) fn test_token(&self, id: &str, digest: &str, approve: bool) -> String {
        self.token(id, digest, approve)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    /// Records what it was asked to send.
    #[derive(Default)]
    struct Capture(Mutex<Vec<ApprovalRequest>>);

    #[async_trait]
    impl Adapter for Capture {
        fn name(&self) -> &'static str {
            "capture"
        }
        async fn send(&self, req: &ApprovalRequest) -> anyhow::Result<()> {
            self.0.lock().unwrap().push(req.clone());
            Ok(())
        }
        async fn listen(&self, _out: mpsc::Sender<Decision>) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct Failing;
    #[async_trait]
    impl Adapter for Failing {
        fn name(&self) -> &'static str {
            "failing"
        }
        async fn send(&self, _req: &ApprovalRequest) -> anyhow::Result<()> {
            anyhow::bail!("offline")
        }
        async fn listen(&self, _out: mpsc::Sender<Decision>) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn setup(timeout_ms: u64) -> (Arc<Approvals>, Arc<Capture>) {
        let cap = Arc::new(Capture::default());
        (
            Approvals::new(vec![cap.clone()], Duration::from_millis(timeout_ms)),
            cap,
        )
    }

    async fn sent(cap: &Capture) -> ApprovalRequest {
        for _ in 0..100 {
            if let Some(r) = cap.0.lock().unwrap().first().cloned() {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("nothing sent");
    }

    fn answer(req: &ApprovalRequest, approve: bool) -> Decision {
        let token = if approve {
            req.approve_token.clone()
        } else {
            req.deny_token.clone()
        };
        Decision {
            id: req.id.clone(),
            approve,
            token,
            by: "test".into(),
        }
    }

    #[tokio::test]
    async fn approve_with_valid_token() {
        let (ap, cap) = setup(5_000);
        let a = ap.clone();
        let wait = tokio::spawn(async move { a.request("agent", "x__y", "s", "{}", "d1").await });
        let req = sent(&cap).await;
        assert_eq!(ap.decide(&answer(&req, true)), Ok(()));
        assert_eq!(wait.await.unwrap(), Outcome::Approved { by: "test".into() });
    }

    #[tokio::test]
    async fn timeout_is_deny() {
        let (ap, _cap) = setup(50);
        let out = ap.request("agent", "x__y", "s", "{}", "d1").await;
        assert_eq!(out, Outcome::TimedOut);
        assert!(!out.approved());
        assert!(ap.pending().is_empty());
    }

    #[tokio::test]
    async fn no_channel_is_deny() {
        let ap = Approvals::new(vec![], Duration::from_secs(5));
        assert_eq!(
            ap.request("a", "t", "s", "{}", "d1").await,
            Outcome::NoChannel
        );
        let ap = Approvals::new(vec![Arc::new(Failing)], Duration::from_secs(5));
        assert_eq!(
            ap.request("a", "t", "s", "{}", "d1").await,
            Outcome::NoChannel
        );
    }

    #[tokio::test]
    async fn hmac_rejects_forged_flipped_and_replayed_answers() {
        let (ap, cap) = setup(5_000);
        let a = ap.clone();
        let wait = tokio::spawn(async move { a.request("agent", "x__y", "s", "{}", "d1").await });
        let req = sent(&cap).await;

        // Made-up token.
        let forged = Decision {
            token: "00".repeat(32),
            ..answer(&req, true)
        };
        assert_eq!(ap.decide(&forged), Err(Rejected::BadToken));
        // Not hex / wrong length.
        assert_eq!(
            ap.decide(&Decision {
                token: "zz".repeat(32),
                ..answer(&req, true)
            }),
            Err(Rejected::BadToken)
        );
        assert_eq!(
            ap.decide(&Decision {
                token: "ab".into(),
                ..answer(&req, true)
            }),
            Err(Rejected::BadToken)
        );
        // The deny token can't be turned into an approval.
        let flipped = Decision {
            approve: true,
            ..answer(&req, false)
        };
        assert_eq!(ap.decide(&flipped), Err(Rejected::BadToken));
        // A token from another daemon run (different key) fails.
        let other = Approvals::new(vec![], Duration::from_secs(1));
        let foreign = Decision {
            token: other.test_token(&req.id, &req.digest, true),
            ..answer(&req, true)
        };
        assert_eq!(ap.decide(&foreign), Err(Rejected::BadToken));
        // A token for the same id but a different call (digest) fails.
        let rebound = Decision {
            token: ap.test_token(&req.id, "another-call", true),
            ..answer(&req, true)
        };
        assert_eq!(ap.decide(&rebound), Err(Rejected::BadToken));
        // Still pending after all that.
        assert_eq!(ap.pending().len(), 1);

        assert_eq!(ap.decide(&answer(&req, false)), Ok(()));
        assert_eq!(wait.await.unwrap(), Outcome::Denied { by: "test".into() });
        // Second tap does nothing.
        assert_eq!(
            ap.decide(&answer(&req, true)),
            Err(Rejected::UnknownOrDecided)
        );
    }

    #[tokio::test]
    async fn freeze_denies_pending() {
        let (ap, cap) = setup(5_000);
        let a = ap.clone();
        let wait = tokio::spawn(async move { a.request("agent", "x__y", "s", "{}", "d1").await });
        let req = sent(&cap).await;
        assert_eq!(ap.freeze(Some("someone-else")), 0);
        assert_eq!(ap.freeze(Some("agent")), 1);
        assert_eq!(wait.await.unwrap(), Outcome::Frozen);
        // A late approval for a frozen request does nothing.
        assert_eq!(
            ap.decide(&answer(&req, true)),
            Err(Rejected::UnknownOrDecided)
        );
    }

    #[tokio::test]
    async fn ids_are_single_use_across_restarts() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let cap = Arc::new(Capture::default());
        let ap = Approvals::with_store(
            vec![cap.clone()],
            Duration::from_secs(5),
            Some(store.clone()),
        );
        let a = ap.clone();
        let wait = tokio::spawn(async move { a.request("agent", "x__y", "s", "{}", "d1").await });
        let req = sent(&cap).await;
        assert_eq!(req.digest, "d1");

        // The daemon restarts while the question is open: the id is closed as expired...
        let restarted = Approvals::with_store(vec![], Duration::from_secs(5), Some(store.clone()));
        assert!(restarted.pending().is_empty());
        // ...so even a correctly signed answer to it is refused.
        assert_eq!(
            ap.decide(&answer(&req, true)),
            Err(Rejected::UnknownOrDecided)
        );
        ap.freeze(None);
        assert_eq!(wait.await.unwrap(), Outcome::Frozen);
    }

    #[test]
    fn digest_binds_tool_and_arguments() {
        let a = serde_json::json!({"to": "x@example.com", "n": 1});
        let b = serde_json::json!({"n": 1, "to": "x@example.com"});
        let d = digest("mail__send", a.as_object());
        assert_eq!(d.len(), 64);
        assert_eq!(
            d,
            digest("mail__send", b.as_object()),
            "key order doesn't matter"
        );
        assert_ne!(d, digest("mail__draft", a.as_object()));
        let c = serde_json::json!({"to": "y@example.com", "n": 1});
        assert_ne!(d, digest("mail__send", c.as_object()));
        assert_eq!(
            digest("t", None),
            digest("t", serde_json::json!({}).as_object())
        );
    }
}
