//! SMS through your own Bird (bird.com) account.
//!
//! icy texts the question to your approvers with a six-digit code, and they reply `YES <code>` or
//! `NO <code>`. While a question is open the daemon polls Bird's message list for replies, so
//! nothing listens for Bird: no webhook and no open port.
//!
//! A text cannot carry the daemon's HMAC, so the tokens stay here and the code stands in for them.
//! A reply counts only if it comes from an approver's number, is addressed to your number and
//! quotes an open code. Sender numbers can be forged; the code, which only the approvers were
//! sent, is what a forger would not have. Carriers and Bird can read the messages.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::{Adapter, ApprovalRequest, Decision};
use crate::{config::SmsConfig, keys};

const POLL: Duration = Duration::from_secs(3);
/// Keeps a question to a few SMS segments.
const MAX_PREVIEW: usize = 160;

struct Open {
    id: String,
    approve_token: String,
    deny_token: String,
    expires_at: SystemTime,
}

pub struct Sms {
    key: String,
    from: String,
    to: Vec<String>,
    api: String,
    poll: Duration,
    client: reqwest::Client,
    /// Reply code to the request it answers.
    open: Mutex<HashMap<String, Open>>,
}

/// Bird's regional API host, which the key's prefix names.
fn api_for(key: &str) -> Result<&'static str> {
    if key.starts_with("bk_us1_") {
        Ok("https://us1.platform.bird.com")
    } else if key.starts_with("bk_eu1_") {
        Ok("https://eu1.platform.bird.com")
    } else {
        bail!("sms: the Bird API key must start with bk_us1_ or bk_eu1_")
    }
}

/// `YES 123456` or `NO 123456`, in any case. A reply without a code answers nothing.
fn parse_reply(text: &str) -> Option<(bool, &str)> {
    let mut words = text.split_whitespace();
    let (verb, code) = (words.next()?, words.next()?);
    if words.next().is_some() {
        return None;
    }
    if verb.eq_ignore_ascii_case("yes") {
        Some((true, code))
    } else if verb.eq_ignore_ascii_case("no") {
        Some((false, code))
    } else {
        None
    }
}

impl Sms {
    pub fn from_config(c: &SmsConfig) -> Result<Self> {
        let key = std::env::var(&c.api_key_env).with_context(|| {
            format!(
                "sms: set the {} environment variable to your Bird API key",
                c.api_key_env
            )
        })?;
        let key = key.trim();
        Self::new(key, &c.from, &c.to, api_for(key)?, POLL)
    }

    fn new(key: &str, from: &str, to: &[String], api: &str, poll: Duration) -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            key: key.into(),
            from: from.into(),
            to: to.to_vec(),
            api: api.into(),
            poll,
            client,
            open: Mutex::new(HashMap::new()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Open>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve an unused six-digit code for a request.
    fn open_code(&self, req: &ApprovalRequest) -> String {
        let mut open = self.lock();
        loop {
            let bytes = keys::random_bytes();
            let n = u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes"));
            let code = format!("{:06}", n % 1_000_000);
            if !open.contains_key(&code) {
                open.insert(
                    code.clone(),
                    Open {
                        id: req.id.clone(),
                        approve_token: req.approve_token.clone(),
                        deny_token: req.deny_token.clone(),
                        expires_at: req.expires_at,
                    },
                );
                return code;
            }
        }
    }

    fn text(req: &ApprovalRequest, code: &str) -> String {
        let preview: String = req.args_preview.chars().take(MAX_PREVIEW).collect();
        let seconds = req
            .expires_at
            .duration_since(SystemTime::now())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!(
            "icy: {} wants to run {}\n{preview}\nReply YES {code} or NO {code} within {seconds}s.",
            req.agent, req.tool
        )
    }

    fn authorized(&self, request: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder> {
        let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.key))
            .context("sms: the Bird API key has characters that cannot be sent")?;
        auth.set_sensitive(true);
        Ok(request.header(reqwest::header::AUTHORIZATION, auth))
    }

    /// Send, and turn an error status into Bird's own explanation (wallet, country not enabled).
    async fn call(&self, request: reqwest::RequestBuilder) -> Result<String> {
        let response = self.authorized(request)?.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!(
                "Bird answered {status}: {}",
                body.chars().take(300).collect::<String>()
            );
        }
        Ok(body)
    }

    /// Turn a page of Bird's inbound messages (newest first) into answers.
    fn answers(&self, page: &Value) -> Vec<Decision> {
        let mut out = Vec::new();
        let mut open = self.lock();
        // Oldest first, so the first reply to a question is the one that counts.
        for message in page["data"].as_array().into_iter().flatten().rev() {
            let (Some(from), Some(to), Some(text)) = (
                message["from"].as_str(),
                message["to"].as_str(),
                message["text"].as_str(),
            ) else {
                continue;
            };
            if message["direction"] != "inbound"
                || to != self.from
                || !self.to.iter().any(|n| n == from)
            {
                continue;
            }
            let Some((approve, code)) = parse_reply(text) else {
                continue;
            };
            if let Some(request) = open.remove(code) {
                // The audit log keeps only the end of the number.
                let tail = &from[from.len().saturating_sub(4)..];
                out.push(Decision {
                    id: request.id,
                    approve,
                    token: if approve {
                        request.approve_token
                    } else {
                        request.deny_token
                    },
                    by: format!("sms:*{tail}"),
                });
            }
        }
        out
    }

    async fn poll_once(&self) -> Result<Vec<Decision>> {
        let url = format!("{}/v1/sms/messages?direction=inbound&limit=50", self.api);
        let body = self.call(self.client.get(url)).await?;
        Ok(self
            .answers(&serde_json::from_str(&body).context("Bird sent something that is not JSON")?))
    }
}

#[async_trait]
impl Adapter for Sms {
    fn name(&self) -> &'static str {
        "sms"
    }

    async fn send(&self, req: &ApprovalRequest) -> Result<()> {
        let code = self.open_code(req);
        let text = Self::text(req, &code);
        let mut delivered = 0;
        let mut last_error = None;
        for (n, to) in self.to.iter().enumerate() {
            let body =
                json!({"from": self.from, "to": to, "text": text, "category": "transactional"});
            let request = self
                .client
                .post(format!("{}/v1/sms/messages", self.api))
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", format!("icy-{}-{n}", req.id))
                .body(body.to_string());
            match self.call(request).await {
                Ok(_) => delivered += 1,
                Err(e) => last_error = Some(e),
            }
        }
        match last_error {
            Some(e) if delivered == 0 => {
                self.lock().remove(&code);
                Err(e)
            }
            Some(e) => {
                tracing::warn!("sms: one approver was not texted: {e}");
                Ok(())
            }
            None => Ok(()),
        }
    }

    async fn listen(&self, out: mpsc::Sender<Decision>) -> Result<()> {
        let mut wait = self.poll;
        loop {
            tokio::select! {
                () = out.closed() => return Ok(()),
                () = tokio::time::sleep(wait) => {}
            }
            {
                let now = SystemTime::now();
                let mut open = self.lock();
                open.retain(|_, request| request.expires_at > now);
                // Nothing to answer, so don't call Bird at all.
                if open.is_empty() {
                    continue;
                }
            }
            match self.poll_once().await {
                Ok(decisions) => {
                    wait = self.poll;
                    for decision in decisions {
                        if out.send(decision).await.is_err() {
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    wait = (wait * 2).min(Duration::from_secs(30));
                    tracing::warn!(
                        "sms: couldn't read replies ({e}); retrying in {}s",
                        wait.as_secs()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Router, body::Bytes, extract::State, http::Method, http::Uri};
    use tokio::net::TcpListener;

    use super::*;

    const OURS: &str = "+15550000001";
    const OWNER: &str = "+15550000002";

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            id: "abc123".into(),
            agent: "claude-code".into(),
            tool: "email__send".into(),
            summary: "claude-code wants to run email__send".into(),
            args_preview: "x".repeat(1000),
            expires_at: SystemTime::now() + Duration::from_secs(120),
            digest: "d".repeat(64),
            approve_token: "AT".into(),
            deny_token: "DT".into(),
        }
    }

    fn adapter(api: &str) -> Sms {
        Sms::new(
            "bk_us1_test",
            OURS,
            &[OWNER.to_string()],
            api,
            Duration::from_millis(10),
        )
        .unwrap()
    }

    fn inbound(from: &str, to: &str, text: &str) -> Value {
        json!({"direction": "inbound", "from": from, "to": to, "text": text})
    }

    #[test]
    fn region_comes_from_the_key() {
        assert_eq!(
            api_for("bk_us1_x").unwrap(),
            "https://us1.platform.bird.com"
        );
        assert_eq!(
            api_for("bk_eu1_x").unwrap(),
            "https://eu1.platform.bird.com"
        );
        assert!(api_for("AccessKey123").is_err());
    }

    #[test]
    fn replies_need_a_verb_and_a_code() {
        assert_eq!(parse_reply("yes 123456"), Some((true, "123456")));
        assert_eq!(parse_reply("  NO 123456 "), Some((false, "123456")));
        assert_eq!(parse_reply("YES"), None);
        assert_eq!(parse_reply("YES 123456 please"), None);
        assert_eq!(parse_reply("ok 123456"), None);
    }

    #[test]
    fn question_is_short_and_carries_no_token() {
        let text = Sms::text(&req(), "123456");
        assert!(text.contains("Reply YES 123456 or NO 123456"));
        assert!(!text.contains("AT") && !text.contains("DT"));
        assert!(text.len() < 320);
    }

    #[test]
    fn only_the_approver_with_the_code_decides_and_only_once() {
        let sms = adapter("http://127.0.0.1:1");
        let code = sms.open_code(&req());
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let yes = format!("YES {code}");
        let ignored = json!({"data": [
            inbound("+15559999999", OURS, &yes),
            inbound(OWNER, "+15558888888", &yes),
            inbound(OWNER, OURS, &format!("YES {wrong}")),
            {"direction": "outbound", "from": OWNER, "to": OURS, "text": yes},
        ]});
        assert!(sms.answers(&ignored).is_empty());

        // Newest first: the earlier NO wins over the later YES.
        let page = json!({"data": [inbound(OWNER, OURS, &yes), inbound(OWNER, OURS, &format!("NO {code}"))]});
        let decisions = sms.answers(&page);
        assert_eq!(
            decisions,
            [Decision {
                id: "abc123".into(),
                approve: false,
                token: "DT".into(),
                by: "sms:*0002".into()
            }]
        );
        assert!(sms.answers(&page).is_empty());
    }

    type Seen = Arc<Mutex<Vec<(Method, String, String)>>>;

    /// A stand-in for Bird: accepts a send, then lists a YES reply quoting the code it was sent.
    async fn fake_bird() -> (String, Seen) {
        let seen: Seen = Arc::default();
        let handle = |State(seen): State<Seen>, method: Method, uri: Uri, body: Bytes| async move {
            let body = String::from_utf8_lossy(&body).into_owned();
            let mut seen = seen.lock().unwrap();
            seen.push((method.clone(), uri.to_string(), body));
            if method == Method::POST {
                return "{}".to_string();
            }
            let sent: Value = serde_json::from_str(&seen[0].2).unwrap();
            let code =
                sent["text"].as_str().unwrap().split("YES ").nth(1).unwrap()[..6].to_string();
            json!({"data": [inbound(OWNER, OURS, &format!("Yes {code}"))]}).to_string()
        };
        let app = Router::new().fallback(handle).with_state(seen.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, seen)
    }

    #[tokio::test]
    async fn texts_the_question_then_polls_for_the_reply() {
        let (api, seen) = fake_bird().await;
        let sms = Arc::new(adapter(&api));
        let (tx, mut rx) = mpsc::channel(4);
        let listening = tokio::spawn({
            let sms = sms.clone();
            async move { sms.listen(tx).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            seen.lock().unwrap().is_empty(),
            "no open question, no polling"
        );

        sms.send(&req()).await.unwrap();
        let decision = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(decision.approve);
        assert_eq!(decision.token, "AT");
        let seen = seen.lock().unwrap().clone();
        let sent: Value = serde_json::from_str(&seen[0].2).unwrap();
        assert_eq!(
            (sent["from"].as_str(), sent["to"].as_str()),
            (Some(OURS), Some(OWNER))
        );
        assert_eq!(sent["category"], "transactional");
        assert_eq!(seen[1].1, "/v1/sms/messages?direction=inbound&limit=50");
        listening.abort();
    }

    #[tokio::test]
    async fn an_undeliverable_question_is_an_error() {
        let sms = adapter("http://127.0.0.1:1");
        assert!(sms.send(&req()).await.is_err());
        assert!(sms.lock().is_empty());
    }

    /// Reaches Bird with a made-up key: checks the host and that the key is what gets refused.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn real_bird_refuses_a_made_up_key() {
        let sms = adapter("https://us1.platform.bird.com");
        let error = sms.poll_once().await.unwrap_err().to_string();
        assert!(error.contains("401"), "{error}");
    }
}
