//! Discord: your own bot posts the question to a channel with Approve and Deny buttons.
//!
//! Button taps arrive over the Discord gateway, a websocket the daemon opens outward, so nothing
//! listens for Discord. Each button's `custom_id` is `"a|d:<request id>:<token>"`, where the token
//! is the daemon's HMAC. Only the user IDs in `approver_ids` may answer; anyone else in the
//! channel gets a private "not allowed" reply and changes nothing.
//!
//! Questions (with redacted argument previews) are stored by Discord and readable by everyone who
//! can see the channel, so use a private one.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{sync::mpsc, time::Instant};
use tokio_tungstenite::tungstenite::{Message, protocol::frame::coding::CloseCode};

use super::{Adapter, ApprovalRequest, Decision};
use crate::config::DiscordConfig;

const API: &str = "https://discord.com/api/v10";
const GATEWAY: &str = "wss://gateway.discord.gg/?v=10&encoding=json";
const USER_AGENT: &str = concat!(
    "DiscordBot (https://icy.run, ",
    env!("CARGO_PKG_VERSION"),
    ")"
);
/// Discord rejects messages over 2000 characters.
const MAX_PART: usize = 700;

pub struct Discord {
    token: String,
    channel_id: String,
    approver_ids: Vec<String>,
    api: String,
    gateway: String,
    client: reqwest::Client,
}

/// A problem that reconnecting cannot fix, such as a wrong bot token.
#[derive(Debug)]
struct Fatal(u16);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Discord refused the gateway connection (close code {}); check the bot token",
            self.0
        )
    }
}

impl std::error::Error for Fatal {}

/// A button tap: who pressed what, and how to reply to Discord about it.
struct Tap {
    interaction_id: String,
    interaction_token: String,
    user_id: String,
    decision: Option<Decision>,
}

impl Discord {
    pub fn from_config(c: &DiscordConfig) -> Result<Self> {
        let token = std::env::var(&c.token_env).with_context(|| {
            format!(
                "discord: set the {} environment variable to your bot token",
                c.token_env
            )
        })?;
        Self::new(token.trim(), &c.channel_id, &c.approver_ids, API, GATEWAY)
    }

    fn new(
        token: &str,
        channel_id: &str,
        approver_ids: &[String],
        api: &str,
        gateway: &str,
    ) -> Result<Self> {
        if token.is_empty() {
            bail!("discord: the bot token is empty");
        }
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .user_agent(USER_AGENT)
            .build()?;
        Ok(Self {
            token: token.into(),
            channel_id: channel_id.into(),
            approver_ids: approver_ids.to_vec(),
            api: api.into(),
            gateway: gateway.into(),
            client,
        })
    }

    /// The message icy posts for a request.
    fn message(&self, req: &ApprovalRequest) -> Value {
        // Agent-supplied text goes in a code block it cannot break out of.
        let clip = |s: &str| {
            s.replace('`', "'")
                .chars()
                .take(MAX_PART)
                .collect::<String>()
        };
        let mentions: Vec<String> = self
            .approver_ids
            .iter()
            .map(|id| format!("<@{id}>"))
            .collect();
        let expires = req
            .expires_at
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let button = |label: &str, style: u8, verb: &str, token: &str| json!({"type": 2, "style": style, "label": label, "custom_id": format!("{verb}:{}:{token}", req.id)});
        json!({
            "content": format!(
                "{} **{}** wants to run `{}`\n```\n{}\n{}\n```\nDenied <t:{expires}:R> if nobody answers.",
                mentions.join(" "), clip(&req.agent), clip(&req.tool), clip(&req.summary), clip(&req.args_preview),
            ),
            // Only the approvers are pinged, whatever the arguments contain.
            "allowed_mentions": {"parse": [], "users": self.approver_ids},
            "components": [{"type": 1, "components": [
                button("Approve", 3, "a", &req.approve_token),
                button("Deny", 4, "d", &req.deny_token),
            ]}],
        })
    }

    /// Read an `INTERACTION_CREATE` payload. `None` if it is not a button on one of our messages.
    fn tap(&self, d: &Value) -> Option<Tap> {
        if d["type"].as_u64() != Some(3) || d["channel_id"].as_str() != Some(&self.channel_id) {
            return None;
        }
        let mut parts = d["data"]["custom_id"].as_str()?.split(':');
        let (verb, id, token) = (parts.next()?, parts.next()?, parts.next()?);
        let approve = match verb {
            "a" => true,
            "d" => false,
            _ => return None,
        };
        if parts.next().is_some() {
            return None;
        }
        // In a server the user is under `member`; in a direct message, at the top.
        let user_id = d["member"]["user"]["id"]
            .as_str()
            .or_else(|| d["user"]["id"].as_str())?
            .to_string();
        let decision = self.approver_ids.contains(&user_id).then(|| Decision {
            id: id.into(),
            approve,
            token: token.into(),
            by: format!("discord:{user_id}"),
        });
        Some(Tap {
            interaction_id: d["id"].as_str()?.into(),
            interaction_token: d["token"].as_str()?.into(),
            user_id,
            decision,
        })
    }

    /// Discord shows "interaction failed" unless a tap is answered within three seconds.
    fn acknowledge(&self, tap: &Tap, original: &str) {
        let body = match &tap.decision {
            // Replace the buttons so the channel shows who answered.
            Some(d) => json!({"type": 7, "data": {
                "content": format!(
                    "{original}\n**{}** tapped by <@{}>. A request that had already ended stays ended.",
                    if d.approve { "Approve" } else { "Deny" }, tap.user_id,
                ),
                "allowed_mentions": {"parse": []},
                "components": [],
            }}),
            None => {
                json!({"type": 4, "data": {"content": "You are not allowed to answer this.", "flags": 64}})
            }
        };
        let url = format!(
            "{}/interactions/{}/{}/callback",
            self.api, tap.interaction_id, tap.interaction_token
        );
        let request = self
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .body(body.to_string());
        tokio::spawn(async move {
            if let Err(e) = request.send().await.and_then(|r| r.error_for_status()) {
                // The URL carries the interaction token, so leave it out of the log.
                tracing::warn!(
                    "discord: couldn't acknowledge a button tap: {}",
                    e.without_url()
                );
            }
        });
    }

    /// One gateway connection, from Hello until it drops.
    async fn session(&self, out: &mpsc::Sender<Decision>, ready: &mut bool) -> Result<()> {
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async(&self.gateway),
        )
        .await
        .context("timed out connecting")??;
        let mut every = Duration::from_secs(45);
        let mut next_beat = Instant::now() + Duration::from_secs(15); // until Hello says otherwise
        let mut hello = false;
        let mut acked = true;
        let mut seq = Value::Null;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(next_beat) => {
                    if !hello {
                        bail!("no hello from the gateway");
                    }
                    if !acked {
                        bail!("heartbeat not acknowledged");
                    }
                    acked = false;
                    ws.send(Message::text(json!({"op": 1, "d": seq}).to_string())).await?;
                    next_beat = Instant::now() + every;
                }
                () = out.closed() => return Ok(()),
                msg = ws.next() => {
                    let text = match msg {
                        None => bail!("connection closed"),
                        Some(Err(e)) => return Err(e.into()),
                        Some(Ok(Message::Text(t))) => t,
                        Some(Ok(Message::Close(frame))) => {
                            let code = frame.map(|f| u16::from(f.code)).unwrap_or(u16::from(CloseCode::Normal));
                            // Authentication failed, or an invalid shard, version or intent.
                            if matches!(code, 4004 | 4010..=4014) {
                                return Err(Fatal(code).into());
                            }
                            bail!("closed by Discord (code {code})");
                        }
                        Some(Ok(_)) => continue,
                    };
                    let v: Value = serde_json::from_str(text.as_str())?;
                    if !v["s"].is_null() {
                        seq = v["s"].clone();
                    }
                    match v["op"].as_u64() {
                        Some(10) => {
                            hello = true;
                            every = Duration::from_millis(v["d"]["heartbeat_interval"].as_u64().context("hello without an interval")?);
                            next_beat = Instant::now() + every / 2;
                            // Button taps need no intents: icy never reads messages.
                            ws.send(Message::text(json!({"op": 2, "d": {
                                "token": self.token,
                                "intents": 0,
                                "properties": {"os": std::env::consts::OS, "browser": "icy", "device": "icy"},
                            }}).to_string())).await?;
                        }
                        Some(11) => acked = true,
                        Some(1) => ws.send(Message::text(json!({"op": 1, "d": seq}).to_string())).await?,
                        Some(7) => bail!("Discord asked for a reconnect"),
                        Some(9) => bail!("invalid session"),
                        Some(0) if v["t"] == "READY" => {
                            *ready = true;
                            tracing::info!("discord: listening for answers");
                        }
                        Some(0) if v["t"] == "INTERACTION_CREATE" => {
                            if let Some(tap) = self.tap(&v["d"]) {
                                self.acknowledge(&tap, v["d"]["message"]["content"].as_str().unwrap_or(""));
                                match tap.decision {
                                    Some(d) => {
                                        if out.send(d).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    None => tracing::warn!("discord: ignored a tap from a user who is not an approver"),
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[async_trait]
impl Adapter for Discord {
    fn name(&self) -> &'static str {
        "discord"
    }

    async fn send(&self, req: &ApprovalRequest) -> Result<()> {
        let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bot {}", self.token))
            .context("discord: the bot token has characters that cannot be sent")?;
        auth.set_sensitive(true);
        self.client
            .post(format!(
                "{}/channels/{}/messages",
                self.api, self.channel_id
            ))
            .header(reqwest::header::AUTHORIZATION, auth)
            .header("Content-Type", "application/json")
            .body(self.message(req).to_string())
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    async fn listen(&self, out: mpsc::Sender<Decision>) -> Result<()> {
        // Discord limits how often a bot may sign in, so back off slowly after failures.
        let mut backoff = 1;
        loop {
            let mut ready = false;
            let result = self.session(&out, &mut ready).await;
            if out.is_closed() {
                return Ok(());
            }
            if ready {
                backoff = 1;
            }
            if let Err(e) = result {
                if e.is::<Fatal>() {
                    return Err(e);
                }
                tracing::warn!(
                    "discord: connection lost ({e}); retrying in {}s",
                    backoff.max(5)
                );
            }
            tokio::time::sleep(Duration::from_secs(backoff.max(5))).await;
            backoff = (backoff * 2).min(300);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{Router, body::Bytes, extract::State, http::Uri};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;

    use super::*;

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            id: "0".repeat(32),
            agent: "claude-code".into(),
            tool: "email__send".into(),
            summary: "claude-code wants to run email__send".into(),
            args_preview: "{\"body\":\"``` @everyone\"}".into(),
            expires_at: std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
            digest: "d".repeat(64),
            approve_token: "a".repeat(64),
            deny_token: "d".repeat(64),
        }
    }

    fn adapter(api: &str, gateway: &str) -> Discord {
        Discord::new("bot-token", "100", &["42".to_string()], api, gateway).unwrap()
    }

    fn interaction(user: &str, custom_id: &str) -> Value {
        json!({
            "type": 3, "id": "7", "token": "itok", "channel_id": "100",
            "member": {"user": {"id": user}},
            "data": {"custom_id": custom_id},
            "message": {"content": "question"},
        })
    }

    #[test]
    fn message_has_signed_buttons_and_pings_only_approvers() {
        let m = adapter(API, GATEWAY).message(&req());
        let buttons = &m["components"][0]["components"];
        let approve = buttons[0]["custom_id"].as_str().unwrap();
        assert_eq!(approve, format!("a:{}:{}", "0".repeat(32), "a".repeat(64)));
        assert!(approve.len() <= 100, "Discord's custom_id limit");
        assert_eq!(
            buttons[1]["custom_id"],
            format!("d:{}:{}", "0".repeat(32), "d".repeat(64))
        );
        assert_eq!(m["allowed_mentions"], json!({"parse": [], "users": ["42"]}));
        // Only the two fences icy wrote.
        assert_eq!(m["content"].as_str().unwrap().matches("```").count(), 2);
    }

    #[test]
    fn long_arguments_stay_under_the_message_limit() {
        let long = ApprovalRequest {
            summary: "s".repeat(5000),
            args_preview: "x".repeat(5000),
            ..req()
        };
        assert!(
            adapter(API, GATEWAY).message(&long)["content"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                < 2000
        );
    }

    #[test]
    fn only_approvers_decide() {
        let d = adapter(API, GATEWAY);
        let ok = d
            .tap(&interaction("42", "d:abc:tok"))
            .unwrap()
            .decision
            .unwrap();
        assert_eq!(
            ok,
            Decision {
                id: "abc".into(),
                approve: false,
                token: "tok".into(),
                by: "discord:42".into()
            }
        );
        assert!(
            d.tap(&interaction("43", "a:abc:tok"))
                .unwrap()
                .decision
                .is_none()
        );
        assert!(d.tap(&interaction("42", "x:abc:tok")).is_none());
        assert!(d.tap(&interaction("42", "a:abc:tok:more")).is_none());
        let mut elsewhere = interaction("42", "a:abc:tok");
        elsewhere["channel_id"] = json!("999");
        assert!(d.tap(&elsewhere).is_none());
    }

    type Seen = Arc<Mutex<Vec<(String, Value)>>>;

    /// A stand-in for Discord's REST API that records every request.
    async fn fake_api() -> (String, Seen) {
        let seen: Seen = Arc::default();
        let record = |State(seen): State<Seen>, uri: Uri, body: Bytes| async move {
            seen.lock().unwrap().push((
                uri.path().to_string(),
                serde_json::from_slice(&body).unwrap(),
            ));
            "{}"
        };
        let app = Router::new().fallback(record).with_state(seen.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, seen)
    }

    async fn wait_for(seen: &Seen, count: usize) {
        for _ in 0..200 {
            if seen.lock().unwrap().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the fake API saw fewer than {count} requests");
    }

    #[tokio::test]
    async fn sends_the_question_then_reads_taps_from_the_gateway() {
        let (api, seen) = fake_api().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = format!("ws://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            ws.send(Message::text(
                json!({"op": 10, "d": {"heartbeat_interval": 60000}}).to_string(),
            ))
            .await
            .unwrap();
            let identify: Value =
                serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(identify["op"], 2);
            assert_eq!(identify["d"]["token"], "bot-token");
            for user in ["43", "42"] {
                let event = json!({"op": 0, "s": 1, "t": "INTERACTION_CREATE", "d": interaction(user, "a:abc:tok")});
                ws.send(Message::text(event.to_string())).await.unwrap();
            }
            while ws.next().await.is_some() {}
        });

        let d = Arc::new(adapter(&api, &gateway));
        d.send(&req()).await.unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let listening = tokio::spawn({
            let d = d.clone();
            async move { d.listen(tx).await }
        });
        let decision = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        // The stranger's tap came first and produced nothing.
        assert_eq!(decision.by, "discord:42");
        wait_for(&seen, 3).await;
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].0, "/channels/100/messages");
        let replies: Vec<u64> = seen[1..]
            .iter()
            .map(|(_, body)| body["type"].as_u64().unwrap())
            .collect();
        assert!(replies.contains(&4) && replies.contains(&7), "{replies:?}");
        listening.abort();
    }

    #[tokio::test]
    async fn a_rejected_token_stops_the_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = format!("ws://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            ws.close(Some(CloseFrame {
                code: CloseCode::from(4004),
                reason: "".into(),
            }))
            .await
            .unwrap();
            while ws.next().await.is_some() {}
        });
        let (tx, _rx) = mpsc::channel(1);
        let result =
            tokio::time::timeout(Duration::from_secs(5), adapter(API, &gateway).listen(tx))
                .await
                .unwrap();
        assert!(result.unwrap_err().to_string().contains("4004"));
    }

    /// Reaches the real gateway with a made-up token: checks TLS and the handshake.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn real_gateway_refuses_a_made_up_token() {
        let (tx, _rx) = mpsc::channel(1);
        let result =
            tokio::time::timeout(Duration::from_secs(30), adapter(API, GATEWAY).listen(tx))
                .await
                .unwrap();
        assert!(result.unwrap_err().to_string().contains("4004"));
    }
}
