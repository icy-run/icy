//! Approval adapters: the channels that carry a question to the owner's phone and bring the
//! answer back. Every adapter is outbound-only, so none of them needs a public URL.
//!
//! An adapter never decides anything itself. It forwards the token from the button the owner
//! pressed, and the core checks that token (an HMAC it created) before acting on it.

pub mod discord;
pub mod sms;

use std::{sync::Arc, time::SystemTime};

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::config::Config;

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    /// Single-use, unguessable.
    pub id: String,
    pub agent: String,
    pub tool: String,
    /// The exact action in plain words.
    pub summary: String,
    /// Redacted, truncated.
    pub args_preview: String,
    pub expires_at: SystemTime,
    /// SHA-256 of the exact call (tool and canonical arguments) this request is about. The
    /// answer tokens are bound to it.
    pub digest: String,
    /// Proof for an "approve" answer. Only the owner's device should ever see it.
    pub approve_token: String,
    /// Proof for a "deny" answer.
    pub deny_token: String,
}

/// An answer as it arrived from a channel. Not trusted until the core verifies `token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub id: String,
    pub approve: bool,
    pub token: String,
    /// Which channel or approver answered, for the audit log.
    pub by: String,
}

#[async_trait]
pub trait Adapter: Send + Sync {
    fn name(&self) -> &'static str;
    /// Deliver the question, with Approve and Deny buttons.
    async fn send(&self, req: &ApprovalRequest) -> Result<()>;
    /// Run until the task is dropped, pushing answers into `out`.
    async fn listen(&self, out: mpsc::Sender<Decision>) -> Result<()>;
}

/// Build the adapters named in `[approvals] adapters`.
pub fn from_config(cfg: &Config) -> Result<Vec<Arc<dyn Adapter>>> {
    let mut out: Vec<Arc<dyn Adapter>> = Vec::new();
    for name in &cfg.approvals.adapters {
        match name.as_str() {
            "discord" => {
                let c = cfg.adapters.discord.as_ref().expect("validated by Config");
                out.push(Arc::new(discord::Discord::from_config(c)?));
            }
            "sms" => {
                let c = cfg.adapters.sms.as_ref().expect("validated by Config");
                out.push(Arc::new(sms::Sms::from_config(c)?));
            }
            other => anyhow::bail!("unknown adapter {other}"),
        }
    }
    Ok(out)
}
