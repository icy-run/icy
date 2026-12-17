//! Freeze and thaw.
//!
//! A freeze is a flag in SQLite, checked at the start of every call, so it applies to the next
//! call. The daemon also denies the frozen agents' pending approvals. A hard freeze additionally
//! stops the upstream connections, which ends local tool processes and everything they spawned.
//! Stopped upstreams restart on the next allowed call after a thaw.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::{approvals::Approvals, mcp::upstream::Upstreams, store::Store};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Target {
    All,
    Agent(String),
}

impl Target {
    pub fn agent(&self) -> Option<&str> {
        match self {
            Target::All => None,
            Target::Agent(a) => Some(a),
        }
    }
}

/// Record a freeze or thaw in the database.
pub fn set(store: &Store, target: &Target, frozen: bool) -> Result<()> {
    match (target, frozen) {
        (Target::All, true) => store.set_global_frozen(true),
        (Target::All, false) => store.thaw_all(),
        (Target::Agent(a), f) => {
            if !store.set_agent_frozen(a, f)? {
                bail!("no agent named {a}");
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FreezeReport {
    pub denied_pending: usize,
    pub stopped_upstreams: usize,
}

/// The daemon's part of a freeze: deny pending approvals and, if hard, stop upstreams.
pub async fn apply(
    approvals: &Approvals,
    upstreams: &Upstreams,
    target: &Target,
    hard: bool,
) -> FreezeReport {
    let denied_pending = approvals.freeze(target.agent());
    let stopped_upstreams = if hard { upstreams.stop_all().await } else { 0 };
    FreezeReport {
        denied_pending,
        stopped_upstreams,
    }
}
