//! Audit head anchoring: publishing the audit chain's current head (`<id> <hash>`) where the
//! agent cannot rewrite it, so a rewritten or truncated log no longer verifies.
//!
//! Targets (both optional, set under `[audit]`):
//! - `anchor_file`: a file outside the agent's reach (one `<id> <hash>` line appended per anchor);
//! - `anchor_url`: an `https://` endpoint; icy `POST`s `{"id", "hash", "ts"}` and, when
//!   `anchor_secret_env` names an environment variable, signs the body with HMAC-SHA256
//!   (`X-Icy-Signature: sha256=<hex>`). Any 2xx reply counts; redirects are not followed.
//!
//! `[audit] anchor` is `off` (default), `optional` or `required`. Anchors are published at
//! startup, every `anchor_interval_seconds`, and after every approval. With `required`, icy
//! refuses to serve if the first anchor fails, and stops serving if a later one fails.
//!
//! `icy audit verify --anchor` checks every recorded anchor and every anchor in `anchor_file`
//! against the log: a row whose hash differs, a log shorter than an anchor, or anchoring
//! configured with no anchor recorded locally, fails. Anchors already published for a head
//! are not published again, and a recorded anchor is never overwritten by a different hash.
//!
//! **Limit:** this detects rewrites; it does not prevent them. A local administrator can edit
//! `icy.db`, `icy.head` and the local anchor rows (and `anchor_file` if they can write it).
//! What they cannot change is the copy at a remote HTTPS anchor; run `verify --anchor` where
//! the anchor's own record is compared, or keep `anchor_file` on storage they cannot write.

use std::path::Path;

use anyhow::{Context, Result, bail};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::{
    config::{AnchorMode, AuditConfig},
    store::{Store, now_ms},
};

/// One published anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub id: i64,
    pub hash: String,
    pub target: String,
    pub anchored_at: i64,
}

/// Read the anchors in an anchor file (lines `<id> <hash>`; blank lines and junk ignored).
pub fn read_file(path: &Path) -> Result<Vec<(i64, String)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("can't read {}", path.display())),
    };
    Ok(text
        .lines()
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            let id = p.next()?.parse().ok()?;
            let hash = p.next()?.to_string();
            (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some((id, hash))
        })
        .collect())
}

fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(body);
    format!("sha256={}", crate::keys::hex(&mac.finalize().into_bytes()))
}

/// Serializes publishes: the periodic task and approvals may publish at the same moment, and
/// each must see the other's record before deciding a target still needs the head.
static PUBLISH: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Publish the current chain head to every configured target that does not already have it.
/// Returns the anchored head, or `None` when anchoring is off or the log is empty. Every
/// target is tried even when another fails; the error names each target that failed.
pub async fn publish(store: &Store, cfg: &AuditConfig) -> Result<Option<(i64, String)>> {
    if cfg.anchor == AnchorMode::Off {
        return Ok(None);
    }
    let _one_at_a_time = PUBLISH.lock().await;
    let Some((id, hash)) = store.audit_head()? else {
        return Ok(None);
    };
    if cfg.anchor_file.is_none() && cfg.anchor_url.is_none() {
        bail!("audit.anchor is set but neither anchor_file nor anchor_url is configured");
    }
    let now = now_ms();
    let anchors = store.anchors()?;
    // A target is done for this row id once it has any record for it. A record with another
    // hash means the row changed after it was anchored: publishing again can't be recorded
    // (records are immutable) and would repeat on every tick, and `verify --anchor` already
    // reports the mismatch from the first record.
    let done = |target: &str| {
        let Some(a) = anchors.iter().find(|a| a.target == target && a.id == id) else {
            return false;
        };
        if a.hash != hash {
            tracing::error!(
                "audit row {id} changed after it was anchored at {target}; run `icy audit verify --anchor`"
            );
        }
        true
    };
    let mut failures: Vec<String> = Vec::new();
    if let Some(path) = &cfg.anchor_file {
        let target = format!("file:{}", path.display());
        if !done(&target)
            && let Err(e) = publish_file(path, id, &hash)
                .and_then(|()| store.record_anchor(&target, id, &hash, now))
        {
            failures.push(format!("{e:#}"));
        }
    }
    if let Some(url) = &cfg.anchor_url {
        let target = format!("url:{url}");
        if !done(&target) {
            let sent = publish_url(url, cfg, id, &hash, now).await;
            if let Err(e) = sent.and_then(|()| store.record_anchor(&target, id, &hash, now)) {
                failures.push(format!("{e:#}"));
            }
        }
    }
    if !failures.is_empty() {
        bail!("{}", failures.join("; "));
    }
    Ok(Some((id, hash)))
}

fn publish_file(path: &Path, id: i64, hash: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("can't open anchor file {}", path.display()))?;
    writeln!(f, "{id} {hash}")
        .with_context(|| format!("can't write anchor file {}", path.display()))?;
    f.sync_all().ok();
    Ok(())
}

async fn publish_url(url: &str, cfg: &AuditConfig, id: i64, hash: &str, now: i64) -> Result<()> {
    let body = serde_json::json!({"id": id, "hash": hash, "ts": now}).to_string();
    // No redirects: the head (and its signature) goes only to the configured https:// URL,
    // and a 3xx is not a 2xx, so it fails.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .connect_timeout(std::time::Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .build()?;
    let mut req = client
        .post(url)
        .header("content-type", "application/json")
        .body(body.clone());
    if let Some(var) = &cfg.anchor_secret_env {
        let secret =
            std::env::var(var).with_context(|| format!("set {var} for the anchor signature"))?;
        req = req.header("x-icy-signature", sign(secret.as_bytes(), body.as_bytes()));
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("anchor endpoint {url} unreachable"))?;
    if !resp.status().is_success() {
        bail!("anchor endpoint {url} answered {}", resp.status());
    }
    Ok(())
}

/// Check every anchor against the log. Returns the first problem, if any.
pub fn verify(store: &Store, cfg: &AuditConfig) -> Result<Option<String>> {
    let mut anchors: Vec<(i64, String)> = store
        .anchors()?
        .into_iter()
        .map(|a| (a.id, a.hash))
        .collect();
    if let Some(path) = &cfg.anchor_file {
        anchors.extend(read_file(path)?);
    }
    for (id, hash) in anchors {
        match store.audit_entry_hash(id)? {
            None => {
                return Ok(Some(format!(
                    "an anchor records row {id}, which is not in the log; rows were cut off the end"
                )));
            }
            Some(actual) if actual != hash => {
                let short = |s: &str| s.chars().take(16).collect::<String>();
                return Ok(Some(format!(
                    "an anchor records row {id} as {}, but the log has {}; the log was rewritten",
                    short(&hash),
                    short(&actual)
                )));
            }
            Some(_) => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(file: Option<std::path::PathBuf>) -> AuditConfig {
        AuditConfig {
            anchor: AnchorMode::Optional,
            anchor_file: file,
            ..Default::default()
        }
    }

    fn row() -> crate::store::AuditRow {
        crate::store::AuditRow {
            ts: 1,
            agent: "a".into(),
            tool: "t".into(),
            decision: "allow".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn anchors_detect_rewrite_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("icy.db")).unwrap();
        let file = dir.path().join("anchors.txt");
        for _ in 0..3 {
            store.write_audit(&row()).unwrap();
        }
        let (id, hash) = publish(&store, &cfg(Some(file.clone())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(id, 3);
        assert_eq!(read_file(&file).unwrap(), vec![(3, hash.clone())]);
        assert_eq!(verify(&store, &cfg(Some(file.clone()))).unwrap(), None);

        // One more row: anchors still hold (the log may run ahead of them).
        store.write_audit(&row()).unwrap();
        assert_eq!(verify(&store, &cfg(Some(file.clone()))).unwrap(), None);

        // Truncating below the anchor is caught.
        store.exec_for_test("DELETE FROM audit WHERE id = 3");
        assert!(verify(&store, &cfg(Some(file.clone()))).unwrap().is_some());
    }

    #[tokio::test]
    async fn rewrite_with_consistent_hashes_is_caught_by_the_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("icy.db")).unwrap();
        for _ in 0..2 {
            store.write_audit(&row()).unwrap();
        }
        let file = dir.path().join("anchors.txt");
        publish(&store, &cfg(Some(file.clone()))).await.unwrap();
        // Rewrite the whole chain from scratch after deleting every row.
        store.exec_for_test("DELETE FROM audit; DELETE FROM audit_anchors;");
        for _ in 0..2 {
            store.write_audit(&row()).unwrap();
        }
        // The anchor file proves the rewrite even after a fresh chain was built.
        assert!(verify(&store, &cfg(Some(file.clone()))).unwrap().is_some());
    }

    #[tokio::test]
    async fn a_changed_row_is_not_published_again_on_every_tick() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("icy.db")).unwrap();
        let file = dir.path().join("anchors.txt");
        store.write_audit(&row()).unwrap();
        publish(&store, &cfg(Some(file.clone()))).await.unwrap();
        // Same row id, different hash: the first record stands and nothing is re-appended.
        store.exec_for_test("UPDATE audit SET entry_hash = printf('%064d', 7) WHERE id = 1");
        for _ in 0..3 {
            publish(&store, &cfg(Some(file.clone()))).await.unwrap();
        }
        assert_eq!(read_file(&file).unwrap().len(), 1);
        assert!(verify(&store, &cfg(Some(file))).unwrap().is_some());
    }

    #[tokio::test]
    async fn a_failing_target_does_not_stop_the_other() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("icy.db")).unwrap();
        store.write_audit(&row()).unwrap();
        // The file can't be created (its directory doesn't exist) and the URL refuses at once;
        // both are tried and both are named in the error.
        let c = AuditConfig {
            anchor: AnchorMode::Optional,
            anchor_file: Some(dir.path().join("missing").join("anchors.txt")),
            anchor_url: Some("https://127.0.0.1:1/anchor".into()),
            ..Default::default()
        };
        let err = format!("{:#}", publish(&store, &c).await.unwrap_err());
        assert!(err.contains("anchor file"), "{err}");
        assert!(err.contains("anchor endpoint"), "{err}");
        assert!(store.anchors().unwrap().is_empty());
    }

    #[tokio::test]
    async fn off_publishes_nothing() {
        let store = Store::open_in_memory().unwrap();
        store.write_audit(&row()).unwrap();
        let c = AuditConfig::default();
        assert_eq!(publish(&store, &c).await.unwrap(), None);
    }
}
