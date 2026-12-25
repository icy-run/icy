//! Signed receipts in a running icy, their copy outside this computer, and `icy audit verify`.
//!
//! The store writes a receipt with each log entry. This module adds the ones for freezes and signed
//! answers, and copies the newest receipt's number and hash to a private GitHub repository. Each
//! copy is a new, empty-handed file: its name holds all there is to know.
//!
//! A failed copy never stops a call. It is logged, tried again, and `icy audit verify` shows how far
//! the copy reaches.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use clap::Subcommand;
use icy_config::{ReceiptsConfig, parse_config};
use icy_receipt::{Head, ReceiptSigner, VerifyingKey};
use icy_store_sqlite::{ReceiptReport, SqliteStore, StoreError};
use icy_types::CloudToDevice;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::freeze::FreezeLatch;
use crate::keys::{
    DEVICE_META_FILENAME, DeviceIdentityMetadata, DeviceKeyPair, default_icy_home_dir,
    parse_verifying_key_hex,
};

const GITHUB_API: &str = "https://api.github.com";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Wait after an answer or a freeze, so several at once make one copy.
const SETTLE: Duration = Duration::from_secs(5);
/// Exit code when the log is whole but its copy couldn't be read.
const EXIT_COPY_UNREAD: i32 = 2;

/// Subcommands under `icy audit`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Check every receipt, every log entry against its receipt, and the copy outside this
    /// computer. Changes nothing. Exits with 1 if something is wrong.
    Verify {
        /// Path to the local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Path to `icy.toml`, to find the outside copy.
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Directory that holds this device's public key, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Another public key (hex) to accept, such as this computer's earlier one.
        #[arg(long)]
        trust_key: Vec<String>,
        /// An earlier log that you deleted or replaced yourself.
        #[arg(long)]
        earlier_log: Vec<Uuid>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
}

// ---- While icy runs ----

/// Background work for receipts. Stops when dropped.
#[derive(Debug)]
pub struct ReceiptTasks {
    tasks: Vec<JoinHandle<()>>,
    copy: Option<(Arc<GitHubCopy>, SqliteStore)>,
}

impl Drop for ReceiptTasks {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl ReceiptTasks {
    /// Copies the last receipt before icy stops.
    pub async fn finish(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some((copy, store)) = self.copy.take() {
            copy.copy_newest(&store, &mut None).await;
        }
    }
}

/// Starts signing receipts with the device key. Fails if the first can't be written, or if a copy
/// is set up without its token: icy shouldn't look protected when it isn't.
pub(crate) async fn start(
    store: SqliteStore,
    device: &DeviceKeyPair,
    freezes: &Arc<FreezeLatch>,
    config: Option<&ReceiptsConfig>,
) -> LocalResult<(SqliteStore, ReceiptTasks)> {
    let copy = config
        .map(|config| GitHubCopy::from_config(config, device.public_key_hex()))
        .transpose()?
        .map(Arc::new);
    let mut changes = freezes.subscribe();
    let frozen = freezes.check(device.device_id(), "", "").is_some();
    let store = store
        .with_receipts(ReceiptSigner::new(device.signing_key().clone()), frozen)
        .await?;

    let log = store.clone();
    let mut tasks = vec![tokio::spawn(async move {
        loop {
            let change = match changes.recv().await {
                Ok(change) => change,
                Err(RecvError::Lagged(missed)) => {
                    tracing::error!(missed, "freezes changed too fast to write their receipts");
                    continue;
                }
                Err(RecvError::Closed) => return,
            };
            let source = serde_json::to_value(change.source).unwrap_or_default();
            let source = source.as_str().unwrap_or("unknown");
            if let Err(err) = log
                .record_freeze(&change.scope, change.active, source, change.issued_at)
                .await
            {
                tracing::error!(error = %err, "no receipt for a freeze");
            }
        }
    })];
    if let (Some(copy), Some(config)) = (&copy, config) {
        let (copy, log) = (Arc::clone(copy), store.clone());
        let interval = Duration::from_secs(config.interval_secs);
        tasks.push(tokio::spawn(async move {
            let mut copied = None;
            loop {
                copy.copy_newest(&log, &mut copied).await;
                tokio::select! {
                    () = tokio::time::sleep(interval) => {}
                    () = log.important_receipt() => tokio::time::sleep(SETTLE).await,
                }
            }
        }));
    }
    let copy = copy.map(|copy| (copy, store.clone()));
    Ok((store, ReceiptTasks { tasks, copy }))
}

/// Keeps an answer that icy accepted, with the service's signature.
pub(crate) fn keep_answer(store: &SqliteStore, frame: CloudToDevice) {
    let store = store.clone();
    tokio::spawn(async move {
        if let Err(err) = store.record_signed_answer(&frame).await {
            tracing::error!(error = %err, "no receipt for a signed answer");
        }
    });
}

// ---- The copy ----

/// A folder in a private GitHub repository. Each copied receipt is one file:
/// `receipts/<key>/<log>/<day>/<number>-<hash>.txt`.
pub struct GitHubCopy {
    api: String,
    repo: String,
    token: String,
    public_key: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for GitHubCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubCopy")
            .field("repo", &self.repo)
            .field("token", &"<REDACTED>")
            .finish_non_exhaustive()
    }
}

fn folder_for(public_key: &str) -> &str {
    public_key.get(..16).unwrap_or(public_key)
}

fn copy_error(message: impl Into<String>) -> LocalError {
    LocalError::Gateway(format!("receipt copy: {}", message.into()))
}

impl GitHubCopy {
    fn from_config(config: &ReceiptsConfig, public_key: String) -> LocalResult<Self> {
        let token = std::env::var(&config.token_env).unwrap_or_default();
        if token.trim().is_empty() {
            return Err(copy_error(format!(
                "[receipts] is set, but the {} environment variable doesn't hold a GitHub token",
                config.token_env
            )));
        }
        Self::new(config, token.trim(), public_key, GITHUB_API)
    }

    /// Uses an explicit token and API address (for tests).
    pub fn new(
        config: &ReceiptsConfig,
        token: &str,
        public_key: String,
        api: &str,
    ) -> LocalResult<Self> {
        Ok(Self {
            api: api.to_owned(),
            repo: config.github_repo.clone(),
            token: token.to_owned(),
            public_key,
            client: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("icy")
                .build()?,
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> LocalResult<(StatusCode, Value)> {
        let mut request = self
            .client
            .request(method, format!("{}/repos/{}{path}", self.api, self.repo))
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await?;
        let status = response.status();
        Ok((status, response.json().await.unwrap_or_default()))
    }

    fn refusal(&self, status: StatusCode) -> LocalError {
        copy_error(match status.as_u16() {
            401 => "GitHub refused the token. It may have expired".to_owned(),
            403 | 404 => format!(
                "GitHub refused access to {} ({status}). Check the name, and that the token may \
                 write its contents",
                self.repo
            ),
            _ => format!("GitHub answered {status}"),
        })
    }

    /// Copies the newest receipt if `copied` isn't it already. Problems are only logged.
    async fn copy_newest(&self, store: &SqliteStore, copied: &mut Option<Head>) {
        let result = async {
            let Some(head) = store.last_receipt().await? else {
                return Ok(());
            };
            if copied.as_ref() != Some(&head) {
                self.put(&head).await?;
                *copied = Some(head);
            }
            Ok::<(), LocalError>(())
        };
        if let Err(err) = result.await {
            tracing::warn!(error = %err, "the newest receipt was not copied; icy will try again");
        }
    }

    /// Adds one copy. Refuses a repository that others can read.
    pub async fn put(&self, head: &Head) -> LocalResult<()> {
        let (status, about) = self.request(Method::GET, "", None).await?;
        if status != StatusCode::OK {
            return Err(self.refusal(status));
        }
        if about["private"] != json!(true) {
            return Err(copy_error(format!(
                "{} isn't private, so nothing was sent",
                self.repo
            )));
        }
        let now = Utc::now();
        let path = format!(
            "/contents/receipts/{}/{}/{}/{:012}-{}.txt",
            folder_for(&self.public_key),
            head.chain,
            now.format("%Y-%m-%d"),
            head.seq,
            head.hash
        );
        let text = format!("Copied {}\n", now.to_rfc3339());
        let body = json!({
            "message": format!("Receipt {}", head.seq),
            "content": base64::engine::general_purpose::STANDARD.encode(text),
        });
        let (status, _) = self.request(Method::PUT, &path, Some(&body)).await?;
        match status {
            // Without the old file's hash, GitHub refuses to replace one: it is there already.
            StatusCode::CREATED | StatusCode::UNPROCESSABLE_ENTITY => Ok(()),
            _ => Err(self.refusal(status)),
        }
    }

    /// Every copy made for this computer's key.
    pub async fn heads(&self) -> LocalResult<Vec<Head>> {
        let Some(root) = self.tree("HEAD", false).await? else {
            return Ok(Vec::new());
        };
        let Some(receipts) = subfolder(&root, "receipts") else {
            return Ok(Vec::new());
        };
        let receipts = self.tree(&receipts, false).await?.unwrap_or_default();
        let Some(ours) = subfolder(&receipts, folder_for(&self.public_key)) else {
            return Ok(Vec::new());
        };

        let mut heads = Vec::new();
        let mut folders = vec![(String::new(), ours)];
        while let Some((path, sha)) = folders.pop() {
            let mut tree = self.tree(&sha, true).await?.unwrap_or_default();
            // Too many files for one answer: take this folder's own entries, then each subfolder.
            let whole = tree["truncated"] != json!(true);
            if !whole {
                tree = self.tree(&sha, false).await?.unwrap_or_default();
                if tree["truncated"] == json!(true) {
                    return Err(copy_error("a folder has too many files to list"));
                }
            }
            for entry in tree["tree"].as_array().into_iter().flatten() {
                let name = entry["path"].as_str().unwrap_or_default();
                let full = format!("{path}{name}");
                if entry["type"] == "blob" {
                    heads.push(read_head(&full).ok_or_else(|| {
                        copy_error(format!("{full} isn't a file that icy wrote"))
                    })?);
                } else if !whole {
                    let sha = entry["sha"].as_str().unwrap_or_default().to_owned();
                    folders.push((format!("{full}/"), sha));
                }
            }
        }
        Ok(heads)
    }

    /// Lists a folder, or `None` for a repository without files.
    async fn tree(&self, sha: &str, recursive: bool) -> LocalResult<Option<Value>> {
        let query = if recursive { "?recursive=1" } else { "" };
        let path = format!("/git/trees/{sha}{query}");
        let (status, tree) = self.request(Method::GET, &path, None).await?;
        match status {
            StatusCode::OK => Ok(Some(tree)),
            StatusCode::CONFLICT => Ok(None),
            _ => Err(self.refusal(status)),
        }
    }
}

fn subfolder(tree: &Value, name: &str) -> Option<String> {
    let entries = tree["tree"].as_array()?;
    let entry = entries
        .iter()
        .find(|entry| entry["path"] == name && entry["type"] == "tree")?;
    entry["sha"].as_str().map(str::to_owned)
}

/// Reads `<log>/<day>/<number>-<hash>.txt`.
fn read_head(path: &str) -> Option<Head> {
    let mut parts = path.split('/');
    let (chain, _day, file) = (parts.next()?, parts.next()?, parts.next()?);
    let (seq, hash) = file.strip_suffix(".txt")?.split_once('-')?;
    let plain = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    (plain && parts.next().is_none()).then_some(())?;
    Some(Head {
        chain: chain.parse().ok()?,
        seq: seq.parse().ok()?,
        hash: hash.to_owned(),
    })
}

// ---- icy audit verify ----

/// Runs `icy audit ...`.
pub(crate) async fn run(command: AuditCommand) -> LocalResult<String> {
    let AuditCommand::Verify {
        db,
        config,
        key_dir,
        trust_key,
        earlier_log,
        json,
    } = command;
    let keys = trusted_keys(key_dir.as_deref(), &trust_key)?;
    let copy = match read_config(&config).await? {
        Some(config) => Some(read_copies(&config, &keys).await),
        None => None,
    };
    verify(&db, keys, copy, &earlier_log, json).await
}

/// Checks the log in `db`. `copy` is what the outside copy holds, or why it couldn't be read.
async fn verify(
    db: &Path,
    keys: Vec<VerifyingKey>,
    copy: Option<LocalResult<Vec<Head>>>,
    earlier_logs: &[Uuid],
    json: bool,
) -> LocalResult<String> {
    if !db.is_file() {
        return Err(LocalError::Cli(format!(
            "there is no log at {}",
            db.display()
        )));
    }
    let (heads, unread) = match copy {
        Some(Ok(heads)) => (Some(heads), None),
        Some(Err(err)) => (None, Some(err.to_string())),
        None => (None, None),
    };
    let store = SqliteStore::open_readonly(db).await?;
    let checked = store
        .check_receipts(keys, heads.clone().unwrap_or_default(), earlier_logs)
        .await;
    store.close().await;
    let mut report = match checked {
        Err(StoreError::Sqlx(err)) if err.to_string().contains("no such table: receipts") => {
            return Err(LocalError::Cli(
                "this log has no receipts. icy adds them from the first start of a version that \
                 signs them; if this log had them before, someone removed them"
                    .to_owned(),
            ));
        }
        other => other?,
    };
    if report.chain.receipts == 0 && report.problems.is_empty() {
        report.problems.add("There are no receipts.".to_owned());
    }

    let reach = heads.as_ref().map(|heads| {
        let ours = heads
            .iter()
            .filter(|copy| report.chain.head.as_ref().map(|head| head.chain) == Some(copy.chain));
        ours.map(|copy| copy.seq).max().unwrap_or(0)
    });
    let text = if json {
        let mut value = serde_json::to_value(&report)?;
        value["copied_up_to"] = json!(reach);
        value["copy_error"] = json!(unread);
        serde_json::to_string_pretty(&value)?
    } else {
        describe(&report, reach, unread.as_deref())
    };
    let code = match (report.problems.is_empty(), &unread) {
        (false, _) => 1,
        (true, Some(_)) => EXIT_COPY_UNREAD,
        (true, None) => return Ok(text),
    };
    if json {
        // Programs read it from stdout, whatever the result.
        println!("{text}");
        return Err(LocalError::Exit {
            code,
            stderr: String::new(),
        });
    }
    Err(LocalError::Exit { code, stderr: text })
}

fn describe(report: &ReceiptReport, copied: Option<u64>, unread: Option<&str>) -> String {
    use std::fmt::Write as _;

    let receipts = report.chain.receipts;
    let mut out = String::new();
    if report.problems.is_empty() {
        let _ = writeln!(out, "No changes found in {receipts} receipts.");
    } else {
        let _ = writeln!(
            out,
            "THE LOG WAS CHANGED OR DAMAGED. Problems: {}",
            report.problems.total
        );
        for problem in &report.problems.listed {
            let _ = writeln!(out, "- {problem}");
        }
        let hidden = report.problems.total - report.problems.listed.len() as u64;
        if hidden > 0 {
            let _ = writeln!(out, "- and {hidden} more");
        }
    }
    let last = report.chain.head.as_ref().map_or(0, |head| head.seq);
    match (unread, copied) {
        (Some(why), _) => {
            let _ = writeln!(
                out,
                "The outside copy couldn't be read, so it wasn't compared: {why}"
            );
        }
        (None, Some(0)) => {
            let _ = writeln!(out, "The outside copy has nothing from this log yet.");
        }
        (None, Some(copied)) => {
            let _ = writeln!(out, "Outside copy: reaches receipt {copied} of {last}.");
        }
        (None, None) => {
            let _ = writeln!(
                out,
                "No outside copy is set up. Someone with this computer's key could have rewritten \
                 the whole log, and anyone could have cut off its end, without it showing here."
            );
        }
    }
    if report.without_result > 0 {
        let _ = writeln!(
            out,
            "Sent without a result: {}. They may be running, or icy stopped first.",
            report.without_result
        );
    }
    if report.erased > 0 {
        let _ = writeln!(out, "Receipts with erased details: {}.", report.erased);
    }
    if report.entries_before_receipts > 0 {
        let _ = writeln!(
            out,
            "Not checked: {} entries from before icy signed receipts.",
            report.entries_before_receipts
        );
    }
    out.truncate(out.trim_end().len());
    out
}

async fn read_copies(config: &ReceiptsConfig, keys: &[VerifyingKey]) -> LocalResult<Vec<Head>> {
    let mut heads = Vec::new();
    for key in keys {
        let copy = GitHubCopy::from_config(config, hex::encode(key.as_bytes()))?;
        heads.extend(copy.heads().await?);
    }
    Ok(heads)
}

/// `[receipts]` from `icy.toml`, or `None` if either is missing.
async fn read_config(path: &Path) -> LocalResult<Option<ReceiptsConfig>> {
    match tokio::fs::read_to_string(path).await {
        Ok(text) => Ok(parse_config(&text)?.receipts),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// This device's public key, if its folder is here, and the `extra` ones. Never reads the private
/// key.
fn trusted_keys(key_dir: Option<&Path>, extra: &[String]) -> LocalResult<Vec<VerifyingKey>> {
    let dir = key_dir.map_or_else(default_icy_home_dir, Path::to_path_buf);
    let mut keys = Vec::new();
    match std::fs::read_to_string(dir.join(DEVICE_META_FILENAME)) {
        Ok(text) => {
            let device: DeviceIdentityMetadata = serde_json::from_str(&text)?;
            keys.push(parse_verifying_key_hex(&device.public_key_hex)?);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    for key in extra {
        keys.push(parse_verifying_key_hex(key.trim())?);
    }
    if keys.is_empty() {
        return Err(LocalError::Cli(format!(
            "no public key in {}. Name its folder with --key-dir, or the key with --trust-key",
            dir.display()
        )));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use axum::extract::{Path as UrlPath, Query, State};
    use axum::http::HeaderMap;
    use axum::routing::{get, put};
    use axum::{Json, Router};
    use icy_types::FreezeScope;

    use super::*;
    use crate::freeze::FreezeSource;

    const TOKEN: &str = "test-token";

    /// Enough of GitHub: files by path, listed as trees whose "sha" is their path.
    #[derive(Clone)]
    struct FakeGitHub {
        private: bool,
        /// Pretend that recursive lists are too long.
        truncate: bool,
        files: Arc<Mutex<BTreeMap<String, Value>>>,
    }

    impl FakeGitHub {
        fn new(private: bool, truncate: bool) -> Self {
            Self {
                private,
                truncate,
                files: Arc::default(),
            }
        }

        fn paths(&self) -> Vec<String> {
            self.files.lock().expect("files").keys().cloned().collect()
        }

        async fn serve(&self) -> String {
            let app = Router::new()
                .route("/repos/{owner}/{repo}", get(about))
                .route("/repos/{owner}/{repo}/contents/{*path}", put(add))
                .route("/repos/{owner}/{repo}/git/trees/{*sha}", get(list))
                .with_state(self.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            tokio::spawn(async move { axum::serve(listener, app).await });
            format!("http://{address}")
        }
    }

    async fn about(
        State(github): State<FakeGitHub>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        if headers["authorization"] != format!("Bearer {TOKEN}") {
            return (StatusCode::UNAUTHORIZED, Json(json!({})));
        }
        (StatusCode::OK, Json(json!({"private": github.private})))
    }

    async fn add(
        State(github): State<FakeGitHub>,
        UrlPath((_, _, path)): UrlPath<(String, String, String)>,
        Json(body): Json<Value>,
    ) -> StatusCode {
        let mut files = github.files.lock().expect("files");
        if files.contains_key(&path) {
            return StatusCode::UNPROCESSABLE_ENTITY;
        }
        files.insert(path, body);
        StatusCode::CREATED
    }

    async fn list(
        State(github): State<FakeGitHub>,
        UrlPath((_, _, sha)): UrlPath<(String, String, String)>,
        Query(query): Query<BTreeMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        let paths = github.paths();
        if paths.is_empty() {
            return (StatusCode::CONFLICT, Json(json!({})));
        }
        let folder = if sha == "HEAD" {
            String::new()
        } else {
            format!("{}/", sha.replace(':', "/"))
        };
        let recursive = query.contains_key("recursive");
        let mut entries = BTreeMap::new();
        for path in paths.iter().filter_map(|path| path.strip_prefix(&folder)) {
            let mut end = 0;
            while let Some(next) = path[end..].find('/') {
                let name = &path[..end + next];
                entries.insert(name.to_owned(), "tree");
                end += next + 1;
                if !recursive {
                    break;
                }
            }
            if recursive || end == 0 {
                entries.insert(path.to_owned(), "blob");
            }
        }
        let tree: Vec<Value> = entries
            .iter()
            .map(|(name, kind)| {
                json!({"path": name, "type": kind, "sha": format!("{folder}{name}").replace('/', ":")})
            })
            .collect();
        let truncated = recursive && github.truncate;
        (
            StatusCode::OK,
            Json(json!({"tree": tree, "truncated": truncated})),
        )
    }

    fn copy_to(api: &str, token: &str, device: &DeviceKeyPair) -> GitHubCopy {
        let config = ReceiptsConfig {
            github_repo: "ana/icy-receipts".to_owned(),
            token_env: "UNUSED".to_owned(),
            interval_secs: 300,
        };
        GitHubCopy::new(&config, token, device.public_key_hex(), api).expect("copy")
    }

    #[tokio::test]
    async fn copies_are_added_and_read_back() {
        for truncate in [false, true] {
            let github = FakeGitHub::new(true, truncate);
            let api = github.serve().await;
            let device = DeviceKeyPair::generate("dev");
            let copy = copy_to(&api, TOKEN, &device);
            assert!(copy.heads().await.expect("empty repository").is_empty());

            let head = |seq| Head {
                chain: Uuid::from_u128(1),
                seq,
                hash: format!("{seq:064}"),
            };
            for seq in [1, 2, 2] {
                copy.put(&head(seq)).await.expect("copied");
            }
            let other = copy_to(&api, TOKEN, &DeviceKeyPair::generate("other"));
            other.put(&head(9)).await.expect("copied");

            let mut heads = copy.heads().await.expect("heads");
            heads.sort_by_key(|head| head.seq);
            assert_eq!(
                heads,
                [head(1), head(2)],
                "another computer's copies are left out"
            );
        }
    }

    #[tokio::test]
    async fn a_public_repository_gets_nothing_and_errors_hide_the_token() {
        let device = DeviceKeyPair::generate("dev");
        let head = Head {
            chain: Uuid::from_u128(1),
            seq: 1,
            hash: "0".repeat(64),
        };
        let github = FakeGitHub::new(false, false);
        let api = github.serve().await;
        let err = copy_to(&api, TOKEN, &device)
            .put(&head)
            .await
            .expect_err("public");
        assert!(err.to_string().contains("isn't private"));
        assert!(github.paths().is_empty());

        let copy = copy_to(&api, "wrong-token", &device);
        let err = copy.put(&head).await.expect_err("refused").to_string();
        assert!(err.contains("refused the token") && !err.contains("wrong-token"));
        assert!(!format!("{copy:?}").contains("wrong-token"));
    }

    #[tokio::test]
    async fn freezes_get_receipts_and_verify_reads_a_log_in_use() {
        let dir = tempfile::tempdir().expect("dir");
        let db = dir.path().join("icy.db");
        let device = DeviceKeyPair::generate("dev");
        let latch = Arc::new(FreezeLatch::new());
        let store = SqliteStore::open(&db).await.expect("open");
        let (store, tasks) = start(store, &device, &latch, None).await.expect("start");
        latch
            .apply_local(
                FreezeScope::Global,
                true,
                FreezeSource::LocalCli,
                Utc::now(),
            )
            .expect("freeze");
        latch
            .apply_local(
                FreezeScope::Global,
                false,
                FreezeSource::LocalCli,
                Utc::now(),
            )
            .expect("thaw");
        tokio::time::timeout(Duration::from_secs(10), async {
            while store
                .last_receipt()
                .await
                .expect("last")
                .map_or(0, |head| head.seq)
                < 3
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both receipts");

        let keys = || vec![device.verifying_key()];
        let text = verify(&db, keys(), None, &[], false).await.expect("whole");
        assert!(
            text.starts_with("No changes found in 3 receipts."),
            "{text}"
        );
        assert!(text.contains("No outside copy is set up"));

        let head = store.last_receipt().await.expect("last").expect("head");
        let ok = verify(&db, keys(), Some(Ok(vec![head.clone()])), &[], false).await;
        assert!(ok.expect("whole").contains("reaches receipt 3 of 3"));

        let exit = |result: LocalResult<String>| match result {
            Err(LocalError::Exit { code, stderr }) => (code, stderr),
            other => panic!("expected an exit code, got {other:?}"),
        };
        let later = Head { seq: 9, ..head };
        let (code, text) = exit(verify(&db, keys(), Some(Ok(vec![later])), &[], false).await);
        assert_eq!(code, 1);
        assert!(text.contains("ends at receipt 3, but the outside copy has receipt 9"));
        let unread = Some(Err(copy_error("offline")));
        assert_eq!(exit(verify(&db, keys(), unread, &[], false).await).0, 2);
        let stranger = vec![DeviceKeyPair::generate("x").verifying_key()];
        assert_eq!(exit(verify(&db, stranger, None, &[], false).await).0, 1);
        drop(tasks);
    }
}
