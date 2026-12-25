//! icy's own note of how far each log reaches, kept in `~/.icy/receipts`, outside the database.
//!
//! Someone who can write `icy.db` but not `~/.icy` could otherwise delete every receipt, change the
//! log, and let icy begin again as if it had never signed any.
//!
//! The note holds the newest receipt itself, so it is signed. It only moves forward along signed,
//! linked receipts, and every receipt written since the last note must still be there. If the log no longer leads from the noted receipt to its end, that receipt is
//! listed as lost for good, even if it seems to come back: it may have come back only to be
//! forgotten. The owner can accept a loss they caused by restoring a backup. That is signed and
//! kept too.

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use icy_receipt::{Entry, Head, Receipt, ReceiptSigner, VerifyingKey};
use icy_store_sqlite::SqliteStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::keys::{create_private_dir, parse_verifying_key_hex, write_secret_file_0600};

const DIRECTORY: &str = "receipts";
const LOCK: &str = ".lock";
const LOCK_TRIES: u32 = 500;
const ACCEPTED: &str = "restore_accepted";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    /// Where the log is. A copied note names it relative to its own folder.
    log: String,
    /// The last receipt icy saw at the end of the log.
    newest: Option<Receipt>,
    /// Receipts that were noted and then went missing. Never removed.
    lost: Vec<Receipt>,
    /// Signed statements by the owner that some of those are fine.
    accepted: Vec<Receipt>,
}

fn head_of(receipt: &Receipt) -> Option<Head> {
    let body = receipt.read().ok()?;
    Some(Head {
        chain: body.chain,
        seq: body.seq,
        hash: receipt.hash.clone(),
    })
}

/// The losses that a [`ACCEPTED`] receipt lists.
fn accepted_heads(receipt: &Receipt) -> Vec<Head> {
    let body = receipt.read().ok().filter(|body| body.kind == ACCEPTED);
    let lost = body.and_then(|mut body| body.facts.remove("lost"));
    lost.and_then(|lost| serde_json::from_value(lost).ok())
        .unwrap_or_default()
}

impl Note {
    /// Moves to the end of the log, or lists the noted receipt as lost.
    async fn advance(&mut self, store: &SqliteStore, key: &VerifyingKey) -> LocalResult<()> {
        let mut trusted = vec![*key];
        // The key may have changed since the last note.
        if let Some(body) = self.newest.as_ref().and_then(|noted| noted.read().ok()) {
            trusted.push(parse_verifying_key_hex(&body.key)?);
        }
        let followed = store
            .follow_receipts(self.newest.as_ref(), &trusted)
            .await?;
        if !followed.whole
            && let Some(noted) = self.newest.take()
            && !self.lost.contains(&noted)
        {
            self.lost.push(noted);
        }
        self.newest = followed.newest;
        Ok(())
    }

    /// Losses the owner hasn't accepted.
    fn open_losses(&self) -> Vec<Head> {
        let accepted: HashSet<String> = self
            .accepted
            .iter()
            .flat_map(accepted_heads)
            .map(|head| head.hash)
            .collect();
        let lost = self.lost.iter().filter_map(head_of);
        lost.filter(|head| !accepted.contains(&head.hash)).collect()
    }

    fn write(&self, path: &Path) -> LocalResult<()> {
        write_secret_file_0600(path, serde_json::to_string_pretty(self)?.as_bytes())
    }
}

fn absolute(db: &Path) -> LocalResult<PathBuf> {
    // Links aren't followed: whoever can replace `icy.db` could make it one.
    Ok(std::path::absolute(db)?)
}

fn read(path: &Path) -> LocalResult<Option<Note>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    serde_json::from_str(&text).map(Some).map_err(|err| {
        LocalError::Gateway(format!(
            "{} can't be read ({err}). It shows how far the log reached, so look at what \
             changed it before you move it away",
            path.display()
        ))
    })
}

/// The note about one log.
#[derive(Debug)]
pub(crate) struct ReceiptRecord {
    path: PathBuf,
    log: String,
    /// The newest receipt noted by this process.
    noted: Option<Receipt>,
}

impl ReceiptRecord {
    pub(crate) fn new(home: &Path, db: &Path) -> LocalResult<Self> {
        let log = absolute(db)?.to_string_lossy().into_owned();
        let name = hex::encode(Sha256::digest(log.as_bytes()));
        Ok(Self {
            path: home.join(DIRECTORY).join(format!("{}.json", &name[..32])),
            log,
            noted: None,
        })
    }

    /// Keeps other icy processes from changing notes until the file is dropped.
    async fn lock(&self) -> LocalResult<File> {
        let folder = self.path.parent().unwrap_or(Path::new("."));
        create_private_dir(folder)?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(folder.join(LOCK))?;
        for _ in 0..LOCK_TRIES {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(TryLockError::Error(err)) => return Err(err.into()),
            }
        }
        Err(LocalError::Gateway(format!(
            "another program holds {}",
            folder.join(LOCK).display()
        )))
    }

    fn read(&self) -> LocalResult<Note> {
        Ok(read(&self.path)?.unwrap_or_else(|| Note {
            log: self.log.clone(),
            ..Note::default()
        }))
    }

    /// Notes how far the log reaches now. Returns how many receipts it has lost, apart from
    /// accepted losses. `key` is the one icy signs with.
    pub(crate) async fn save(
        &mut self,
        store: &SqliteStore,
        key: &VerifyingKey,
    ) -> LocalResult<usize> {
        let written = store.written_receipts();
        if written.is_empty()
            && self.noted.is_some()
            && store.newest_receipt().await.ok() == Some(self.noted.clone())
        {
            return Ok(0);
        }
        let _lock = self.lock().await?;
        let old = self.read()?;
        let mut note = old.clone();
        note.advance(store, key).await?;
        // Receipts written and removed since the last note.
        for receipt in &written {
            if !store.holds_receipt(receipt).await? && !note.lost.contains(receipt) {
                note.lost.push(receipt.clone());
            }
        }
        if note != old {
            note.write(&self.path)?;
        }
        store.forget_written(written.len());
        self.noted.clone_from(&note.newest);
        Ok(note.open_losses().len())
    }

    /// Lists the losses that aren't accepted yet. With `signer`, accepts them.
    pub(crate) async fn accept(
        &self,
        store: &SqliteStore,
        key: &VerifyingKey,
        signer: Option<&ReceiptSigner>,
    ) -> LocalResult<Vec<Head>> {
        let _lock = self.lock().await?;
        let mut note = self.read()?;
        note.advance(store, key).await?;
        let losses = note.open_losses();
        if let Some(signer) = signer
            && !losses.is_empty()
        {
            let entry = Entry {
                kind: ACCEPTED.to_owned(),
                facts: BTreeMap::from([("lost".to_owned(), json!(losses))]),
                ..Entry::default()
            };
            let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
            let (receipt, _) = signer
                .sign(None, now, entry)
                .map_err(|err| LocalError::Gateway(err.to_string()))?;
            note.accepted.push(receipt);
            note.write(&self.path)?;
        }
        Ok(losses)
    }
}

/// A loss the owner accepted.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct AcceptedRestore {
    /// Names it on the command line.
    pub(crate) id: String,
    /// When.
    pub(crate) at: String,
    /// The receipts that were noted before the restore.
    pub(crate) lost: Vec<Head>,
}

/// What the notes say about one log.
#[derive(Debug, Default)]
pub(crate) struct Noted {
    /// Receipts it should have.
    pub(crate) heads: Vec<Head>,
    /// Those of them that went missing at some time.
    pub(crate) lost: Vec<Head>,
    /// Restores the owner accepted.
    pub(crate) accepted: Vec<AcceptedRestore>,
    /// Notes that no trusted key signed.
    pub(crate) unsigned: usize,
}

/// Notes in `home` on the log at `db`. If there are none, those on the log named `chain`, which may
/// have been moved.
fn files(home: &Path, db: &Path, chain: Option<Uuid>) -> LocalResult<Vec<(PathBuf, Note)>> {
    let folder = home.join(DIRECTORY);
    let entries = match std::fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let log = absolute(db)?;
    let (mut here, mut moved) = (Vec::new(), Vec::new());
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let Some(note) = read(&path)? else { continue };
        if absolute(&home.join(&note.log))? == log {
            here.push((path, note));
        } else if chain.is_some()
            && let Some(newest) = note.newest.as_ref().and_then(head_of)
            && Some(newest.chain) == chain
        {
            moved.push((path, note));
        }
    }
    Ok(if here.is_empty() { moved } else { here })
}

/// Reads the notes on a log. Call before reading the log itself, which may be growing.
pub(crate) fn noted(
    home: &Path,
    db: &Path,
    chain: Option<Uuid>,
    trusted: &[VerifyingKey],
) -> LocalResult<Noted> {
    let mut noted = Noted::default();
    let files = files(home, db, chain)?;
    for (_, note) in &files {
        for receipt in &note.accepted {
            match receipt.verified_by(trusted) {
                Some(body) if body.kind == ACCEPTED => noted.accepted.push(AcceptedRestore {
                    id: receipt.hash[..16].to_owned(),
                    at: body.at,
                    lost: accepted_heads(receipt),
                }),
                _ => noted.unsigned += 1,
            }
        }
        for receipt in note.newest.iter().chain(&note.lost) {
            match receipt.verified_by(trusted).and_then(|_| head_of(receipt)) {
                Some(head) => noted.heads.push(head),
                None => noted.unsigned += 1,
            }
        }
    }
    let lost = files.iter().flat_map(|(_, note)| &note.lost);
    noted.lost = lost.filter_map(head_of).collect();
    let accepted: HashSet<&Head> = noted.accepted.iter().flat_map(|one| &one.lost).collect();
    noted.heads.retain(|head| !accepted.contains(head));
    noted.lost.retain(|head| !accepted.contains(head));
    Ok(noted)
}

/// Copies the notes on a log into another folder like `home`, for a copy of the log called `name`
/// in that folder.
pub(crate) fn copy_notes(
    home: &Path,
    db: &Path,
    chain: Option<Uuid>,
    to: &Path,
    name: &str,
) -> LocalResult<()> {
    let folder = to.join(DIRECTORY);
    create_private_dir(&folder)?;
    for (path, mut note) in files(home, db, chain)? {
        if let Some(file) = path.file_name() {
            name.clone_into(&mut note.log);
            note.write(&folder.join(file))?;
        }
    }
    Ok(())
}
