//! icy's own note of how far each log reaches, kept in `~/.icy/receipts`, outside the database.
//!
//! Someone who can write `icy.db` but not `~/.icy` could otherwise delete every receipt, change the
//! log, and let icy begin again as if it had never signed any. The note is the newest receipt
//! itself, so it is signed. If the log no longer has the receipt from the last note, that one is
//! kept too, and `icy audit verify` reports it from then on.

use std::path::{Path, PathBuf};

use icy_receipt::{Head, Receipt, VerifyingKey};
use icy_store_sqlite::SqliteStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::keys::{create_private_dir, write_secret_file_0600};

const DIRECTORY: &str = "receipts";

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// Where the log is.
    log: String,
    /// Receipts that should be in it.
    receipts: Vec<Receipt>,
}

fn absolute(db: &Path) -> LocalResult<String> {
    // Links aren't followed: whoever can replace `icy.db` could make it one.
    Ok(std::path::absolute(db)?.to_string_lossy().into_owned())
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
    /// Hash of the newest receipt noted.
    noted: Option<String>,
}

impl ReceiptRecord {
    pub(crate) fn new(home: &Path, db: &Path) -> LocalResult<Self> {
        let log = absolute(db)?;
        let name = hex::encode(Sha256::digest(log.as_bytes()));
        Ok(Self {
            path: home.join(DIRECTORY).join(format!("{}.json", &name[..32])),
            log,
            noted: None,
        })
    }

    /// Notes the newest receipt, if it is new. Returns how many noted receipts the log has lost.
    pub(crate) async fn save(&mut self, store: &SqliteStore) -> LocalResult<usize> {
        let Some(newest) = store.newest_receipt().await? else {
            return Ok(0);
        };
        if self.noted.as_ref() == Some(&newest.hash) {
            return Ok(0);
        }
        let old = read(&self.path)?.unwrap_or_default();
        let mut receipts = Vec::new();
        for receipt in old.receipts {
            let there = match receipt.read() {
                Ok(body) => store.has_receipt(body.seq, &receipt.hash).await?,
                Err(_) => false,
            };
            if !there {
                receipts.push(receipt);
            }
        }
        let lost = receipts.len();
        self.noted = Some(newest.hash.clone());
        receipts.push(newest);
        let note = Note {
            log: self.log.clone(),
            receipts,
        };
        let written = self.path.parent().map_or(Ok(()), create_private_dir);
        let written = written.and_then(|()| {
            write_secret_file_0600(&self.path, serde_json::to_string_pretty(&note)?.as_bytes())
        });
        if written.is_err() {
            self.noted = None;
        }
        written.map(|()| lost)
    }
}

/// What the notes say about one log.
#[derive(Debug, Default)]
pub(crate) struct Noted {
    /// Receipts it should have.
    pub(crate) heads: Vec<Head>,
    /// Notes that no trusted key signed.
    pub(crate) unsigned: usize,
}

/// Files in `home` with notes on the log at `db`, or on the log named `chain` wherever it was.
fn files(home: &Path, db: &Path, chain: Option<Uuid>) -> LocalResult<Vec<(PathBuf, Note)>> {
    let entries = match std::fs::read_dir(home.join(DIRECTORY)) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let log = absolute(db)?;
    let mut found = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let Some(note) = read(&path)? else { continue };
        let same_chain = |receipt: &Receipt| {
            let body = receipt.read().ok();
            body.is_some_and(|body| Some(body.chain) == chain)
        };
        if note.log == log || note.receipts.iter().any(same_chain) {
            found.push((path, note));
        }
    }
    Ok(found)
}

/// Reads the notes on a log. Call before reading the log itself, which may be growing.
pub(crate) fn noted(
    home: &Path,
    db: &Path,
    chain: Option<Uuid>,
    trusted: &[VerifyingKey],
) -> LocalResult<Noted> {
    let mut noted = Noted::default();
    for (_, note) in files(home, db, chain)? {
        for receipt in note.receipts {
            match receipt.verified_by(trusted) {
                Some(body) => noted.heads.push(Head {
                    chain: body.chain,
                    seq: body.seq,
                    hash: receipt.hash,
                }),
                None => noted.unsigned += 1,
            }
        }
    }
    Ok(noted)
}

/// Copies the notes on a log into another folder like `home`.
pub(crate) fn copy_notes(
    home: &Path,
    db: &Path,
    chain: Option<Uuid>,
    to: &Path,
) -> LocalResult<()> {
    let to = to.join(DIRECTORY);
    create_private_dir(&to)?;
    for (path, note) in files(home, db, chain)? {
        if let Some(name) = path.file_name() {
            let text = serde_json::to_string_pretty(&note)?;
            write_secret_file_0600(&to.join(name), text.as_bytes())?;
        }
    }
    Ok(())
}
