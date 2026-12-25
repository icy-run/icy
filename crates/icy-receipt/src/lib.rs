#![forbid(unsafe_code)]

//! Signed, linked receipts.
//!
//! A receipt says what happened, names the receipt before it by hash, and is signed. Changing,
//! removing, adding or reordering receipts therefore shows, up to the last [`Head`] that was copied
//! somewhere the attacker can't write. Without such a copy, whoever holds the signing key can
//! rewrite the whole chain, and anyone can cut receipts off its end.
//!
//! Personal details never go in a receipt. It holds only [`Details::commitment`], a hash made with
//! a random salt. Deleting the details and the salt erases them, and the chain still checks.
//!
//! The format is plain so other programs can check it:
//! - `body` is compact JSON with the fields of [`Body`], in that order.
//! - `hash` is `SHA-256(DOMAIN || body)`.
//! - `sig` is Ed25519 over `DOMAIN || body`.

mod check;

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, Signer};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use crate::check::{ChainChecker, ChainSummary, Problems};

/// Goes in front of every hashed and signed body, so a signature made for something else with the
/// same key never passes as a receipt.
pub const DOMAIN: &[u8] = b"icy.v1.receipt\0";
const DETAILS_DOMAIN: &[u8] = b"icy.v1.receipt_details\0";
/// Format version in [`Body::v`].
pub const VERSION: u32 = 1;
/// The `prev` of the first receipt.
pub const NO_PREVIOUS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// A receipt that can't be read.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    /// The body isn't the exact JSON this crate writes.
    #[error("the receipt can't be read: {0}")]
    Malformed(String),
}

/// What a receipt says. Nothing in it can be erased, so it must not hold personal details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    /// Format version.
    pub v: u32,
    /// Names the log this receipt belongs to.
    pub chain: Uuid,
    /// 1 for the first receipt, then one more each time.
    pub seq: u64,
    /// Hash of the receipt before, or [`NO_PREVIOUS`].
    pub prev: String,
    /// Public key that signed it, in hex.
    pub key: String,
    /// When it was written, in RFC 3339. Only as right as that computer's clock.
    pub at: String,
    /// What kind of event it is about.
    pub kind: String,
    /// The call it is about, if any.
    pub call_id: Option<Uuid>,
    /// Facts about the event that aren't personal.
    pub facts: BTreeMap<String, Value>,
    /// Commitment to the event's erasable details, if it has any.
    pub details: Option<String>,
}

/// A receipt as it is stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// The exact text that was signed: a [`Body`] as JSON.
    pub body: String,
    /// Hex SHA-256 of the domain and body.
    pub hash: String,
    /// Hex Ed25519 signature.
    pub sig: String,
}

/// The newest receipt of a chain. A copy kept elsewhere shows if the log was rewritten or cut.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Head {
    /// The chain it belongs to.
    pub chain: Uuid,
    /// Its number.
    pub seq: u64,
    /// Its hash, in hex.
    pub hash: String,
}

/// An event to write a receipt for.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    /// What kind of event it is.
    pub kind: String,
    /// The call it is about, if any.
    pub call_id: Option<Uuid>,
    /// Facts that aren't personal. They can't be erased.
    pub facts: BTreeMap<String, Value>,
    /// Commitment to the erasable details.
    pub details: Option<String>,
}

/// A random salt for one receipt's details.
#[derive(Clone, PartialEq, Eq)]
pub struct Details {
    salt: [u8; 32],
}

impl fmt::Debug for Details {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Details(<REDACTED>)")
    }
}

impl Details {
    /// Makes a new random salt.
    #[must_use]
    pub fn new() -> Self {
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        Self { salt }
    }

    /// Reads a stored salt.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let mut salt = [0u8; 32];
        hex::decode_to_slice(text, &mut salt).ok()?;
        Some(Self { salt })
    }

    /// The salt, to store beside the details and delete with them.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.salt)
    }

    /// The hash of `content` under this salt. Without the salt, `content` can't be guessed from it.
    #[must_use]
    pub fn commitment(&self, content: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(DETAILS_DOMAIN);
        hash.update(self.salt);
        hash.update(content.as_bytes());
        hex::encode(hash.finalize())
    }
}

impl Default for Details {
    fn default() -> Self {
        Self::new()
    }
}

fn signed_bytes(body: &str) -> Vec<u8> {
    [DOMAIN, body.as_bytes()].concat()
}

fn hash_body(body: &str) -> String {
    hex::encode(Sha256::digest(signed_bytes(body)))
}

impl Receipt {
    /// Reads the body. Refuses JSON that isn't written exactly as this crate writes it, so one
    /// receipt can't be read in two ways.
    pub fn read(&self) -> Result<Body, ReceiptError> {
        let body: Body = serde_json::from_str(&self.body)
            .map_err(|err| ReceiptError::Malformed(err.to_string()))?;
        if serde_json::to_string(&body).ok().as_deref() != Some(self.body.as_str()) {
            return Err(ReceiptError::Malformed("unusual JSON".to_owned()));
        }
        Ok(body)
    }

    /// What it says, if one of the `trusted` keys signed it.
    #[must_use]
    pub fn verified_by(&self, trusted: &[VerifyingKey]) -> Option<Body> {
        let body = self.read().ok()?;
        let key = trusted
            .iter()
            .find(|key| hex::encode(key.as_bytes()) == body.key)?;
        (hash_body(&self.body) == self.hash && self.signed_by(key)).then_some(body)
    }

    fn signed_by(&self, key: &VerifyingKey) -> bool {
        let mut sig = [0u8; 64];
        hex::decode_to_slice(&self.sig, &mut sig).is_ok()
            && key
                .verify_strict(&signed_bytes(&self.body), &Signature::from_bytes(&sig))
                .is_ok()
    }
}

/// Writes receipts with one key.
#[derive(Clone)]
pub struct ReceiptSigner {
    key: SigningKey,
}

impl fmt::Debug for ReceiptSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptSigner")
            .field("key", &"<REDACTED>")
            .finish()
    }
}

impl ReceiptSigner {
    /// Signs with `key`.
    #[must_use]
    pub fn new(key: SigningKey) -> Self {
        Self { key }
    }

    /// The key that checks these receipts.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Writes the receipt after `last`, or the first of a new chain. Returns it with its head.
    pub fn sign(
        &self,
        last: Option<&Head>,
        at: String,
        entry: Entry,
    ) -> Result<(Receipt, Head), ReceiptError> {
        let (chain, seq, prev) = match last {
            Some(last) => (last.chain, last.seq + 1, last.hash.clone()),
            None => (Uuid::new_v4(), 1, NO_PREVIOUS.to_owned()),
        };
        let body = serde_json::to_string(&Body {
            v: VERSION,
            chain,
            seq,
            prev,
            key: hex::encode(self.verifying_key().as_bytes()),
            at,
            kind: entry.kind,
            call_id: entry.call_id,
            facts: entry.facts,
            details: entry.details,
        })
        .map_err(|err| ReceiptError::Malformed(err.to_string()))?;
        let hash = hash_body(&body);
        let sig = hex::encode(self.key.sign(&signed_bytes(&body)).to_bytes());
        let head = Head {
            chain,
            seq,
            hash: hash.clone(),
        };
        Ok((Receipt { body, hash, sig }, head))
    }
}
