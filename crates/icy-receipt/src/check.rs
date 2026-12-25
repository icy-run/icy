//! Checking a chain, one receipt at a time.

use std::collections::BTreeMap;

use serde::Serialize;
use uuid::Uuid;

use crate::{Body, Head, NO_PREVIOUS, Receipt, VERSION, VerifyingKey, hash_body};

/// Most problems kept word for word. The rest are only counted.
const MAX_LISTED: usize = 20;

/// What is wrong with a log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Problems {
    /// The first problems found.
    pub listed: Vec<String>,
    /// How many there are in all.
    pub total: u64,
}

impl Problems {
    /// Adds one.
    pub fn add(&mut self, problem: String) {
        if self.listed.len() < MAX_LISTED {
            self.listed.push(problem);
        }
        self.total += 1;
    }

    /// Whether nothing is wrong.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }
}

/// How far a chain reaches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainSummary {
    /// Receipts read.
    pub receipts: u64,
    /// The last receipt, if there is one.
    pub head: Option<Head>,
}

/// Checks receipts in the order they are stored.
#[derive(Debug)]
pub struct ChainChecker {
    trusted: Vec<VerifyingKey>,
    /// Copied heads still to be met, by receipt number.
    copied: BTreeMap<u64, Vec<Head>>,
    head: Option<Head>,
    receipts: u64,
}

impl ChainChecker {
    /// Accepts receipts signed by `trusted` keys only, and compares them with the `copied` heads.
    #[must_use]
    pub fn new(trusted: Vec<VerifyingKey>, copied: Vec<Head>) -> Self {
        let mut by_seq: BTreeMap<u64, Vec<Head>> = BTreeMap::new();
        for head in copied {
            by_seq.entry(head.seq).or_default().push(head);
        }
        Self {
            trusted,
            copied: by_seq,
            head: None,
            receipts: 0,
        }
    }

    /// Checks the next receipt. Returns what it says, if it can be read.
    pub fn next(&mut self, receipt: &Receipt, problems: &mut Problems) -> Option<Body> {
        self.receipts += 1;
        let expected = self.head.as_ref().map_or(1, |head| head.seq + 1);
        let body = match receipt.read() {
            Ok(body) => body,
            Err(err) => {
                problems.add(format!("Receipt {expected}: {err}."));
                // Go on from the hash it claims, so one bad receipt is reported once.
                if let Some(head) = &mut self.head {
                    head.seq = expected;
                    head.hash.clone_from(&receipt.hash);
                }
                return None;
            }
        };
        let seq = body.seq;

        if body.v != VERSION {
            problems.add(format!(
                "Receipt {seq}: format {} is newer than this version of icy.",
                body.v
            ));
        }
        if hash_body(&receipt.body) != receipt.hash {
            problems.add(format!("Receipt {seq} was changed after it was signed."));
        } else {
            let key = self
                .trusted
                .iter()
                .find(|key| hex::encode(key.as_bytes()) == body.key);
            match key {
                None => problems.add(format!(
                    "Receipt {seq} was signed with a key you don't trust: {}.",
                    body.key
                )),
                Some(key) if !receipt.signed_by(key) => {
                    problems.add(format!("Receipt {seq} has a false signature."));
                }
                Some(_) => {}
            }
        }

        if seq != expected {
            problems.add(match seq.checked_sub(expected) {
                Some(1) => format!("Receipt {expected} is missing."),
                Some(_) => format!("Receipts {expected} to {} are missing.", seq - 1),
                None => format!("Receipt {seq} is where receipt {expected} should be."),
            });
        } else {
            match &self.head {
                None if body.prev != NO_PREVIOUS => {
                    problems.add(format!("Receipt {seq} names an earlier receipt."));
                }
                Some(head) if head.chain != body.chain => {
                    problems.add(format!("Receipt {seq} belongs to another log."));
                }
                Some(head) if head.hash != body.prev => problems.add(format!(
                    "Receipt {seq} doesn't follow receipt {}: one of them was replaced.",
                    head.seq
                )),
                _ => {}
            }
        }

        if let Some(copies) = self.copied.get_mut(&seq) {
            let before = copies.len();
            copies.retain(|copy| copy.chain != body.chain || copy.hash != receipt.hash);
            let matched = copies.len() < before;
            copies.retain(|copy| copy.chain != body.chain);
            if copies.len() + usize::from(matched) < before {
                problems.add(format!("Receipt {seq} differs from its outside copy."));
            }
        }

        self.head = Some(Head {
            chain: body.chain,
            seq,
            hash: receipt.hash.clone(),
        });
        Some(body)
    }

    /// Call after the last receipt. Finds receipts cut off the end, and copies of other logs, apart
    /// from the `known` ones.
    pub fn finish(self, known: &[Uuid], problems: &mut Problems) -> ChainSummary {
        let chain = self.head.as_ref().map(|head| head.chain);
        let mut others: BTreeMap<Uuid, u64> = BTreeMap::new();
        let mut last_copied = None;
        for copy in self.copied.into_values().flatten() {
            if Some(copy.chain) == chain {
                last_copied = Some(copy.seq);
            } else {
                let last = others.entry(copy.chain).or_default();
                *last = copy.seq.max(*last);
            }
        }
        if let Some(copied) = last_copied {
            let last = self.head.as_ref().map_or(0, |head| head.seq);
            if copied > last {
                problems.add(format!(
                    "The log ends at receipt {last}, but the outside copy has receipt {copied}."
                ));
            }
        }
        for (other, last) in others {
            if !known.contains(&other) {
                problems.add(format!(
                    "The outside copy has an earlier log, {other}, with {last} receipts. This log \
                     isn't it, so it was deleted or replaced."
                ));
            }
        }
        ChainSummary {
            receipts: self.receipts,
            head: self.head,
        }
    }
}
