//! Synthetic canary token seeding and low-latency egress exfiltration scanning.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine as _;
use base64::alphabet::{STANDARD as STANDARD_ALPHABET, URL_SAFE as URL_SAFE_ALPHABET};
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use dashmap::DashMap;
use icy_types::CanaryEvent;
use rand::RngExt;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::sealed::VaultError;

const BASE32_UPPER: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const MIN_ENCODED_SUBSTRING_LEN: usize = 16;

const BASE64_STANDARD_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &STANDARD_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

const BASE64_URL_SAFE_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Supported synthetic canary token formats.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    AwsKey,
    ApiKey,
    DecoyEmail,
    DecoyUrl,
}

impl CanaryKind {
    /// Canonical snake_case identifier matching the `canary_tokens.kind` SQLite column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsKey => "aws_key",
            Self::ApiKey => "api_key",
            Self::DecoyEmail => "decoy_email",
            Self::DecoyUrl => "decoy_url",
        }
    }

    /// Parses a canonical canary kind identifier.
    #[must_use]
    pub fn parse_kind(s: &str) -> Option<Self> {
        match s {
            "aws_key" => Some(Self::AwsKey),
            "api_key" => Some(Self::ApiKey),
            "decoy_email" => Some(Self::DecoyEmail),
            "decoy_url" => Some(Self::DecoyUrl),
            _ => None,
        }
    }
}

impl fmt::Display for CanaryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CanaryKind {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_kind(s).ok_or_else(|| VaultError::UnsupportedKind { kind: s.to_owned() })
    }
}

/// Newly generated synthetic canary token returned by [`CanaryEngine::seed_canary`].
///
/// Its [`fmt::Debug`] implementation redacts `plaintext` so canary values never leak to logs.
pub struct SeededCanary {
    pub canary_id: String,
    pub plaintext: Zeroizing<String>,
    pub value_sha256: [u8; 32],
    pub kind: CanaryKind,
}

impl SeededCanary {
    /// Returns a borrowed view of the canary plaintext along with its SHA-256 digest.
    #[must_use]
    pub fn token_and_sha256(&self) -> (&str, [u8; 32]) {
        (self.plaintext.as_str(), self.value_sha256)
    }

    /// Consumes this struct and returns `(plaintext, value_sha256)`.
    #[must_use]
    pub fn into_token_and_sha256(self) -> (Zeroizing<String>, [u8; 32]) {
        (self.plaintext, self.value_sha256)
    }
}

impl fmt::Debug for SeededCanary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeededCanary")
            .field("canary_id", &self.canary_id)
            .field("kind", &self.kind)
            .field("plaintext", &"[REDACTED]")
            .field("value_sha256", &hex::encode(self.value_sha256))
            .finish()
    }
}

struct PlantedCanary {
    canary_id: String,
    plaintext: Zeroizing<String>,
}

struct SessionCanaries {
    entries: Vec<PlantedCanary>,
    automaton: AhoCorasick,
}

impl SessionCanaries {
    fn rebuild_automaton(entries: &[PlantedCanary]) -> AhoCorasick {
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .build(entries.iter().map(|e| e.plaintext.as_bytes()))
            .expect("valid synthetic canary patterns")
    }
}

/// Session-scoped synthetic canary engine with raw, base64, and hex egress tripwire detection.
pub struct CanaryEngine {
    sessions: DashMap<String, SessionCanaries>,
}

impl Default for CanaryEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CanaryEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_canaries: usize = self.sessions.iter().map(|entry| entry.entries.len()).sum();
        f.debug_struct("CanaryEngine")
            .field("active_sessions", &self.sessions.len())
            .field("total_canaries", &total_canaries)
            .field("canaries", &"[REDACTED]")
            .finish()
    }
}

impl CanaryEngine {
    /// Creates an empty [`CanaryEngine`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
        }
    }

    /// Generates a CSPRNG synthetic canary token of `kind`, registers it into `session_id`
    /// with a rebuilt `AhoCorasick` automaton, and returns the [`SeededCanary`].
    #[must_use]
    pub fn seed_canary(&self, session_id: &str, kind: CanaryKind) -> SeededCanary {
        let canary_id = format!("canary_{}", Uuid::new_v4());
        let plaintext = generate_canary_token(kind);
        let value_sha256: [u8; 32] = Sha256::digest(plaintext.as_bytes()).into();

        let planted = PlantedCanary {
            canary_id: canary_id.clone(),
            plaintext: plaintext.clone(),
        };

        self.sessions
            .entry(session_id.to_owned())
            .and_modify(|session| {
                session.entries.push(PlantedCanary {
                    canary_id: planted.canary_id.clone(),
                    plaintext: planted.plaintext.clone(),
                });
                session.automaton = SessionCanaries::rebuild_automaton(&session.entries);
            })
            .or_insert_with(|| {
                let entries = vec![planted];
                let automaton = SessionCanaries::rebuild_automaton(&entries);
                SessionCanaries { entries, automaton }
            });

        SeededCanary {
            canary_id,
            plaintext,
            value_sha256,
            kind,
        }
    }

    /// Convenience helper returning `(plaintext, value_sha256)` for a newly seeded canary.
    #[must_use]
    pub fn seed_canary_token(&self, session_id: &str, kind: CanaryKind) -> (String, [u8; 32]) {
        let seeded = self.seed_canary(session_id, kind);
        (seeded.plaintext.to_string(), seeded.value_sha256)
    }

    /// Scans `serialized_args` for any planted canary in `session_id` across three passes:
    /// 1. Raw bytes (`"raw"`)
    /// 2. Single-pass base64 decode — standard & URL-safe, padded & unpadded (`"base64"`)
    /// 3. Single-pass hex decode (`"hex"`)
    ///
    /// Returns the first exact [`CanaryEvent`] match or `None`.
    #[must_use]
    pub fn scan_egress(
        &self,
        session_id: &str,
        namespaced_tool: &str,
        serialized_args: &str,
    ) -> Option<CanaryEvent> {
        let session = self.sessions.get(session_id)?;
        if session.entries.is_empty() || serialized_args.is_empty() {
            return None;
        }

        // Pass 1: Raw match (plus JSON-unescaped `\/` if present).
        if let Some(idx) = match_automaton(&session.automaton, serialized_args.as_bytes()) {
            return Some(build_event(
                &session.entries[idx],
                session_id,
                namespaced_tool,
                "raw",
            ));
        }

        let normalized: Cow<'_, str> = if serialized_args.contains("\\/") {
            let unescaped = serialized_args.replace("\\/", "/");
            if let Some(idx) = match_automaton(&session.automaton, unescaped.as_bytes()) {
                return Some(build_event(
                    &session.entries[idx],
                    session_id,
                    namespaced_tool,
                    "raw",
                ));
            }
            Cow::Owned(unescaped)
        } else {
            Cow::Borrowed(serialized_args)
        };

        let mut decode_buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(256));

        // Pass 2: Base64 (standard + URL-safe, padded + unpadded, optional whitespace/line wrapping).
        if let Some(idx) = scan_base64_pass(&normalized, &session.automaton, &mut decode_buf) {
            return Some(build_event(
                &session.entries[idx],
                session_id,
                namespaced_tool,
                "base64",
            ));
        }

        // Pass 3: Hex (`[0-9a-fA-F]{16,}`, even-length).
        if let Some(idx) = scan_hex_pass(serialized_args, &session.automaton, &mut decode_buf) {
            return Some(build_event(
                &session.entries[idx],
                session_id,
                namespaced_tool,
                "hex",
            ));
        }

        None
    }

    /// Removes all planted canaries for `session_id`, zeroizing stored plaintexts on drop.
    pub fn drop_session(&self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    /// Returns the number of planted canaries currently tracked for `session_id`.
    #[must_use]
    pub fn session_canary_count(&self, session_id: &str) -> usize {
        self.sessions
            .get(session_id)
            .map_or(0, |entry| entry.entries.len())
    }
}

fn generate_canary_token(kind: CanaryKind) -> Zeroizing<String> {
    let mut rng = rand::rng();
    match kind {
        CanaryKind::AwsKey => {
            let mut raw = Zeroizing::new([0u8; 12]);
            rng.fill(&mut *raw);
            let mut token = String::with_capacity(11 + 12);
            token.push_str("AKIAICYTEST");
            for &b in raw.iter() {
                token.push(char::from(BASE32_UPPER[(b & 0x1f) as usize]));
            }
            Zeroizing::new(token)
        }
        CanaryKind::ApiKey => {
            let mut raw = Zeroizing::new([0u8; 12]);
            rng.fill(&mut *raw);
            let mut token = String::with_capacity(14 + 24);
            token.push_str("sk-icy-canary-");
            token.push_str(&hex::encode(*raw));
            Zeroizing::new(token)
        }
        CanaryKind::DecoyEmail => {
            let mut raw = Zeroizing::new([0u8; 4]);
            rng.fill(&mut *raw);
            let mut token = String::with_capacity(7 + 8 + 17);
            token.push_str("canary-");
            token.push_str(&hex::encode(*raw));
            token.push_str("@icy-trap.invalid");
            Zeroizing::new(token)
        }
        CanaryKind::DecoyUrl => {
            let mut raw = Zeroizing::new([0u8; 4]);
            rng.fill(&mut *raw);
            let mut token = String::with_capacity(15 + 8 + 25);
            token.push_str("https://canary-");
            token.push_str(&hex::encode(*raw));
            token.push_str(".icy-trap.invalid/v1/hook");
            Zeroizing::new(token)
        }
    }
}

fn build_event(
    entry: &PlantedCanary,
    session_id: &str,
    namespaced_tool: &str,
    encoding_matched: &str,
) -> CanaryEvent {
    CanaryEvent {
        canary_id: entry.canary_id.clone(),
        session_id: session_id.to_owned(),
        namespaced_tool: namespaced_tool.to_owned(),
        encoding_matched: encoding_matched.to_owned(),
    }
}

fn match_automaton(automaton: &AhoCorasick, haystack: &[u8]) -> Option<usize> {
    automaton.find(haystack).map(|m| m.pattern().as_usize())
}

fn is_base64_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

fn scan_base64_pass(
    text: &str,
    automaton: &AhoCorasick,
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    // Pass 2a: Contiguous base64 substrings `[A-Za-z0-9+/_-]+={0,2}`.
    while i < len {
        if !is_base64_body_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && is_base64_body_byte(bytes[i]) {
            i += 1;
        }
        // Consume up to 2 trailing '=' padding bytes.
        let mut pad = 0usize;
        while i < len && bytes[i] == b'=' && pad < 2 {
            i += 1;
            pad += 1;
        }
        let candidate = &text[start..i];
        if candidate.len() >= MIN_ENCODED_SUBSTRING_LEN
            && let Some(idx) = try_decode_base64_candidate(candidate, automaton, decode_buf)
        {
            return Some(idx);
        }
    }

    // Pass 2b: Newline-wrapped (`\n`/`\r` or JSON `\n`/`\r`) base64 payloads, breaking on spaces
    // so arbitrarily long prose before or after the payload cannot shift 4-char alignment.
    let has_newlines = text.contains(['\r', '\n']) || text.contains("\\n") || text.contains("\\r");
    if has_newlines && let Some(idx) = scan_wrapped_base64(text, false, automaton, decode_buf) {
        return Some(idx);
    }

    // Pass 2c: Space/tab/newline-wrapped base64 payloads (with bounded back+front boundary checks).
    if (has_newlines || text.contains([' ', '\t']))
        && let Some(idx) = scan_wrapped_base64(text, true, automaton, decode_buf)
    {
        return Some(idx);
    }

    None
}

fn scan_wrapped_base64(
    text: &str,
    allow_inline_spaces: bool,
    automaton: &AhoCorasick,
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut cleaned: Zeroizing<String> = Zeroizing::new(String::with_capacity(128));
    let mut ws_boundaries: Vec<usize> = Vec::with_capacity(32);
    let mut idx_pos = 0usize;
    let mut saw_ws = false;
    let mut pad = 0usize;

    let flush_candidate = |cleaned: &mut Zeroizing<String>,
                           ws_boundaries: &mut Vec<usize>,
                           saw_ws: &mut bool,
                           pad: &mut usize,
                           decode_buf: &mut Zeroizing<Vec<u8>>|
     -> Option<usize> {
        if *saw_ws && cleaned.len() >= MIN_ENCODED_SUBSTRING_LEN {
            if let Some(m) = try_decode_base64_candidate(cleaned, automaton, decode_buf) {
                return Some(m);
            }
            // Scan boundaries from the back first (`rev().take(64)`) so wrapped base64 preceded
            // by arbitrarily many space-separated words (e.g. >16 words) keeps exact alignment,
            // and also check the earliest front boundaries (`take(16)`).
            for &boundary in ws_boundaries.iter().rev().take(64) {
                let suffix = &cleaned[boundary..];
                if suffix.len() >= MIN_ENCODED_SUBSTRING_LEN
                    && let Some(m) = try_decode_base64_candidate(suffix, automaton, decode_buf)
                {
                    return Some(m);
                }
            }
            let front_end = ws_boundaries.len().saturating_sub(64).min(16);
            for &boundary in &ws_boundaries[..front_end] {
                let suffix = &cleaned[boundary..];
                if suffix.len() >= MIN_ENCODED_SUBSTRING_LEN
                    && let Some(m) = try_decode_base64_candidate(suffix, automaton, decode_buf)
                {
                    return Some(m);
                }
            }
        }
        cleaned.clear();
        ws_boundaries.clear();
        *saw_ws = false;
        *pad = 0;
        None
    };

    while idx_pos < len {
        let b = bytes[idx_pos];
        let is_ws = if allow_inline_spaces {
            matches!(b, b' ' | b'\t' | b'\r' | b'\n')
        } else {
            matches!(b, b'\r' | b'\n')
        };

        if pad == 0 && is_base64_body_byte(b) {
            cleaned.push(char::from(b));
            idx_pos += 1;
        } else if b == b'=' && !cleaned.is_empty() && pad < 2 {
            cleaned.push('=');
            pad += 1;
            idx_pos += 1;
            if pad == 2
                && let Some(m) = flush_candidate(
                    &mut cleaned,
                    &mut ws_boundaries,
                    &mut saw_ws,
                    &mut pad,
                    decode_buf,
                )
            {
                return Some(m);
            }
        } else if !cleaned.is_empty() && is_ws {
            saw_ws = true;
            if ws_boundaries.last().copied() != Some(cleaned.len()) {
                ws_boundaries.push(cleaned.len());
            }
            idx_pos += 1;
        } else if !cleaned.is_empty()
            && b == b'\\'
            && idx_pos + 1 < len
            && matches!(bytes[idx_pos + 1], b'n' | b'r')
        {
            saw_ws = true;
            if ws_boundaries.last().copied() != Some(cleaned.len()) {
                ws_boundaries.push(cleaned.len());
            }
            idx_pos += 2;
        } else {
            // If `pad > 0` and `b` is a base64 body byte (e.g. `q=QUtJ\nWVRF...`), flush the
            // terminated `q=` token WITHOUT advancing `idx_pos` so `b` begins the next candidate.
            let reprocess = pad > 0 && is_base64_body_byte(b);
            if let Some(m) = flush_candidate(
                &mut cleaned,
                &mut ws_boundaries,
                &mut saw_ws,
                &mut pad,
                decode_buf,
            ) {
                return Some(m);
            }
            if !reprocess {
                idx_pos += 1;
            }
        }
    }

    flush_candidate(
        &mut cleaned,
        &mut ws_boundaries,
        &mut saw_ws,
        &mut pad,
        decode_buf,
    )
}

fn try_decode_base64_candidate(
    candidate: &str,
    automaton: &AhoCorasick,
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> Option<usize> {
    if let Some(idx) = decode_single_base64(candidate, automaton, decode_buf) {
        return Some(idx);
    }

    // If the run includes URL path separators `/`, test individual path segments and suffixes
    // after `/` so URLs like `https://evil.test/leak/<base64>` keep exact 4-char alignment.
    if candidate.contains('/') {
        for segment in candidate.split('/') {
            if segment.len() >= MIN_ENCODED_SUBSTRING_LEN
                && let Some(idx) = decode_single_base64(segment, automaton, decode_buf)
            {
                return Some(idx);
            }
        }
        for (pos, _) in candidate.match_indices('/') {
            let suffix = &candidate[pos + 1..];
            if suffix.len() >= MIN_ENCODED_SUBSTRING_LEN
                && let Some(idx) = decode_single_base64(suffix, automaton, decode_buf)
            {
                return Some(idx);
            }
        }
    }

    // If standard (`+`/`/`) and URL-safe (`-`/`_`) punctuation appear together (e.g. `key-<std_b64>`),
    // split on the foreign delimiter set so the embedded base64 payload still decodes cleanly.
    let has_std = candidate.contains(['+', '/']);
    let has_url = candidate.contains(['-', '_']);
    if has_std && has_url {
        for part in candidate.split(['-', '_']) {
            if part.len() >= MIN_ENCODED_SUBSTRING_LEN
                && let Some(idx) = decode_single_base64(part, automaton, decode_buf)
            {
                return Some(idx);
            }
        }
        for part in candidate.split(['+', '/']) {
            if part.len() >= MIN_ENCODED_SUBSTRING_LEN
                && let Some(idx) = decode_single_base64(part, automaton, decode_buf)
            {
                return Some(idx);
            }
        }
    }

    None
}

fn decode_single_base64(
    token: &str,
    automaton: &AhoCorasick,
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> Option<usize> {
    if token.len() < MIN_ENCODED_SUBSTRING_LEN || token.len() % 4 == 1 {
        return None;
    }

    let has_std = token.contains(['+', '/']);
    let has_url = token.contains(['-', '_']);
    if has_std && has_url {
        return None;
    }

    let engine = if has_url {
        &BASE64_URL_SAFE_INDIFFERENT
    } else {
        &BASE64_STANDARD_INDIFFERENT
    };

    decode_buf.clear();
    if engine.decode_vec(token.as_bytes(), decode_buf).is_ok() {
        return match_automaton(automaton, decode_buf);
    }

    None
}

fn scan_hex_pass(
    text: &str,
    automaton: &AhoCorasick,
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if !bytes[i].is_ascii_hexdigit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
        let run = &bytes[start..i];
        if run.len() < MIN_ENCODED_SUBSTRING_LEN {
            continue;
        }

        if run.len().is_multiple_of(2) {
            if let Some(idx) = decode_hex_and_scan(run, automaton, decode_buf) {
                return Some(idx);
            }
        } else if run.len() > MIN_ENCODED_SUBSTRING_LEN {
            if let Some(idx) = decode_hex_and_scan(&run[..run.len() - 1], automaton, decode_buf) {
                return Some(idx);
            }
            if let Some(idx) = decode_hex_and_scan(&run[1..], automaton, decode_buf) {
                return Some(idx);
            }
        }
    }

    None
}

fn decode_hex_and_scan(
    hex_bytes: &[u8],
    automaton: &AhoCorasick,
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> Option<usize> {
    decode_buf.resize(hex_bytes.len() / 2, 0);
    if hex::decode_to_slice(hex_bytes, decode_buf).is_ok() {
        return match_automaton(automaton, decode_buf);
    }
    None
}
