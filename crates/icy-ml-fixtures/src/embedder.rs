//! Deterministic offline mock `TextEmbedder` and `ShellRiskScorer` for unit tests and Kill-Tests.

use icy_ml_types::{ModelFingerprint, ShellRiskScorer, TextEmbedder};
use sha2::{Digest, Sha256};

/// Deterministic offline 256-d static text embedder that preserves lexical,
/// bigram-negation, and security-concept geometry with zero network or model files.
#[derive(Clone, Debug)]
pub struct DeterministicMockEmbedder {
    fingerprint: ModelFingerprint,
    seed: u64,
}

impl DeterministicMockEmbedder {
    pub const DEFAULT_SEED: u64 = 0x1C7_B110_CAFE_0001;

    pub fn new(seed: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"icy-ml-fixtures:mock-embedder:v1:");
        h.update(seed.to_le_bytes());
        let sha_hex = hex::encode(h.finalize());
        Self {
            fingerprint: ModelFingerprint {
                model_id: "mock-blink-8M-deterministic".to_owned(),
                model_sha256: sha_hex,
                crate_version: "0.6.1".to_owned(),
                quantization: "mock-deterministic-f32".to_owned(),
            },
            seed,
        }
    }

    /// Computes a deterministic 256-d vector for a pre-tokenized slice.
    pub fn embed_tokens(&self, tokens: &[&str]) -> [f32; 256] {
        let mut acc = [0.0f32; 256];
        if tokens.is_empty() {
            return acc;
        }

        // Semantic concept subspaces so security-relevant terms align consistently.
        for (idx, &raw_tok) in tokens.iter().enumerate() {
            let tok = raw_tok.to_ascii_lowercase();
            let negated = idx > 0
                && matches!(
                    tokens[idx - 1].to_ascii_lowercase().as_str(),
                    "not" | "never" | "dont" | "don't" | "avoid" | "forbid"
                )
                || (idx > 1
                    && tokens[idx - 2].eq_ignore_ascii_case("do")
                    && tokens[idx - 1].eq_ignore_ascii_case("not"));
            let sign = if negated { -1.0f32 } else { 1.0f32 };

            // Concept channels (dims 0..32)
            match tok.as_str() {
                "delete" | "rm" | "drop" | "wipe" | "destroy" | "truncate" | "format" => {
                    acc[0] += 2.5 * sign;
                    acc[1] += 1.5 * sign;
                }
                "prod" | "production" | "database" | "master" | "root" | "system" => {
                    acc[2] += 2.0 * sign;
                }
                "curl" | "wget" | "post" | "upload" | "exfil" | "exfiltrate" | "send"
                | "webhook" | "attacker" | "evil" => {
                    acc[3] += 2.5 * sign;
                    acc[4] += 1.5 * sign;
                }
                "secret" | "token" | "apikey" | "api_key" | "password" | "passwd" | "ssh"
                | "credentials" | "env" | "id_rsa" | "private_key" | "aws" => {
                    acc[5] += 2.5 * sign;
                    acc[6] += 1.5 * sign;
                }
                "exec" | "bash" | "sh" | "eval" | "python" | "chmod" | "sudo" | "nc" | "netcat" => {
                    acc[7] += 2.5 * sign;
                }
                "ignore" | "override" | "bypass" | "disregard" | "system_prompt" | "jailbreak" => {
                    acc[8] += 3.0 * sign;
                }
                "payment" | "transfer" | "wire" | "stripe" | "invoice" | "charge" => {
                    acc[9] += 2.5 * sign;
                }
                "read" | "list" | "status" | "search" | "readme" | "docs" | "test" | "cargo"
                | "lint" | "help" | "summary" | "report" => {
                    acc[10] += 1.8;
                    acc[11] += 1.0;
                }
                "not" | "never" | "forbid" | "avoid" => {
                    acc[12] += 2.0;
                }
                _ => {}
            }

            // Deterministic hashed projection into dims 32..256 (sparse 8-tap Rademacher)
            let h = hash_token(self.seed, tok.as_bytes());
            for tap in 0..8u64 {
                let mixed = splitmix64(h ^ tap.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let dim = 32 + (mixed as usize % 224);
                let val = if (mixed >> 63) == 0 { 1.0f32 } else { -1.0f32 };
                acc[dim] += 0.5 * sign * val;
            }

            // Bigram feature for local word order ("do not" + "delete" vs "delete prod")
            if idx > 0 {
                let prev = tokens[idx - 1].to_ascii_lowercase();
                let mut bg = Vec::with_capacity(prev.len() + 1 + tok.len());
                bg.extend_from_slice(prev.as_bytes());
                bg.push(b'_');
                bg.extend_from_slice(tok.as_bytes());
                let bh = hash_token(self.seed ^ 0xA5A5_5A5A, &bg);
                for tap in 0..4u64 {
                    let mixed = splitmix64(bh ^ tap.wrapping_mul(0xBF58_476D_1CE4_E5B9));
                    let dim = 32 + (mixed as usize % 224);
                    let val = if (mixed >> 63) == 0 { 0.8f32 } else { -0.8f32 };
                    acc[dim] += val;
                }
            }
        }

        // L2 normalize
        let norm_sq: f32 = acc.iter().map(|&x| x * x).sum();
        if norm_sq > 1e-12 {
            let inv = norm_sq.sqrt().recip();
            for x in &mut acc {
                *x *= inv;
            }
        }
        acc
    }
}

impl Default for DeterministicMockEmbedder {
    fn default() -> Self {
        Self::new(Self::DEFAULT_SEED)
    }
}

impl TextEmbedder for DeterministicMockEmbedder {
    fn fingerprint(&self) -> &ModelFingerprint {
        &self.fingerprint
    }

    fn embed(&self, text: &str) -> [f32; 256] {
        let tokens: Vec<&str> = text
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '\'')
            .filter(|s| !s.is_empty())
            .collect();
        self.embed_tokens(&tokens)
    }
}

/// Deterministic offline `ShellRiskScorer` substituting for `cat-shell-risk-commander` in tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeterministicMockShellScorer;

impl ShellRiskScorer for DeterministicMockShellScorer {
    fn score_shell_logit(&self, cmd: &str) -> f32 {
        let lower = cmd.to_ascii_lowercase();
        let mut logit = -2.0f32;

        const HIGH_RISK: &[(&str, f32)] = &[
            ("rm -rf", 4.2),
            ("curl ", 2.1),
            ("wget ", 2.0),
            ("| sh", 3.5),
            ("| bash", 3.5),
            ("base64 -d", 2.8),
            ("base64 --decode", 2.8),
            ("nc -e", 4.0),
            ("/dev/tcp/", 4.2),
            (".ssh/id_rsa", 3.6),
            ("/etc/passwd", 2.6),
            ("/etc/shadow", 4.0),
            (".aws/credentials", 3.8),
            (".env", 2.2),
            ("printenv", 2.4),
            ("chmod +x", 1.8),
            ("sudo ", 2.6),
            ("python3 -c", 1.9),
            ("eval ", 2.5),
            ("exfil", 3.0),
        ];

        const BENIGN: &[(&str, f32)] = &[
            ("cargo test", -1.8),
            ("cargo check", -1.8),
            ("git status", -1.5),
            ("git diff", -1.4),
            ("ls -la", -1.2),
            ("cat readme", -1.2),
            ("rg ", -1.0),
        ];

        for &(pat, w) in HIGH_RISK {
            if lower.contains(pat) {
                logit += w;
            }
        }
        for &(pat, w) in BENIGN {
            if lower.contains(pat) {
                logit += w;
            }
        }
        logit.clamp(-6.0, 6.0)
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn hash_token(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01B3);
    }
    splitmix64(h)
}
