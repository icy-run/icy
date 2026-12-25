//! `[receipts]`: where the newest receipt is copied.

use serde::{Deserialize, Serialize};

use crate::ConfigError;
use crate::config::ENV_VAR_NAME_RE;

const fn default_interval_secs() -> u64 {
    300
}

/// `[receipts]` configuration section. icy signs receipts without it too. The copy is what shows
/// that someone cut or rewrote the whole log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptsConfig {
    /// Private GitHub repository to copy to, as `owner/name`. Only numbers and hashes go there.
    pub github_repo: String,
    /// Environment variable name holding a GitHub token that can write files in that repository
    /// and nothing else. Plaintext tokens are forbidden in `icy.toml`.
    pub token_env: String,
    /// Seconds between copies, 60 or more. Answers and freezes are copied within seconds.
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
}

impl ReceiptsConfig {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        let problem = if !is_repo(&self.github_repo) {
            "receipts.github_repo must look like owner/name"
        } else if !ENV_VAR_NAME_RE.is_match(&self.token_env) || looks_like_token(&self.token_env) {
            // The value isn't echoed: it may be a token, pasted by mistake.
            "receipts.token_env must be an environment variable name, never the token itself"
        } else if self.interval_secs < 60 {
            "receipts.interval_secs must be 60 or more"
        } else {
            return Ok(());
        };
        Err(ConfigError::Validation(problem.to_owned()))
    }
}

/// GitHub's tokens would pass as variable names.
fn looks_like_token(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]
        .iter()
        .any(|prefix| text.starts_with(prefix))
}

/// The name becomes part of a URL.
fn is_repo(name: &str) -> bool {
    let part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    name.split_once('/')
        .is_some_and(|(owner, repo)| part(owner) && part(repo))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mistakes_are_refused_without_repeating_a_token() {
        let good = ReceiptsConfig {
            github_repo: "ana/icy-receipts".to_owned(),
            token_env: "ICY_RECEIPTS_TOKEN".to_owned(),
            interval_secs: 300,
        };
        good.validate().expect("valid");
        for repo in ["ana", "ana/", "ana/../x", "ana/a/b", "ana/a?x", "../b"] {
            let bad = ReceiptsConfig {
                github_repo: repo.to_owned(),
                ..good.clone()
            };
            assert!(bad.validate().is_err(), "{repo}");
        }
        let pasted = ReceiptsConfig {
            token_env: "github_pat_11_secret".to_owned(),
            ..good.clone()
        };
        let err = pasted.validate().expect_err("a token").to_string();
        assert!(!err.contains("secret"));
        let often = ReceiptsConfig {
            interval_secs: 5,
            ..good
        };
        assert!(often.validate().is_err());
    }
}
