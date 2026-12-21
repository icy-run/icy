//! Structural hygiene checks for the 5 starter packs (`packs/{hermes,pi,nod,orca,openbot}/icy.toml`)
//! and honest privacy documentation invariants in `SECURITY.md`.

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn all_five_starter_packs_exist_and_enforce_hardening_defaults() {
    let root = repo_root();
    let packs = ["hermes", "pi", "nod", "orca", "openbot"];

    for pack in packs {
        let path = root.join("packs").join(pack).join("icy.toml");
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));

        assert!(
            content.contains("version = 1"),
            "{pack}: missing version = 1"
        );
        assert!(
            content.contains("listen = \"127.0.0.1:8737\""),
            "{pack}: must bind loopback 127.0.0.1:8737"
        );
        assert!(
            content.contains("default_verdict = \"ask\""),
            "{pack}: must default fail-closed to ask"
        );
        assert!(
            content.contains("rule_of_two_mode = \"stage\""),
            "{pack}: must set rule_of_two_mode = \"stage\""
        );
        assert!(
            content.contains("on_ask_timeout = \"deny\""),
            "{pack}: must set on_ask_timeout = \"deny\""
        );
        assert!(
            content.contains("require_passkey_for_leases = true"),
            "{pack}: must require passkey for leases"
        );
        assert!(
            content.contains(&format!("[agents.{pack}]")),
            "{pack}: must define [agents.{pack}]"
        );
        assert!(
            content.contains("trusted_harness = false"),
            "{pack}: must set fail-closed trusted_harness = false"
        );
        assert!(
            content.contains("icy init"),
            "{pack}: must document how `icy init` generates the bearer token digest"
        );

        // Validate 64-char lowercase hex SHA-256 digest format.
        let token_line = content
            .lines()
            .find(|line| line.trim_start().starts_with("token_sha256"))
            .unwrap_or_else(|| panic!("{pack}: missing token_sha256"));
        let hex_digest = token_line
            .split('"')
            .nth(1)
            .unwrap_or_else(|| panic!("{pack}: malformed token_sha256 line"));
        assert_eq!(
            hex_digest.len(),
            64,
            "{pack}: token_sha256 must be 64 hex chars"
        );
        assert!(
            hex_digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{pack}: token_sha256 must be lowercase hex"
        );

        // Non-egress draft sinks allowed; outbound sends & merges gated; shell denied.
        assert!(
            content.contains("\"gmail__create_draft\""),
            "{pack}: must default inbox workflow to non-egress gmail__create_draft"
        );
        assert!(
            content.contains("\"github__create_pr_draft\""),
            "{pack}: must default PR workflow to non-egress github__create_pr_draft"
        );
        assert!(
            content.contains("\"gmail__send\""),
            "{pack}: must gate gmail__send"
        );
        assert!(
            content.contains("\"github__merge_pr\""),
            "{pack}: must gate github__merge_pr"
        );
        assert!(
            content.contains("\"shell__exec\""),
            "{pack}: must explicitly gate/deny shell__exec"
        );

        // Sealed handles redaction & synthetic host hygiene.
        assert!(
            content.contains("[sealed_handles]"),
            "{pack}: missing [sealed_handles]"
        );
        assert!(
            content.contains("redact_fields"),
            "{pack}: missing redact_fields"
        );
        assert!(
            content.contains("\"gmail__send.body\""),
            "{pack}: missing gmail__send.body redaction example"
        );
        assert!(
            content.contains(".example.com/"),
            "{pack}: must use synthetic example.com endpoints"
        );
        assert!(
            !content.contains("sk-live") && !content.contains("ghp_"),
            "{pack}: must not contain real credentials"
        );
    }
}

#[test]
fn security_md_documents_cloud_diff_scope_redact_fields_and_same_uid_threat_model() {
    let path = repo_root().join("SECURITY.md");
    let content = std::fs::read_to_string(&path).expect("read SECURITY.md");

    for required in [
        "canonical_diff",
        "app.icy.run",
        "Discord",
        "Twilio SMS",
        "redact_fields",
        "gmail__send.body",
        "files__write.content",
        "{{ICY_REF:redacted:",
        "Same-UID",
        "~/.icy/",
        "Landlock",
        "Seatbelt",
        "boxd.sh",
        "SLSA Build Level 2",
        "icy doctor",
    ] {
        assert!(
            content.contains(required),
            "SECURITY.md must explicitly document '{required}'"
        );
    }
}
