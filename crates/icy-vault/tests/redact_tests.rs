//! Wave H1 Worker 1 adversarial tests for canonical diff redaction (`crates/icy-vault/src/redact.rs`).
//!
//! Asserts zero plaintext leakage in serialized `CanonicalDiff` JSON across:
//! - Exact tool.field rules (`gmail__send.body`, `files__write.content`)
//! - Wildcard tool rules (`*.password`, `*__send.body`)
//! - Nested objects, arrays (`items[].secret`), and bare field rules
//! - Case-variation and dotted-key smuggling bypass attempts
//! - Deterministic `{{ICY_REF:redacted:<sha256_prefix>}}` tokens + `byte_len` & `sha256` previews
//! - Composition with `SealedVault` and fail-closed invalid rule rejection.

use icy_types::{CanonicalDiff, CanonicalPath, CanonicalUrl};
use icy_vault::{
    DiffRedactor, REDACTED_TOKEN_PREFIX, RedactionKey, RedactionMode, SealedVault, VaultError,
    redact_canonical_diff, redact_canonical_diff_with_vault,
};
use serde_json::json;
use sha2::{Digest, Sha256};

fn sample_diff(upstream: &str, tool: &str, canonical_args: serde_json::Value) -> CanonicalDiff {
    CanonicalDiff {
        namespaced_tool: format!("{upstream}__{tool}"),
        upstream: upstream.to_owned(),
        tool: tool.to_owned(),
        canonical_args,
        resolved_paths: Vec::new(),
        resolved_urls: Vec::new(),
        money: None,
    }
}

fn key() -> RedactionKey {
    RedactionKey::new([7; 32])
}

#[test]
fn redact_exact_tool_fields_zero_plaintext_leak_with_metadata() {
    let secret_body = "Confidential board merger memo: wire $0 synthetic payload to example.com";
    let diff = sample_diff(
        "gmail",
        "send",
        json!({
            "to": "alice@example.com",
            "subject": "Quarterly update",
            "body": secret_body
        }),
    );

    let rules = vec![
        "gmail__send.body".to_owned(),
        "files__write.content".to_owned(),
    ];
    let redacted = redact_canonical_diff(&diff, &rules, &key()).expect("redact diff");

    assert!(redacted.is_redacted());
    assert_eq!(redacted.redacted_count(), 1);

    let expected_sha = redacted.redactions[0].sha256.clone();
    let expected_token = format!("{REDACTED_TOKEN_PREFIX}{}}}}}", &expected_sha[..16]);

    // A plain hash could be guessed for a short value, so the shown one needs the device key.
    let plain_sha = hex::encode(Sha256::digest(secret_body.as_bytes()));
    let shown = serde_json::to_string(&redacted.diff).expect("serialize");
    assert!(!shown.contains(&plain_sha[..16]));
    let other_device =
        redact_canonical_diff(&diff, &rules, &RedactionKey::new([8; 32])).expect("redact");
    assert_ne!(other_device.redactions[0].sha256, expected_sha);

    assert_eq!(redacted.redactions[0].json_path, "$.body");
    assert_eq!(redacted.redactions[0].matched_rule, "gmail__send.body");
    assert_eq!(redacted.redactions[0].byte_len, secret_body.len());
    assert_eq!(redacted.redactions[0].token, expected_token);

    // Non-redacted fields remain intact.
    assert_eq!(redacted.diff.canonical_args["to"], "alice@example.com");
    assert_eq!(redacted.diff.canonical_args["subject"], "Quarterly update");

    // Structured preview metadata is embedded in canonical_args.
    let body_preview = &redacted.diff.canonical_args["body"];
    assert_eq!(body_preview["redacted"], true);
    assert_eq!(body_preview["token"], expected_token);
    assert_eq!(body_preview["byte_len"], secret_body.len() as u64);
    assert_eq!(body_preview["sha256"], expected_sha);

    // Zero-leak assertion across the entire serialized CanonicalDiff JSON!
    let serialized = serde_json::to_string(&redacted.diff).expect("serialize diff");
    assert!(
        !serialized.contains(secret_body),
        "plaintext body must NEVER appear in serialized CanonicalDiff"
    );
    assert!(!serialized.contains("board merger memo"));
    assert!(serialized.contains(&expected_token));
}

#[test]
fn hiding_a_path_or_address_hides_its_resolved_form_too() {
    let path = |name: &str| CanonicalPath {
        original: name.to_owned(),
        canonical: format!("/work/{name}"),
        root: "/work".to_owned(),
        verified_beneath_root: true,
    };
    let url = |host: &str| CanonicalUrl {
        original: format!("https://{host}/a"),
        normalized: format!("https://{host}/a"),
        scheme: "https".to_owned(),
        host_ascii: host.to_owned(),
        registrable_domain: Some(host.to_owned()),
        port: 443,
        resolved_ips: vec!["203.0.113.9".to_owned()],
    };
    let mut diff = sample_diff(
        "files",
        "sync",
        json!({
            "from": "shown.txt",
            "to": "private-name.txt",
            "source": "https://shown.example/a",
            "hook": { "url": "https://private.example/a" }
        }),
    );
    diff.resolved_paths = vec![path("shown.txt"), path("private-name.txt")];
    diff.resolved_urls = vec![url("shown.example"), url("private.example")];

    let rules = ["files__sync.to".to_owned(), "files__sync.hook".to_owned()];
    let hidden = redact_canonical_diff(&diff, &rules, &key())
        .expect("redact")
        .diff;
    let text = serde_json::to_string(&hidden).expect("serialize");
    assert!(!text.contains("private"), "{text}");
    assert_eq!(hidden.resolved_paths, [path("shown.txt")]);
    assert_eq!(hidden.resolved_urls, [url("shown.example")]);

    // A hidden name that is part of a visible word stays hidden.
    let mut short = sample_diff("files", "sync", json!({ "from": "monkey", "to": "key" }));
    short.resolved_paths = vec![path("key")];
    let short = redact_canonical_diff(&short, &rules, &key()).expect("redact");
    assert!(short.diff.resolved_paths.is_empty());

    // With nothing to hide, nothing changes.
    let same = redact_canonical_diff(&diff, &["other".to_owned()], &key()).expect("redact");
    assert_eq!(same.diff, diff);
}

#[test]
fn redact_wildcard_nested_objects_arrays_and_bare_fields() {
    let pw1 = "Hunter2SyntheticPasswordOne!";
    let pw2 = "Hunter2SyntheticPasswordTwo!";
    let auth_hdr = "Bearer synthetic-header-token-99887766";
    let nested_content = "PRIVATE_FILE_SOURCE_BYTES_XYZ";

    let diff = sample_diff(
        "api",
        "batch_call",
        json!({
            "endpoint": "https://api.example.com/v1/sync",
            "headers": {
                "Authorization": auth_hdr,
                "Accept": "application/json"
            },
            "accounts": [
                { "user": "u1", "credentials": { "password": pw1 } },
                { "user": "u2", "credentials": { "password": pw2 } }
            ],
            "payload": {
                "content": nested_content
            }
        }),
    );

    let rules = vec![
        "*.password".to_owned(),
        "api__batch_call.headers.authorization".to_owned(),
        "content".to_owned(),
    ];
    let redacted = redact_canonical_diff(&diff, &rules, &key()).expect("redact nested");
    assert_eq!(redacted.redacted_count(), 4);

    let serialized = serde_json::to_string(&redacted.diff).expect("serialize");
    for forbidden in [pw1, pw2, auth_hdr, nested_content] {
        assert!(
            !serialized.contains(forbidden),
            "plaintext '{forbidden}' leaked into serialized CanonicalDiff: {serialized}"
        );
    }

    // Non-sensitive fields preserved
    assert_eq!(
        redacted.diff.canonical_args["endpoint"],
        "https://api.example.com/v1/sync"
    );
    assert_eq!(
        redacted.diff.canonical_args["headers"]["Accept"],
        "application/json"
    );
    assert_eq!(redacted.diff.canonical_args["accounts"][0]["user"], "u1");
}

#[test]
fn redact_defeats_dotted_key_smuggling_and_case_bypass_and_structured_values() {
    let smuggled = "SMUGGLED_SECRET_VALUE_9911";
    let structured_secret = "NESTED_ARRAY_SECRET_BLOB";

    let diff = sample_diff(
        "files",
        "write",
        json!({
            "path": "/workspace/app.txt",
            "CONTENT": {
                "chunks": [structured_secret, "MORE_PRIVATE_BYTES"],
                "encoding": "utf-8"
            },
            "meta.password": smuggled
        }),
    );

    let rules = vec![
        "files__write.content".to_owned(),
        "*.meta.password".to_owned(),
    ];
    let redacted = redact_canonical_diff(&diff, &rules, &key()).expect("redact bypass attempts");
    assert_eq!(redacted.redacted_count(), 2);

    let serialized = serde_json::to_string(&redacted.diff).expect("serialize");
    assert!(!serialized.contains(smuggled));
    assert!(!serialized.contains(structured_secret));
    assert!(!serialized.contains("MORE_PRIVATE_BYTES"));
    assert_eq!(redacted.diff.canonical_args["path"], "/workspace/app.txt");
}

#[test]
fn redact_is_deterministic_and_supports_token_only_mode() {
    let secret = "DeterministicPayload12345";
    let diff = sample_diff(
        "files",
        "write",
        json!({ "path": "a.txt", "content": secret }),
    );

    let redactor = DiffRedactor::new(["files__write.content"], key()).expect("redactor");
    let first = redactor.redact_diff(&diff);
    let second = redactor.redact_diff(&diff);
    assert_eq!(first, second, "redaction tokens must be deterministic");

    // TokenOnly mode replaces matched value directly with {{ICY_REF:redacted:...}} string.
    let token_only = DiffRedactor::new(["files__write.content"], key())
        .expect("redactor")
        .with_mode(RedactionMode::TokenOnly)
        .redact_diff(&diff);
    let val_str = token_only.diff.canonical_args["content"]
        .as_str()
        .expect("token string");
    assert!(val_str.starts_with(REDACTED_TOKEN_PREFIX));
    assert!(val_str.ends_with("}}"));
    assert_eq!(token_only.redactions[0].byte_len, secret.len());

    let serialized = serde_json::to_string(&token_only.diff).expect("serialize");
    assert!(!serialized.contains(secret));
}

/// The parts of a hidden value have room for a card number, a PIN or a 32-byte key.
#[test]
fn an_exact_copy_of_a_hidden_value_is_hidden_too() {
    let token = "{{ICY_REF:redacted:4929123456781234}}";
    let copy = json!({
        "byte_len": 482_193,
        "redacted": true,
        "sha256": "5ec2e7".repeat(10) + "abcd",
        "token": token,
    });
    for mode in [RedactionMode::StructuredPreview, RedactionMode::TokenOnly] {
        let redactor = DiffRedactor::new(["files__write.content"], key())
            .expect("redactor")
            .with_mode(mode);
        for written in [json!(token), copy.clone()] {
            let shown = redactor.redact_diff(&sample_diff(
                "files",
                "write",
                json!({ "content": written }),
            ));
            assert_eq!(shown.redacted_count(), 1);
            let text = shown.diff.canonical_args.to_string();
            for secret in ["4929123456781234", "482193", "5ec2e7"] {
                assert!(!text.contains(secret), "{text}");
            }
            // Another value never looks the same, and the same one always does.
            let other =
                redactor.redact_diff(&sample_diff("files", "write", json!({ "content": "x" })));
            assert_ne!(shown.diff.canonical_args, other.diff.canonical_args);
            let again = redactor.redact_diff(&sample_diff(
                "files",
                "write",
                json!({ "content": written }),
            ));
            assert_eq!(shown, again);
        }
    }
}

/// Copying the look doesn't take away what the owner is told about a path.
#[test]
fn a_path_that_looks_hidden_is_still_resolved_for_the_owner() {
    let link = "{{ICY_REF:redacted:4929123456781234}}";
    let mut diff = sample_diff("files", "write", json!({ "path": link, "content": "x" }));
    diff.resolved_paths = vec![CanonicalPath {
        original: link.to_owned(),
        canonical: "/work/notes.txt".to_owned(),
        root: "/work".to_owned(),
        verified_beneath_root: true,
    }];
    let redactor = DiffRedactor::new(["files__write.content"], key()).expect("redactor");
    assert_eq!(redactor.redact_diff(&diff).diff.resolved_paths.len(), 1);
}

/// A value isn't left as it is just because it looks hidden.
#[test]
fn a_value_that_looks_hidden_is_still_hidden() {
    let redactor = DiffRedactor::new(["files__write.content"], key()).expect("redactor");
    let real = redactor
        .redact_diff(&sample_diff("files", "write", json!({ "content": "x" })))
        .diff
        .canonical_args["content"]
        .clone();
    let with = |key: &str, value: serde_json::Value| {
        let mut fake = real.clone();
        fake[key] = value;
        fake
    };
    for fake in [
        with("say", json!("PRIVATE")),
        with("sha256", json!("PRIVATE")),
        with("token", json!("{{ICY_REF:redacted:PRIVATE}}")),
        json!("{{ICY_REF:redacted:PRIVATE}}"),
    ] {
        let shown =
            redactor.redact_diff(&sample_diff("files", "write", json!({ "content": fake })));
        assert_eq!(shown.redacted_count(), 1);
        assert!(!shown.diff.canonical_args.to_string().contains("PRIVATE"));
    }
}

#[test]
fn redact_composes_with_sealed_vault_for_unconfigured_secrets() {
    let vault = SealedVault::new();
    let body_text = "Confidential email body for example.com";
    let synthetic_api_key = "sk-synthetic1234567890abcdef";

    let diff = sample_diff(
        "gmail",
        "send",
        json!({
            "to": "ops@example.com",
            "subject": format!("Using key {synthetic_api_key}"),
            "body": body_text
        }),
    );

    let rules = vec!["gmail__send.body".to_owned()];
    let redacted = redact_canonical_diff_with_vault(&diff, &rules, &key(), &vault, "sess-redact-1")
        .expect("redact with vault");

    let serialized = serde_json::to_string(&redacted.diff).expect("serialize");
    assert!(!serialized.contains(body_text));
    assert!(!serialized.contains(synthetic_api_key));
    assert!(serialized.contains("{{ICY_REF:redacted:"));
    assert!(serialized.contains("{{ICY_REF:api_key_01}}"));
}

#[test]
fn redact_fails_closed_on_malformed_patterns() {
    for bad in [
        "",
        "   ",
        ".body",
        "gmail__send.",
        "gmail__send..body",
        "*",
        "gmail__send.body extra",
        "gmail__send.\nbody",
    ] {
        let err = DiffRedactor::new([bad], key());
        assert!(
            matches!(err, Err(VaultError::InvalidRedactionPattern { .. })),
            "expected malformed pattern '{bad:?}' to fail closed, got {err:?}"
        );
    }
}
