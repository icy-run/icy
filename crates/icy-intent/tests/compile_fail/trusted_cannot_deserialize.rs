use icy_intent::TrustedPromptInput;

fn main() {
    // Must fail to compile: TrustedPromptInput intentionally does NOT implement Deserialize,
    // preventing untrusted JSON payloads from bypassing sealed construction.
    let _forged: TrustedPromptInput = serde_json::from_str("{}").unwrap();
}
