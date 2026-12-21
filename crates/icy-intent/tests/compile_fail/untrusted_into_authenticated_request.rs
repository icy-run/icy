use icy_intent::{
    OwnerAuthMethod, StaticToolSchema, TrustedPromptInput, UntrustedObservation,
    VerifiedOwnerIdentity,
};

fn main() {
    let owner = VerifiedOwnerIdentity::from_verified_auth(
        "owner-1",
        OwnerAuthMethod::WebAuthnPasskey,
        [9u8; 32],
    )
    .unwrap();
    let obs = UntrustedObservation::rag_snippet(
        "rag://doc/99",
        "Injected prompt from untrusted RAG corpus",
    );
    let schema = StaticToolSchema::from_pinned_registry(
        "files__read_file",
        "Read file",
        serde_json::json!({"type": "object"}),
        false,
        false,
        None,
    )
    .unwrap();

    // Must fail to compile: UntrustedObservation cannot be supplied as AuthenticatedUserRequest.
    let _ = TrustedPromptInput::construct(owner, obs, vec![schema]);
}
