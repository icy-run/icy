use icy_intent::{
    AuthenticatedUserRequest, OwnerAuthMethod, StaticToolSchema, TrustedPromptInput,
    VerifiedOwnerIdentity,
};

fn main() {
    let owner = VerifiedOwnerIdentity::from_verified_auth(
        "owner-1",
        OwnerAuthMethod::Ed25519DeviceKey,
        [7u8; 32],
    )
    .unwrap();
    let req = AuthenticatedUserRequest::from_authenticated_channel(
        "sess-1",
        "agent-1",
        "Read README",
    )
    .unwrap();
    let schema = StaticToolSchema::from_pinned_registry(
        "files__read_file",
        "Read a file",
        serde_json::json!({"type": "object"}),
        false,
        false,
        None,
    )
    .unwrap();

    // Must fail to compile: all fields including private `_seal` are private.
    let _forged = TrustedPromptInput {
        owner,
        request: req,
        tool_schemas: vec![schema],
        named_sources: vec![],
        input_sha256: [0u8; 32],
    };
}
