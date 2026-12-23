#![forbid(unsafe_code)]

//! Secret vault, opaque handle brokering, credential sealing, and canary tripwire detection
//! for `icy`.

pub mod canary;
pub mod redact;
pub mod sealed;

pub use crate::canary::{CanaryEngine, CanaryKind, SeededCanary};
pub use crate::redact::{
    DiffRedactor, REDACTED_TOKEN_PREFIX, RedactedDiff, RedactedField, RedactionKey, RedactionMode,
    redact_canonical_diff, redact_canonical_diff_with_vault,
};
pub use crate::sealed::{
    AllowedSinks, SUPPORTED_SECRET_KINDS, SealedVault, SecretKind, VaultError,
};
pub use icy_types::{CanaryEvent, SealedHandle};
