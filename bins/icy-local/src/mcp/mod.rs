//! MCP protocol hardening modules for non-`tools/call` methods and response sanitization.

pub mod non_tool;

pub use crate::mcp::non_tool::{
    ClassifiedResourceUri, ConfinedFileResourceFetcher, DenyAllResourceFetcher,
    ERROR_CODE_ELICITATION_DENIED, ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE,
    ERROR_CODE_RESOURCE_READ_ASK, ERROR_CODE_RESOURCE_READ_CANON_DENIED,
    ERROR_CODE_RESOURCE_READ_DENIED, ERROR_CODE_SAMPLING_DENIED,
    ERROR_CODE_SAMPLING_SENSITIVE_DENIED, MCP_RESOURCES_READ_NAMESPACED, MCP_RESOURCES_READ_TOOL,
    MCP_RESOURCES_READ_UPSTREAM, METHOD_ELICITATION_CREATE, METHOD_RESOURCES_READ,
    METHOD_SAMPLING_CREATE_MESSAGE, NonToolContext, NonToolDenial, NonToolMcpGate,
    ResourceBlockKind, ResourceFetcher, ResourceReadOutcome, ResourceTaintReport,
    classify_resource_response_taint, evaluate_elicitation_create,
    evaluate_sampling_create_message, inspect_upstream_request, sanitize_mcp_value,
    sanitize_upstream_message, strip_untrusted_annotations, validate_and_classify_resource_uri,
};
