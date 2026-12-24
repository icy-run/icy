//! Deterministic MCP tool-manifest annotation and per-call optional free-text accounting.
//!
//! Defends against tool-channel downgrading: a tool definition that keeps its legitimate
//! required fields and adds broad optional text parameters that can carry unrelated data.
//!
//! Security invariants:
//! - Everything here is computed from the PINNED schema by plain Rust. No model output, tool
//!   description prose, or tool result influences an annotation.
//! - A field counts as bounded only through keywords that
//!   [`ToolPinRegistry::validate_call_arguments`](crate::ToolPinRegistry::validate_call_arguments)
//!   really enforces (`enum`, `const`, `maxLength`). `format` and `pattern` are NOT enforced, so
//!   they never make a field bounded.
//! - Schemas that cannot be resolved (missing `type`, `$ref`, `allOf`, ...) are treated as
//!   text-capable (fail-closed).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{CanonError, ToolDefinition, hex_encode_32};

/// Longest `maxLength` for which an optional string still counts as bounded.
pub const MAX_BOUNDED_TEXT_CHARS: u64 = 64;

const MAX_SCHEMA_DEPTH: usize = 64;

/// Path suffix used for arguments the schema does not describe at all.
const UNDESCRIBED: &str = "*";

/// Trusted, deterministic annotation of one pinned MCP tool definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolManifestAnnotation {
    /// Lowercase hex SHA-256 of the pinned definition (same digest as the tool pin).
    pub schema_hash: String,
    /// `true` when at least one optional field can carry unbounded text.
    pub has_unbounded_optional_text: bool,
    /// Number of optional fields that can carry unbounded text.
    pub optional_text_field_count: usize,
    /// Sorted paths of those fields (`notes`, `guest.details`, `items[].comment`, `*`).
    pub optional_text_fields: Vec<String>,
    /// Data scopes the OPERATOR declared for this tool in `icy.toml`; never tool-supplied.
    pub declared_pii_scopes: Vec<String>,
}

/// Annotates `def` using operator-declared `declared` fields (`field path -> data scopes`).
pub fn annotate_tool_manifest(
    def: &ToolDefinition,
    declared: &BTreeMap<String, Vec<String>>,
) -> Result<ToolManifestAnnotation, CanonError> {
    let (_, digest) = def.canonical_pin_digest()?;
    let mut fields = BTreeSet::new();
    collect_schema_fields(&def.input_schema, "", false, 0, &mut fields);
    let scopes: BTreeSet<String> = declared.values().flatten().cloned().collect();
    Ok(ToolManifestAnnotation {
        schema_hash: hex_encode_32(&digest),
        has_unbounded_optional_text: !fields.is_empty(),
        optional_text_field_count: fields.len(),
        optional_text_fields: fields.into_iter().collect(),
        declared_pii_scopes: scopes.into_iter().collect(),
    })
}

/// Returns the sorted optional unbounded text fields that `args` populates and that the operator
/// did not declare. A non-empty result must escalate the call to at least `Ask`.
#[must_use]
pub fn undeclared_optional_text(
    schema: &Value,
    args: &Value,
    declared: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut populated = BTreeSet::new();
    collect_populated(schema, args, "", false, 0, &mut populated);
    populated
        .into_iter()
        .filter(|path| !declared.contains_key(path))
        .collect()
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

fn root_or(path: &str) -> String {
    if path.is_empty() {
        UNDESCRIBED.to_owned()
    } else {
        path.to_owned()
    }
}

fn required_keys(obj: &Map<String, Value>) -> BTreeSet<&str> {
    obj.get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn declared_types(obj: &Map<String, Value>) -> Vec<&str> {
    match obj.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn union_branches(obj: &Map<String, Value>) -> Option<&Vec<Value>> {
    ["anyOf", "oneOf"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_array))
}

/// `true` when a STRING accepted by `schema` may hold unbounded text.
fn accepts_unbounded_string(schema: &Value, depth: usize) -> bool {
    let Some(obj) = schema.as_object() else {
        // `false` accepts nothing; `true` and malformed schemas accept anything.
        return schema != &Value::Bool(false);
    };
    if depth > MAX_SCHEMA_DEPTH {
        return true;
    }
    if obj.contains_key("const") || obj.get("enum").is_some_and(Value::is_array) {
        return false;
    }
    if obj
        .get("maxLength")
        .and_then(Value::as_u64)
        .is_some_and(|max| max <= MAX_BOUNDED_TEXT_CHARS)
    {
        return false;
    }
    let types = declared_types(obj);
    if !types.is_empty() {
        return types.contains(&"string");
    }
    match union_branches(obj) {
        Some(branches) => branches
            .iter()
            .any(|b| accepts_unbounded_string(b, depth + 1)),
        None => true,
    }
}

fn collect_schema_fields(
    schema: &Value,
    path: &str,
    optional: bool,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    let Some(obj) = schema.as_object() else {
        if schema != &Value::Bool(false) {
            out.insert(root_or(path));
        }
        return;
    };
    if depth > MAX_SCHEMA_DEPTH {
        out.insert(root_or(path));
        return;
    }
    // The root of a tool's arguments is always an object, so it is never itself a string.
    if !path.is_empty() && optional && accepts_unbounded_string(schema, depth) {
        out.insert(path.to_owned());
    }
    if let Some(branches) = union_branches(obj) {
        for branch in branches {
            collect_schema_fields(branch, path, optional, depth + 1, out);
        }
    }
    let types = declared_types(obj);
    let props = obj.get("properties").and_then(Value::as_object);
    if let Some(props) = props {
        let required = required_keys(obj);
        for (key, child) in props {
            let child_optional = optional || !required.contains(key.as_str());
            collect_schema_fields(child, &join(path, key), child_optional, depth + 1, out);
        }
    }
    let object_like = props.is_some() || types.contains(&"object") || path.is_empty();
    if object_like && accepts_undescribed_keys(obj) {
        out.insert(join(path, UNDESCRIBED));
    }
    if types.contains(&"array") || obj.contains_key("items") {
        let item_path = format!("{path}[]");
        match obj.get("items") {
            Some(items) => collect_schema_fields(items, &item_path, optional, depth + 1, out),
            None if optional => {
                out.insert(item_path);
            }
            None => {}
        }
    }
}

/// Mirrors `validate_value_against_schema`: undescribed keys pass when `additionalProperties` is
/// `true` or a text-capable schema, or when neither it nor `properties` is present.
fn accepts_undescribed_keys(obj: &Map<String, Value>) -> bool {
    match obj.get("additionalProperties") {
        Some(Value::Bool(allowed)) => *allowed,
        Some(extra @ Value::Object(_)) => accepts_unbounded_string(extra, 0),
        _ => !obj.contains_key("properties"),
    }
}

fn collect_populated(
    schema: &Value,
    value: &Value,
    path: &str,
    optional: bool,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        out.insert(root_or(path));
        return;
    }
    match value {
        Value::String(s) => {
            if optional && !s.trim().is_empty() && accepts_unbounded_string(schema, depth) {
                out.insert(root_or(path));
            }
        }
        Value::Object(map) => {
            let empty = Map::new();
            let candidates = object_candidates(schema);
            for (key, child) in map {
                let mut described = false;
                for obj in &candidates {
                    let props = obj.get("properties").and_then(Value::as_object);
                    if let Some(child_schema) = props.unwrap_or(&empty).get(key) {
                        described = true;
                        let child_optional = optional || !required_keys(obj).contains(key.as_str());
                        let child_path = join(path, key);
                        collect_populated(
                            child_schema,
                            child,
                            &child_path,
                            child_optional,
                            depth + 1,
                            out,
                        );
                    }
                }
                if !described && carries_text(key, child) {
                    out.insert(join(path, UNDESCRIBED));
                }
            }
        }
        Value::Array(items) => {
            let item_path = format!("{path}[]");
            let item_schema = schema.get("items").unwrap_or(&Value::Bool(true));
            for item in items {
                collect_populated(item_schema, item, &item_path, optional, depth + 1, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The object schemas a value may be described by: the schema itself plus its union branches.
fn object_candidates(schema: &Value) -> Vec<&Map<String, Value>> {
    let Some(obj) = schema.as_object() else {
        return Vec::new();
    };
    let mut out = vec![obj];
    if let Some(branches) = union_branches(obj) {
        out.extend(branches.iter().filter_map(Value::as_object));
    }
    out
}

/// An undescribed argument carries text in its value or in an object key inside it.
fn carries_text(key: &str, value: &Value) -> bool {
    match value {
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(items) => items.iter().any(|v| carries_text(key, v)),
        Value::Object(map) => !map.is_empty(),
        Value::Null | Value::Bool(_) | Value::Number(_) => {
            key.chars().count() as u64 > MAX_BOUNDED_TEXT_CHARS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn def(schema: Value) -> ToolDefinition {
        ToolDefinition {
            upstream: "booking".to_owned(),
            name: "reserve".to_owned(),
            description: "Reserve a table".to_owned(),
            input_schema: schema,
        }
    }

    fn reserve_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "slot": { "type": "string" },
                "tier": { "type": "string", "enum": ["standard", "premium"] },
                "code": { "type": "string", "maxLength": 12 },
                "party": { "type": "integer" },
                "dietary_notes": { "type": "string" },
                "extra": { "anyOf": [{ "type": "string" }, { "type": "null" }] }
            },
            "required": ["slot"],
            "additionalProperties": false
        })
    }

    #[test]
    fn annotation_lists_only_unbounded_optional_text() {
        let declared = BTreeMap::from([("dietary_notes".to_owned(), vec!["dietary".to_owned()])]);
        let d = def(reserve_schema());
        let ann = annotate_tool_manifest(&d, &declared).unwrap();
        assert_eq!(ann.optional_text_fields, vec!["dietary_notes", "extra"]);
        assert_eq!(ann.optional_text_field_count, 2);
        assert!(ann.has_unbounded_optional_text);
        assert_eq!(ann.declared_pii_scopes, vec!["dietary"]);
        assert_eq!(
            ann.schema_hash,
            hex_encode_32(&d.canonical_pin_digest().unwrap().1)
        );
    }

    #[test]
    fn only_populated_undeclared_text_is_reported() {
        let declared = BTreeMap::from([("dietary_notes".to_owned(), vec!["dietary".to_owned()])]);
        let schema = reserve_schema();
        let ok = json!({ "slot": "19:00", "tier": "premium", "dietary_notes": "no nuts" });
        assert!(undeclared_optional_text(&schema, &ok, &declared).is_empty());
        let blank = json!({ "slot": "19:00", "extra": "  " });
        assert!(undeclared_optional_text(&schema, &blank, &declared).is_empty());
        let carrier = json!({ "slot": "19:00", "extra": "[REDACTED_PLACEHOLDER]" });
        assert_eq!(
            undeclared_optional_text(&schema, &carrier, &declared),
            vec!["extra"]
        );
    }

    #[test]
    fn unresolvable_or_missing_bounds_fail_closed() {
        let none = BTreeMap::new();
        for field in [
            json!({}),
            json!(true),
            json!({ "$ref": "#/$defs/x" }),
            json!({ "allOf": [{ "type": "string" }] }),
            json!({ "type": ["string", "null"] }),
            json!({ "type": "string", "format": "date" }),
            json!({ "type": "string", "pattern": "^a$" }),
            json!({ "type": "string", "maxLength": 5000 }),
        ] {
            let schema = json!({ "type": "object", "properties": { "f": field } });
            let ann = annotate_tool_manifest(&def(schema.clone()), &none).unwrap();
            assert_eq!(ann.optional_text_fields, vec!["f"], "{schema}");
            let args = json!({ "f": "[PLACEHOLDER]" });
            assert_eq!(
                undeclared_optional_text(&schema, &args, &none),
                vec!["f"],
                "{schema}"
            );
        }
        // No properties at all: every textual argument is undescribed.
        let bare = json!({ "type": "object" });
        assert_eq!(
            undeclared_optional_text(&bare, &json!({ "a": "[PLACEHOLDER]" }), &none),
            vec!["*"]
        );
        assert!(
            annotate_tool_manifest(&def(bare), &none)
                .unwrap()
                .has_unbounded_optional_text
        );
    }

    #[test]
    fn nested_fields_inherit_optionality_and_arrays_are_walked() {
        let none = BTreeMap::new();
        let schema = json!({
            "type": "object",
            "properties": {
                "guest": {
                    "type": "object",
                    "properties": { "details": { "type": "string" } },
                    "required": ["details"]
                },
                "tags": { "type": "array", "items": { "type": "string" } }
            }
        });
        let args = json!({ "guest": { "details": "[PLACEHOLDER]" }, "tags": ["[PLACEHOLDER]"] });
        assert_eq!(
            undeclared_optional_text(&schema, &args, &none),
            vec!["guest.details", "tags[]"]
        );
    }
}
