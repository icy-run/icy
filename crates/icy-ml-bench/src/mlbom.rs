//! License compliance gate and CycloneDX 1.5 ML-BOM emitter.
//!
//! Parses `Cargo.lock` and supplied [`ModelFingerprint`] artifacts completely offline,
//! strictly enforces permissive SPDX licensing and the blocked-model denylist
//! (unconditionally rejecting `potion-code-16M-v2`), and emits a valid CycloneDX 1.5
//! JSON document containing both `library` and `machine-learning-model` components.

use chrono::{SecondsFormat, Utc};
use icy_ml_types::ModelFingerprint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

/// Default strict permissive SPDX license allowlist (aligned with root `deny.toml`).
pub const STRICT_PERMISSIVE_LICENSES: &[&str] = &[
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "MIT",
    "MIT-0",
    "BSD-3-Clause",
    "BSD-2-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "Unlicense",
    "CC0-1.0",
    "BSL-1.0",
    "CDLA-Permissive-2.0",
];

/// Errors returned during license verification, CycloneDX emission, or BOM validation.
#[derive(Debug, Error)]
pub enum MlbomError {
    #[error("I/O error reading `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML file `{path}`: {message}")]
    TomlParse { path: String, message: String },

    #[error("blocked model artifact rejected: `{model_id}` (unverified/excluded license)")]
    BlockedModel { model_id: String },

    #[error("disallowed license `{license}` for component `{component}`")]
    DisallowedLicense { component: String, license: String },

    #[error("missing license metadata for component `{component}`")]
    MissingLicense { component: String },

    #[error("invalid SPDX license expression `{expression}`: {reason}")]
    InvalidSpdxExpression { expression: String, reason: String },

    #[error("CycloneDX 1.5 validation failed: {reason}")]
    InvalidCycloneDx { reason: String },
}

/// Permissive license policy with optional crate-scoped exceptions parsed from `deny.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LicensePolicy {
    pub allowed: BTreeSet<String>,
    pub crate_exceptions: BTreeMap<String, BTreeSet<String>>,
}

impl Default for LicensePolicy {
    fn default() -> Self {
        Self::strict_permissive()
    }
}

#[derive(Deserialize)]
struct DenyTomlRoot {
    licenses: Option<DenyTomlLicenses>,
}

#[derive(Deserialize)]
struct DenyTomlLicenses {
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    exceptions: Vec<DenyTomlException>,
}

#[derive(Deserialize)]
struct DenyTomlException {
    #[serde(rename = "crate")]
    crate_name: String,
    #[serde(default)]
    allow: Vec<String>,
}

impl LicensePolicy {
    /// Strict permissive allowlist with zero exceptions.
    pub fn strict_permissive() -> Self {
        let allowed = STRICT_PERMISSIVE_LICENSES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        Self {
            allowed,
            crate_exceptions: BTreeMap::new(),
        }
    }

    /// Loads allowed SPDX identifiers and crate-scoped exceptions from a `deny.toml` file.
    pub fn from_deny_toml(path: &Path) -> Result<Self, MlbomError> {
        let raw = fs::read_to_string(path).map_err(|source| MlbomError::Io {
            path: path.to_string_lossy().into_owned(),
            source,
        })?;
        let parsed: DenyTomlRoot = toml::from_str(&raw).map_err(|err| MlbomError::TomlParse {
            path: path.to_string_lossy().into_owned(),
            message: err.to_string(),
        })?;

        let Some(lics) = parsed.licenses else {
            return Ok(Self::strict_permissive());
        };

        let allowed: BTreeSet<String> = if lics.allow.is_empty() {
            STRICT_PERMISSIVE_LICENSES
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            lics.allow.into_iter().collect()
        };

        let mut crate_exceptions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for ex in lics.exceptions {
            let entry = crate_exceptions.entry(ex.crate_name).or_default();
            for lic in ex.allow {
                entry.insert(lic);
            }
        }

        Ok(Self {
            allowed,
            crate_exceptions,
        })
    }

    /// Evaluates whether a single SPDX identifier (including optional `WITH <exception>`)
    /// is allowed for `crate_name` (`None` for ML models, which never receive crate exceptions).
    fn is_atom_allowed(&self, atom: &str, crate_name: Option<&str>) -> bool {
        if self.allowed.contains(atom) {
            return true;
        }
        if let Some(name) = crate_name
            && let Some(extra) = self.crate_exceptions.get(name)
            && extra.contains(atom)
        {
            return true;
        }
        false
    }

    /// Evaluates a compound SPDX boolean license expression (`OR`, `AND`, legacy `/`, `WITH`,
    /// parentheses) against this policy.
    ///
    /// - `A OR B` (or `A / B`): allowed if either `A` or `B` is allowed.
    /// - `A AND B`: allowed only if BOTH `A` and `B` are allowed.
    pub fn is_expression_allowed(
        &self,
        expression: &str,
        crate_name: Option<&str>,
    ) -> Result<bool, MlbomError> {
        let tokens = tokenize_spdx(expression)?;
        if tokens.is_empty() {
            return Err(MlbomError::InvalidSpdxExpression {
                expression: expression.to_owned(),
                reason: "empty license expression".to_owned(),
            });
        }
        let mut cursor = 0usize;
        let ok = self.parse_or(&tokens, &mut cursor, crate_name, expression)?;
        if cursor != tokens.len() {
            return Err(MlbomError::InvalidSpdxExpression {
                expression: expression.to_owned(),
                reason: "unexpected trailing tokens".to_owned(),
            });
        }
        Ok(ok)
    }

    fn parse_or(
        &self,
        tokens: &[SpdxToken],
        cursor: &mut usize,
        crate_name: Option<&str>,
        raw: &str,
    ) -> Result<bool, MlbomError> {
        let mut acc = self.parse_and(tokens, cursor, crate_name, raw)?;
        while matches!(tokens.get(*cursor), Some(SpdxToken::Or)) {
            *cursor += 1;
            let rhs = self.parse_and(tokens, cursor, crate_name, raw)?;
            acc = acc || rhs;
        }
        Ok(acc)
    }

    fn parse_and(
        &self,
        tokens: &[SpdxToken],
        cursor: &mut usize,
        crate_name: Option<&str>,
        raw: &str,
    ) -> Result<bool, MlbomError> {
        let mut acc = self.parse_primary(tokens, cursor, crate_name, raw)?;
        while matches!(tokens.get(*cursor), Some(SpdxToken::And)) {
            *cursor += 1;
            let rhs = self.parse_primary(tokens, cursor, crate_name, raw)?;
            acc = acc && rhs;
        }
        Ok(acc)
    }

    fn parse_primary(
        &self,
        tokens: &[SpdxToken],
        cursor: &mut usize,
        crate_name: Option<&str>,
        raw: &str,
    ) -> Result<bool, MlbomError> {
        match tokens.get(*cursor) {
            Some(SpdxToken::LParen) => {
                *cursor += 1;
                let inner = self.parse_or(tokens, cursor, crate_name, raw)?;
                if !matches!(tokens.get(*cursor), Some(SpdxToken::RParen)) {
                    return Err(MlbomError::InvalidSpdxExpression {
                        expression: raw.to_owned(),
                        reason: "unclosed `(`".to_owned(),
                    });
                }
                *cursor += 1;
                Ok(inner)
            }
            Some(SpdxToken::Ident(id)) => {
                *cursor += 1;
                if matches!(tokens.get(*cursor), Some(SpdxToken::With)) {
                    *cursor += 1;
                    match tokens.get(*cursor) {
                        Some(SpdxToken::Ident(exc)) => {
                            *cursor += 1;
                            let combined = format!("{id} WITH {exc}");
                            Ok(self.is_atom_allowed(&combined, crate_name))
                        }
                        _ => Err(MlbomError::InvalidSpdxExpression {
                            expression: raw.to_owned(),
                            reason: "expected exception identifier after `WITH`".to_owned(),
                        }),
                    }
                } else {
                    Ok(self.is_atom_allowed(id, crate_name))
                }
            }
            _ => Err(MlbomError::InvalidSpdxExpression {
                expression: raw.to_owned(),
                reason: "expected license identifier or `(`".to_owned(),
            }),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SpdxToken {
    LParen,
    RParen,
    And,
    Or,
    With,
    Ident(String),
}

fn tokenize_spdx(expr: &str) -> Result<Vec<SpdxToken>, MlbomError> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                out.push(SpdxToken::LParen);
                i += 1;
            }
            ')' => {
                out.push(SpdxToken::RParen);
                i += 1;
            }
            '/' => {
                // Legacy Cargo license separator `/` is equivalent to SPDX `OR`.
                out.push(SpdxToken::Or);
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len() {
                    let c = bytes[i] as char;
                    if c.is_ascii_whitespace() || c == '(' || c == ')' || c == '/' {
                        break;
                    }
                    i += 1;
                }
                let word = &expr[start..i];
                match word {
                    "AND" => out.push(SpdxToken::And),
                    "OR" => out.push(SpdxToken::Or),
                    "WITH" => out.push(SpdxToken::With),
                    ident => out.push(SpdxToken::Ident(ident.to_owned())),
                }
            }
        }
    }

    Ok(out)
}

/// Machine-learning model artifact included in the CycloneDX 1.5 ML-BOM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelArtifact {
    pub fingerprint: ModelFingerprint,
    pub license: String,
    #[serde(default = "default_model_task")]
    pub task: String,
}

fn default_model_task() -> String {
    "static-text-embedding".to_owned()
}

/// Parsed package entry from `Cargo.lock`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct LockPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
}

#[derive(Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<LockPackage>,
}

/// Parses a `Cargo.lock` string into package entries.
pub fn parse_cargo_lock_str(contents: &str) -> Result<Vec<LockPackage>, MlbomError> {
    let lock: CargoLockFile = toml::from_str(contents).map_err(|err| MlbomError::TomlParse {
        path: "Cargo.lock".to_owned(),
        message: err.to_string(),
    })?;
    Ok(lock.package)
}

/// Parses a `Cargo.lock` file from disk.
pub fn parse_cargo_lock_file(path: &Path) -> Result<Vec<LockPackage>, MlbomError> {
    let contents = fs::read_to_string(path).map_err(|source| MlbomError::Io {
        path: path.to_string_lossy().into_owned(),
        source,
    })?;
    let lock: CargoLockFile = toml::from_str(&contents).map_err(|err| MlbomError::TomlParse {
        path: path.to_string_lossy().into_owned(),
        message: err.to_string(),
    })?;
    Ok(lock.package)
}

/// Configuration for offline CycloneDX 1.5 ML-BOM emission.
#[derive(Clone, Debug)]
pub struct MlbomConfig {
    pub application_name: String,
    pub application_version: String,
    pub application_license: String,
    pub policy: LicensePolicy,
    pub workspace_root: Option<PathBuf>,
    pub cargo_registry_src: Option<PathBuf>,
    pub license_overrides: BTreeMap<String, String>,
    pub require_all_crate_licenses: bool,
}

impl Default for MlbomConfig {
    fn default() -> Self {
        Self {
            application_name: "icy-local".to_owned(),
            application_version: env!("CARGO_PKG_VERSION").to_owned(),
            application_license: "MIT OR Apache-2.0".to_owned(),
            policy: LicensePolicy::strict_permissive(),
            workspace_root: None,
            cargo_registry_src: discover_cargo_registry_src(),
            license_overrides: BTreeMap::new(),
            require_all_crate_licenses: false,
        }
    }
}

/// Discovers the local offline Cargo registry source cache (`$CARGO_HOME/registry/src/index.crates.io-*`)
/// without making any network calls.
pub fn discover_cargo_registry_src() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        candidates.push(PathBuf::from(cargo_home).join("registry").join("src"));
    }
    let home = std::env::var("HOME");
    #[cfg(windows)]
    let home = home.or_else(|_| std::env::var("USERPROFILE"));
    if let Ok(home) = home {
        candidates.push(
            PathBuf::from(home)
                .join(".cargo")
                .join("registry")
                .join("src"),
        );
    }
    candidates.push(PathBuf::from("/opt/cargo/registry/src"));

    for base in candidates {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

#[derive(Deserialize)]
struct MinimalManifest {
    package: Option<MinimalPackage>,
    workspace: Option<MinimalWorkspace>,
}

#[derive(Deserialize)]
struct MinimalWorkspace {
    package: Option<MinimalWorkspacePackage>,
    #[serde(default)]
    members: Vec<String>,
}

#[derive(Deserialize)]
struct MinimalWorkspacePackage {
    license: Option<String>,
}

#[derive(Deserialize)]
struct MinimalPackage {
    name: Option<String>,
    license: Option<toml::Value>,
    #[serde(rename = "license-file")]
    license_file: Option<String>,
}

fn load_workspace_licenses(workspace_root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let root_toml = workspace_root.join("Cargo.toml");
    let Ok(raw) = fs::read_to_string(&root_toml) else {
        return out;
    };
    let Ok(root_manifest) = toml::from_str::<MinimalManifest>(&raw) else {
        return out;
    };

    let ws_license = root_manifest
        .workspace
        .as_ref()
        .and_then(|w| w.package.as_ref())
        .and_then(|p| p.license.clone());

    let members = root_manifest
        .workspace
        .map(|w| w.members)
        .unwrap_or_default();

    for member in members {
        let member_toml = workspace_root.join(&member).join("Cargo.toml");
        let Ok(m_raw) = fs::read_to_string(&member_toml) else {
            continue;
        };
        let Ok(m_manifest) = toml::from_str::<MinimalManifest>(&m_raw) else {
            continue;
        };
        let Some(pkg) = m_manifest.package else {
            continue;
        };
        let Some(name) = pkg.name else {
            continue;
        };
        let resolved = match pkg.license {
            Some(toml::Value::String(s)) => Some(s),
            Some(toml::Value::Table(t))
                if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) =>
            {
                ws_license.clone()
            }
            _ => None,
        };
        if let Some(lic) = resolved {
            out.insert(name, lic);
        }
    }

    out
}

fn detect_license_from_file(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let lower = text.to_ascii_lowercase();
    if lower.contains("mit license")
        || (lower.contains("permission is hereby granted, free of charge")
            && lower.contains("without restriction"))
    {
        return Some("MIT".to_owned());
    }
    if lower.contains("apache license") && lower.contains("version 2.0") {
        return Some("Apache-2.0".to_owned());
    }
    if lower.contains("redistribution and use in source and binary forms") {
        if lower.contains("neither the name of") {
            return Some("BSD-3-Clause".to_owned());
        }
        return Some("BSD-2-Clause".to_owned());
    }
    None
}

fn resolve_registry_crate_license(
    registry_src: &Path,
    name: &str,
    version: &str,
) -> Option<String> {
    let crate_dir = registry_src.join(format!("{name}-{version}"));
    let manifest_path = crate_dir.join("Cargo.toml");
    let raw = fs::read_to_string(&manifest_path).ok()?;
    let manifest = toml::from_str::<MinimalManifest>(&raw).ok()?;
    let pkg = manifest.package?;

    if let Some(toml::Value::String(lic)) = pkg.license {
        let trimmed = lic.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    if let Some(lf) = pkg.license_file
        && let Some(detected) = detect_license_from_file(&crate_dir.join(lf))
    {
        return Some(detected);
    }

    for candidate in ["LICENSE", "LICENSE.txt", "LICENSE.md", "LICENSE-MIT"] {
        let p = crate_dir.join(candidate);
        if p.exists()
            && let Some(detected) = detect_license_from_file(&p)
        {
            return Some(detected);
        }
    }

    None
}

/// CycloneDX 1.5 JSON top-level BOM structure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub version: u32,
    pub metadata: CycloneDxMetadata,
    pub components: Vec<CycloneDxComponent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxMetadata {
    pub timestamp: String,
    pub tools: Vec<CycloneDxTool>,
    pub component: CycloneDxComponent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CycloneDxHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub licenses: Vec<CycloneDxLicenseEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_card: Option<CycloneDxModelCard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CycloneDxProperty>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxHash {
    pub alg: String,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CycloneDxLicenseEntry {
    License { license: CycloneDxLicenseId },
    Expression { expression: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxLicenseId {
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxModelCard {
    pub model_parameters: CycloneDxModelParameters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxModelParameters {
    pub task: String,
    pub architecture_family: String,
    pub model_architecture: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxProperty {
    pub name: String,
    pub value: String,
}

fn make_license_entry(expr: &str) -> CycloneDxLicenseEntry {
    let trimmed = expr.trim();
    if trimmed.contains(' ') || trimmed.contains('/') || trimmed.contains('(') {
        CycloneDxLicenseEntry::Expression {
            expression: trimmed.to_owned(),
        }
    } else {
        CycloneDxLicenseEntry::License {
            license: CycloneDxLicenseId {
                id: trimmed.to_owned(),
            },
        }
    }
}

fn deterministic_local_hash(name: &str, version: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"icy-workspace-crate:");
    h.update(name.as_bytes());
    h.update(b"@");
    h.update(version.as_bytes());
    hex::encode(h.finalize())
}

/// Validates packages + model fingerprints against `config.policy` and the blocked-model
/// denylist, then builds a CycloneDX 1.5 ML-BOM.
pub fn build_cyclonedx_mlbom(
    packages: &[LockPackage],
    models: &[ModelArtifact],
    config: &MlbomConfig,
) -> Result<CycloneDxBom, MlbomError> {
    let ws_licenses = config
        .workspace_root
        .as_deref()
        .map(load_workspace_licenses)
        .unwrap_or_default();

    let mut components = Vec::with_capacity(packages.len() + models.len());

    // 1. Validate and emit Rust library components from Cargo.lock.
    for pkg in packages {
        if ModelFingerprint::is_blocked_model(&pkg.name)
            || pkg
                .source
                .as_deref()
                .is_some_and(ModelFingerprint::is_blocked_model)
        {
            return Err(MlbomError::BlockedModel {
                model_id: pkg.name.clone(),
            });
        }

        let resolved_license = config
            .license_overrides
            .get(&format!("{}@{}", pkg.name, pkg.version))
            .or_else(|| config.license_overrides.get(&pkg.name))
            .cloned()
            .or_else(|| ws_licenses.get(&pkg.name).cloned())
            .or_else(|| {
                config
                    .cargo_registry_src
                    .as_deref()
                    .and_then(|dir| resolve_registry_crate_license(dir, &pkg.name, &pkg.version))
            });

        let licenses = match resolved_license {
            Some(ref lic) => {
                let allowed = config.policy.is_expression_allowed(lic, Some(&pkg.name))?;
                if !allowed {
                    return Err(MlbomError::DisallowedLicense {
                        component: format!("{}@{}", pkg.name, pkg.version),
                        license: lic.clone(),
                    });
                }
                vec![make_license_entry(lic)]
            }
            None => {
                if config.require_all_crate_licenses {
                    return Err(MlbomError::MissingLicense {
                        component: format!("{}@{}", pkg.name, pkg.version),
                    });
                }
                Vec::new()
            }
        };

        let purl = format!("pkg:cargo/{}@{}", pkg.name, pkg.version);
        let hash_content = pkg
            .checksum
            .clone()
            .unwrap_or_else(|| deterministic_local_hash(&pkg.name, &pkg.version));

        components.push(CycloneDxComponent {
            component_type: "library".to_owned(),
            bom_ref: purl.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            purl: Some(purl),
            hashes: vec![CycloneDxHash {
                alg: "SHA-256".to_owned(),
                content: hash_content,
            }],
            licenses,
            model_card: None,
            properties: Vec::new(),
        });
    }

    // 2. Validate and emit machine-learning-model components from ModelFingerprints.
    for model in models {
        let fp = &model.fingerprint;
        let canonical = fp.canonical_tag();
        if ModelFingerprint::is_blocked_model(&fp.model_id)
            || ModelFingerprint::is_blocked_model(&canonical)
        {
            return Err(MlbomError::BlockedModel {
                model_id: fp.model_id.clone(),
            });
        }

        // ML models MUST satisfy the strict permissive allowlist with ZERO crate exceptions.
        let allowed = config.policy.is_expression_allowed(&model.license, None)?;
        if !allowed {
            return Err(MlbomError::DisallowedLicense {
                component: fp.model_id.clone(),
                license: model.license.clone(),
            });
        }

        let bom_ref = format!("ml-model:{}@{}", fp.model_id, fp.crate_version);
        components.push(CycloneDxComponent {
            component_type: "machine-learning-model".to_owned(),
            bom_ref,
            name: fp.model_id.clone(),
            version: format!("model2vec-rs@{}", fp.crate_version),
            purl: None,
            hashes: vec![CycloneDxHash {
                alg: "SHA-256".to_owned(),
                content: fp.model_sha256.clone(),
            }],
            licenses: vec![make_license_entry(&model.license)],
            model_card: Some(CycloneDxModelCard {
                model_parameters: CycloneDxModelParameters {
                    task: model.task.clone(),
                    architecture_family: "model2vec-rs".to_owned(),
                    model_architecture: fp.quantization.clone(),
                },
            }),
            properties: vec![
                CycloneDxProperty {
                    name: "icy:canonical_tag".to_owned(),
                    value: canonical,
                },
                CycloneDxProperty {
                    name: "icy:crate_version".to_owned(),
                    value: fp.crate_version.clone(),
                },
                CycloneDxProperty {
                    name: "icy:quantization".to_owned(),
                    value: fp.quantization.clone(),
                },
            ],
        });
    }

    let bom = CycloneDxBom {
        bom_format: "CycloneDX".to_owned(),
        spec_version: "1.5".to_owned(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: CycloneDxMetadata {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            tools: vec![CycloneDxTool {
                vendor: "icy-run".to_owned(),
                name: "icy-ml-bench".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            }],
            component: CycloneDxComponent {
                component_type: "application".to_owned(),
                bom_ref: format!("{}@{}", config.application_name, config.application_version),
                name: config.application_name.clone(),
                version: config.application_version.clone(),
                purl: None,
                hashes: Vec::new(),
                licenses: vec![make_license_entry(&config.application_license)],
                model_card: None,
                properties: Vec::new(),
            },
        },
        components,
    };

    Ok(bom)
}

/// Convenience helper parsing `cargo_lock_path` and emitting a validated CycloneDX 1.5 ML-BOM.
pub fn emit_mlbom_from_lockfile(
    cargo_lock_path: &Path,
    models: &[ModelArtifact],
    config: &MlbomConfig,
) -> Result<CycloneDxBom, MlbomError> {
    let packages = parse_cargo_lock_file(cargo_lock_path)?;
    build_cyclonedx_mlbom(&packages, models, config)
}

/// Structurally validates a CycloneDX 1.5 JSON document and asserts zero blocked models.
pub fn validate_cyclonedx_json(doc: &serde_json::Value) -> Result<(), MlbomError> {
    let fail = |msg: &str| MlbomError::InvalidCycloneDx {
        reason: msg.to_owned(),
    };

    if doc.get("bomFormat").and_then(|v| v.as_str()) != Some("CycloneDX") {
        return Err(fail("bomFormat must be `CycloneDX`"));
    }
    if doc.get("specVersion").and_then(|v| v.as_str()) != Some("1.5") {
        return Err(fail("specVersion must be `1.5`"));
    }
    let serial = doc
        .get("serialNumber")
        .and_then(|v| v.as_str())
        .ok_or_else(|| fail("missing serialNumber"))?;
    if !serial.starts_with("urn:uuid:") {
        return Err(fail("serialNumber must start with `urn:uuid:`"));
    }
    if doc.get("version").and_then(|v| v.as_u64()).unwrap_or(0) < 1 {
        return Err(fail("version must be >= 1"));
    }
    if doc
        .get("metadata")
        .and_then(|m| m.get("timestamp"))
        .and_then(|t| t.as_str())
        .is_none()
    {
        return Err(fail("metadata.timestamp missing"));
    }

    let components = doc
        .get("components")
        .and_then(|c| c.as_array())
        .ok_or_else(|| fail("components must be an array"))?;

    for comp in components {
        let comp_type = comp
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| fail("component missing `type`"))?;
        if comp_type != "library" && comp_type != "machine-learning-model" {
            return Err(MlbomError::InvalidCycloneDx {
                reason: format!("unexpected component type `{comp_type}`"),
            });
        }

        let name = comp
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| fail("component missing `name`"))?;
        if name.is_empty() {
            return Err(fail("component has empty `name`"));
        }
        if ModelFingerprint::is_blocked_model(name) {
            return Err(MlbomError::BlockedModel {
                model_id: name.to_owned(),
            });
        }

        let hashes = comp
            .get("hashes")
            .and_then(|v| v.as_array())
            .ok_or_else(|| fail("component missing `hashes` array"))?;
        if hashes.is_empty() {
            return Err(MlbomError::InvalidCycloneDx {
                reason: format!("component `{name}` has empty hashes"),
            });
        }
        for h in hashes {
            let alg = h.get("alg").and_then(|v| v.as_str()).unwrap_or("");
            let content = h.get("content").and_then(|v| v.as_str()).unwrap_or("");
            if alg.is_empty() || content.is_empty() {
                return Err(MlbomError::InvalidCycloneDx {
                    reason: format!("component `{name}` has malformed hash entry"),
                });
            }
        }

        if comp_type == "machine-learning-model" {
            let lics = comp
                .get("licenses")
                .and_then(|v| v.as_array())
                .ok_or_else(|| fail("machine-learning-model missing `licenses`"))?;
            if lics.is_empty() {
                return Err(MlbomError::InvalidCycloneDx {
                    reason: format!("machine-learning-model `{name}` has empty licenses"),
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_lock() -> &'static str {
        r#"
version = 4

[[package]]
name = "serde"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"

[[package]]
name = "zstd"
version = "0.14.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
"#
    }

    #[test]
    fn spdx_expression_evaluator_handles_and_or_slash_with_parens() {
        let policy = LicensePolicy::strict_permissive();
        assert_eq!(policy.is_expression_allowed("MIT", None).ok(), Some(true));
        assert_eq!(
            policy.is_expression_allowed("MIT OR Apache-2.0", None).ok(),
            Some(true)
        );
        assert_eq!(
            policy.is_expression_allowed("Apache-2.0/MIT", None).ok(),
            Some(true)
        );
        assert_eq!(
            policy
                .is_expression_allowed("(Apache-2.0 OR MIT) AND BSD-3-Clause", None)
                .ok(),
            Some(true)
        );
        assert_eq!(
            policy
                .is_expression_allowed("Apache-2.0 WITH LLVM-exception", None)
                .ok(),
            Some(true)
        );
        assert_eq!(
            policy
                .is_expression_allowed("MIT OR Apache-2.0 OR LGPL-2.1-or-later", None)
                .ok(),
            Some(true)
        );
        // Copyleft AND permissive must be rejected!
        assert_eq!(
            policy
                .is_expression_allowed("MIT AND GPL-3.0-only", None)
                .ok(),
            Some(false)
        );
        assert_eq!(
            policy.is_expression_allowed("AGPL-3.0-only", None).ok(),
            Some(false)
        );
        assert_eq!(
            policy.is_expression_allowed("MPL-2.0", None).ok(),
            Some(false)
        );
    }

    #[test]
    fn mlbom_emits_valid_cyclonedx_1_5_and_rejects_blocked_model() {
        let pkgs = parse_cargo_lock_str(sample_lock());
        assert!(pkgs.is_ok());
        let Ok(pkgs) = pkgs else { return };

        let mut cfg = MlbomConfig {
            cargo_registry_src: None,
            require_all_crate_licenses: true,
            ..MlbomConfig::default()
        };
        cfg.license_overrides
            .insert("serde".to_owned(), "MIT OR Apache-2.0".to_owned());
        cfg.license_overrides
            .insert("zstd".to_owned(), "BSD-3-Clause".to_owned());

        let allowed_model = ModelArtifact {
            fingerprint: ModelFingerprint {
                model_id: "blink-8M".to_owned(),
                model_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
                crate_version: "0.6.1".to_owned(),
                quantization: "rust-rowwise-int8".to_owned(),
            },
            license: "MIT".to_owned(),
            task: "static-text-embedding".to_owned(),
        };

        let bom = build_cyclonedx_mlbom(&pkgs, &[allowed_model], &cfg);
        assert!(bom.is_ok());
        if let Ok(bom) = bom {
            assert_eq!(bom.bom_format, "CycloneDX");
            assert_eq!(bom.spec_version, "1.5");
            assert_eq!(bom.components.len(), 3);
            let json = serde_json::to_value(&bom);
            assert!(json.is_ok());
            if let Ok(val) = json {
                assert!(validate_cyclonedx_json(&val).is_ok());
            }
        }

        // Blocked model `potion-code-16M-v2` MUST be rejected!
        let blocked_model = ModelArtifact {
            fingerprint: ModelFingerprint {
                model_id: "minishlab/potion-code-16M-v2".to_owned(),
                model_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_owned(),
                crate_version: "0.6.1".to_owned(),
                quantization: "rust-rowwise-int8".to_owned(),
            },
            license: "MIT".to_owned(),
            task: "static-text-embedding".to_owned(),
        };
        let err = build_cyclonedx_mlbom(&pkgs, &[blocked_model], &cfg);
        assert!(matches!(err, Err(MlbomError::BlockedModel { .. })));

        // Copyleft model license MUST be rejected!
        let copyleft_model = ModelArtifact {
            fingerprint: ModelFingerprint {
                model_id: "some-gpl-model".to_owned(),
                model_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                    .to_owned(),
                crate_version: "0.6.1".to_owned(),
                quantization: "rust-rowwise-int8".to_owned(),
            },
            license: "GPL-3.0-only".to_owned(),
            task: "classification".to_owned(),
        };
        let err2 = build_cyclonedx_mlbom(&pkgs, &[copyleft_model], &cfg);
        assert!(matches!(err2, Err(MlbomError::DisallowedLicense { .. })));
    }
}
