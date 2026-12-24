//! Lockfile v1 types, canonical digest for Sigstore signing, identity matching and server
//! provenance comparison (ports of parts of `toolpin.lockfile`, `toolpin.signing` and
//! `toolpin.provenance`).
//!
//! `toolpin.lock` stays `version: 1`: unsigned lockfiles written by 0.3.0 and earlier, and
//! lockfiles with the optional `provenance` section, both parse. Unknown fields are kept in
//! the raw JSON so that a digest computed here covers exactly what Python would sign.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use toolpin_findings::{Finding, Severity};

/// Lockfile format version.
pub const LOCK_VERSION: u64 = 1;

/// Errors when reading a lockfile.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Not valid JSON.
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// `version` is not 1.
    #[error("unsupported lockfile version {0}")]
    UnsupportedVersion(String),
    /// The document is not an object.
    #[error("lockfile is not a JSON object")]
    NotObject,
}

/// `server` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// Server name.
    pub name: Option<String>,
    /// Server version.
    pub version: Option<String>,
    /// SHA-256 of the server instructions, or null.
    pub instructions_sha256: Option<String>,
}

/// One pinned tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolEntry {
    /// `sha256:<hex>` tool fingerprint.
    pub hash: String,
    /// Description at pinning time.
    pub description: String,
    /// SHA-256 of the canonical `inputSchema`.
    #[serde(rename = "inputSchema_sha256")]
    pub input_schema_sha256: String,
    /// Optional (Stage 4) redacted snapshot of the approved tool definition for field-level diffs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<Value>,
}

/// One pinned prompt, resource or resource template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// `sha256:<hex>` fingerprint.
    pub hash: String,
    /// Name at pinning time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description at pinning time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Distinguish an absent field (`None`) from a present `null` (`Some(None)`).
mod absent_or_null {
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}

/// Optional server package provenance (`schemas/lockfile.v1.schema.json`, Stage 3).
///
/// Every field except `ecosystem` and `captured_at` is optional. The distinction between an
/// absent field and an explicit `null` is preserved (`Option<Option<_>>`): `None` = absent,
/// `Some(None)` = present and null, so re-serialising does not change the signed bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    /// pypi | npm | local | http | unknown.
    pub ecosystem: String,
    /// Runner such as `uvx`, `npx`, `python3`.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub runner: Option<Option<String>>,
    /// Package name.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub package: Option<Option<String>>,
    /// Package version.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub version: Option<Option<String>>,
    /// Local executable.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub executable: Option<Option<String>>,
    /// SHA-256 of the local executable.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub executable_sha256: Option<Option<String>>,
    /// Local script.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub script: Option<Option<String>>,
    /// SHA-256 of the local script.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub script_sha256: Option<Option<String>>,
    /// Sanitized upstream URL (http ecosystem).
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub upstream_url: Option<Option<String>>,
    /// Source repository.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_repository: Option<Option<String>>,
    /// Attestation reference.
    #[serde(
        default,
        deserialize_with = "absent_or_null::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub attestation: Option<Option<String>>,
    /// Capture time (ISO 8601); not compared for drift.
    pub captured_at: String,
}

/// A parsed v1 lockfile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lockfile {
    /// Always 1.
    pub version: u64,
    /// `toolpin <version>`.
    pub generator: String,
    /// Server identity.
    pub server: ServerInfo,
    /// Pinned tools by name.
    pub tools: BTreeMap<String, ToolEntry>,
    /// Pinned prompts (present = pinned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts: Option<BTreeMap<String, CatalogEntry>>,
    /// Pinned resources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<BTreeMap<String, CatalogEntry>>,
    /// Pinned resource templates.
    #[serde(
        default,
        rename = "resourceTemplates",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_templates: Option<BTreeMap<String, CatalogEntry>>,
    /// Optional provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
}

/// Parse lockfile JSON text, checking `version == 1` like `toolpin.lockfile.read_lock`.
pub fn parse_lock(text: &str) -> Result<Value, LockError> {
    let data: Value = serde_json::from_str(text)?;
    let obj = data.as_object().ok_or(LockError::NotObject)?;
    let version = obj.get("version");
    let ok = version.and_then(Value::as_u64) == Some(LOCK_VERSION)
        && version.map(|v| v.to_string()).as_deref() == Some("1");
    if !ok {
        let shown = match version {
            None => "None".to_string(),
            Some(Value::String(s)) => format!("'{s}'"),
            Some(v) => v.to_string(),
        };
        return Err(LockError::UnsupportedVersion(shown));
    }
    Ok(data)
}

/// Typed view of a parsed lockfile.
pub fn typed(lock: &Value) -> Result<Lockfile, serde_json::Error> {
    serde_json::from_value(lock.clone())
}

/// UTF-8 canonical JSON bytes of a parsed lockfile (what the Sigstore bundle signs).
pub fn lockfile_canonical_bytes(lock: &Value) -> Vec<u8> {
    toolpin_canonical::canonical_json(lock).into_bytes()
}

/// `sha256:<hex>` digest of the lockfile canonical JSON bytes.
pub fn lockfile_digest(lock: &Value) -> String {
    format!(
        "sha256:{}",
        toolpin_canonical::sha256_hex_bytes(&lockfile_canonical_bytes(lock))
    )
}

/// Serialise a lockfile the way `toolpin.lockfile.write_lock` does: 2-space indent, keys
/// sorted by code point, UTF-8, trailing newline.
pub fn write_lock_string(lock: &Value) -> String {
    let mut sorted = lock.clone();
    sort_keys(&mut sorted);
    let mut s = serde_json::to_string_pretty(&sorted).unwrap_or_default();
    s.push('\n');
    s
}

fn sort_keys(v: &mut Value) {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, mut val) in entries {
                sort_keys(&mut val);
                map.insert(k, val);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(sort_keys),
        _ => {}
    }
}

/// Identity/issuer policy for signature verification.
#[derive(Debug, Clone, Default)]
pub struct IdentityPolicy<'a> {
    /// Exact certificate identity.
    pub cert_identity: Option<&'a str>,
    /// Regular expression searched in the certificate identity.
    pub cert_identity_regexp: Option<&'a str>,
    /// Expected OIDC issuer.
    pub cert_oidc_issuer: Option<&'a str>,
}

/// Port of `toolpin.signing.match_identity`. Fail-closed when no identity is pinned.
///
/// The regexp uses the `regex` crate; Python `re` patterns with look-around or
/// back-references are rejected here (fail closed) instead of being evaluated.
pub fn match_identity(
    actual_identity: &str,
    actual_issuer: &str,
    policy: &IdentityPolicy<'_>,
) -> (bool, String) {
    let truthy = |o: Option<&str>| matches!(o, Some(s) if !s.is_empty());
    if !truthy(policy.cert_identity) && !truthy(policy.cert_identity_regexp) {
        return (
            false,
            "signature verification requires --cert-identity or --cert-identity-regexp".to_string(),
        );
    }
    if let Some(iss) = policy.cert_oidc_issuer {
        if actual_issuer != iss {
            return (
                false,
                format!("OIDC issuer mismatch: got {actual_issuer:?}, expected {iss:?}"),
            );
        }
    }
    if let Some(id) = policy.cert_identity {
        if actual_identity != id {
            return (
                false,
                format!("certificate identity mismatch: got {actual_identity:?}, expected {id:?}"),
            );
        }
    }
    if let Some(pattern) = policy.cert_identity_regexp {
        match regex::Regex::new(pattern) {
            Err(exc) => return (false, format!("invalid --cert-identity-regexp: {exc}")),
            Ok(rx) => {
                if !rx.is_match(actual_identity) {
                    return (
                        false,
                        format!(
                            "certificate identity {actual_identity:?} does not match regexp {pattern:?}"
                        ),
                    );
                }
            }
        }
    }
    (true, "ok".to_string())
}

/// Provenance fields always compared when pinned (not null).
pub const COMPARED_FIELDS: [&str; 7] = [
    "ecosystem",
    "runner",
    "package",
    "version",
    "executable_sha256",
    "script_sha256",
    "upstream_url",
];

fn py_repr(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(s)) => {
            // Close to Python repr for plain strings.
            if s.contains('\'') && !s.contains('"') {
                format!("\"{s}\"")
            } else {
                format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
            }
        }
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(other) => other.to_string(),
    }
}

/// Port of `toolpin.provenance.compare_provenance`.
///
/// `lock` is the parsed lockfile; `live` the live provenance (or `None`).
pub fn compare_provenance(
    lock: &Value,
    live: Option<&Value>,
    require_provenance: bool,
) -> Vec<Finding> {
    let pinned = lock.get("provenance").filter(|p| p.is_object());
    let Some(pinned) = pinned else {
        if require_provenance {
            return vec![Finding::new(
                "pin.provenance_missing",
                Severity::High,
                "lockfile has no provenance section (re-lock with 'toolpin lock' or omit --require-provenance)",
                "lock",
                None,
                "",
                vec![],
                None,
            )];
        }
        return vec![];
    };
    let Some(live) = live.filter(|l| l.is_object()) else {
        return vec![];
    };
    let mut diffs = Vec::new();
    for key in COMPARED_FIELDS {
        let want = pinned.get(key);
        if matches!(want, None | Some(Value::Null)) {
            continue;
        }
        let got = live.get(key);
        if want != got && !(got.is_none() && want == Some(&Value::Null)) {
            diffs.push(format!(
                "{key}: pinned={}, live={}",
                py_repr(want),
                py_repr(got)
            ));
        }
    }
    for opt in ["source_repository", "attestation", "package_sha256"] {
        let want = pinned.get(opt);
        let got = live.get(opt);
        let present = |v: Option<&Value>| !matches!(v, None | Some(Value::Null));
        if present(want) && present(got) && want != got {
            diffs.push(format!(
                "{opt}: pinned={}, live={}",
                py_repr(want),
                py_repr(got)
            ));
        }
    }
    if diffs.is_empty() {
        return vec![];
    }
    vec![Finding::new(
        "pin.provenance_changed",
        Severity::High,
        &format!(
            "server package provenance changed since pinning: {}",
            diffs.join("; ")
        ),
        "lock",
        None,
        "",
        vec![],
        None,
    )]
}

/// Strip userinfo, query string and fragment from a URL (`toolpin.provenance.sanitize_url`).
///
/// Returns `None` for empty input or when the scheme or host is missing. Invalid ports and
/// invalid IPv6 literals are errors in Python (`ValueError`); here they return `None`.
pub fn sanitize_url(url: Option<&str>) -> Option<String> {
    let url = url?.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c));
    if url.is_empty() {
        return None;
    }
    let (scheme, rest) = split_scheme(url)?;
    let rest = rest.strip_prefix("//")?;
    // authority ends at the first '/', '?' or '#'
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    let hostport = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    let (host, port) = split_host_port(hostport)?;
    if host.is_empty() {
        return None;
    }
    let host = host.to_lowercase();
    let host_fmt = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let netloc = match port {
        Some(p) => format!("{host_fmt}:{p}"),
        None => host_fmt,
    };
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let path = &tail[..path_end];
    let path = if path.is_empty() { "/" } else { path };
    Some(format!("{}://{netloc}{path}", scheme.to_lowercase()))
}

/// Split `scheme:` like `urllib.parse.urlsplit`: scheme starts with an ASCII letter and
/// contains letters, digits, `+`, `-`, `.`.
pub fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some((scheme, &url[colon + 1..]))
}

/// Split `host[:port]` or `[v6][:port]`; `Err`/`None` on invalid port or brackets.
#[allow(clippy::type_complexity)]
pub fn split_host_port(hostport: &str) -> Option<(String, Option<u32>)> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        // urlsplit validates bracketed hosts as IPv6 (zone id allowed).
        let bare = host.split('%').next().unwrap_or(host);
        if bare.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if after.is_empty() {
            return Some((host.to_string(), None));
        }
        let p = after.strip_prefix(':')?;
        return Some((host.to_string(), parse_port(p)?));
    }
    if hostport.contains('[') || hostport.contains(']') {
        return None;
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') {
                return None;
            }
            Some((h.to_string(), parse_port(p)?))
        }
        None => Some((hostport.to_string(), None)),
    }
}

/// Parse a port like `urlsplit`: empty means absent, otherwise decimal 0..=65535.
pub fn parse_port(p: &str) -> Option<Option<u32>> {
    if p.is_empty() {
        return Some(None);
    }
    if !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = p.parse().ok()?;
    if n > 65535 {
        return None;
    }
    Some(Some(n as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_entry_definition_snapshot_optional_roundtrip() {
        let raw = r#"{
            "version": 1,
            "generator": "toolpin 0.5.0",
            "pinned_at": "2026-12-24T00:00:00Z",
            "server": {"name": "demo", "version": "1.0", "instructions_sha256": null},
            "tools": {
                "ping": {
                    "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "description": "Ping",
                    "inputSchema_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                    "definition": {"name": "ping", "description": "Ping"}
                }
            }
        }"#;
        let v = parse_lock(raw).unwrap();
        let lf = typed(&v).unwrap();
        assert!(lf.tools["ping"].definition.is_some());
    }
}
