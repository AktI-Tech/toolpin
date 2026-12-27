//! Hash-chained JSONL audit log: record types and verifier (port of `toolpin.audit`).
//!
//! Each record contains `prev` (hash of the previous record) and `hash` (SHA-256 of the
//! record's canonical JSON without the `hash` field). The first record's `prev` is 64 zeros.
//! Verification returns the same `(ok, records_checked, message)` triples and messages as
//! the Python implementation, so CLI output (`OK: N records, head ...`) stays identical.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use toolpin_canonical::{canonical_json, sha256_hex_bytes};

/// `prev` of the first record.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Audit event names listed in `schemas/audit-record.v1.schema.json`.
pub const EVENTS: [&str; 31] = [
    "session_start",
    "session_end",
    "initialize",
    "discover",
    "tools_list",
    "tools_list_changed",
    "tools_screened",
    "tools_refresh_failed",
    "tool_call",
    "tool_call_blocked",
    "confirmation_requested",
    "confirmation",
    "session_tainted",
    "result_screened",
    "error_screened",
    "catalog_screened",
    "catalog_pinning",
    "ui_app_screened",
    "catalog_access_blocked",
    "server_identity",
    "server_request",
    "server_request_screened",
    "server_request_blocked",
    "notification_screened",
    "notification_redacted",
    "server_request_redacted",
    "relay_rejected",
    "dropped_server_output",
    "proxy_error",
    "http_request",
    "lock_verification",
];

/// The fixed fields of an audit record. Event-specific fields are free-form and kept in
/// [`AuditRecord::extra`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Sequence number, starting at 0.
    pub seq: u64,
    /// ISO 8601 timestamp.
    pub ts: String,
    /// Event name.
    pub event: String,
    /// OWASP IDs.
    pub owasp: Vec<String>,
    /// Previous record hash.
    pub prev: String,
    /// This record's hash.
    pub hash: String,
    /// Event-specific fields.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// Result of [`verify_bytes`] / [`verify_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    /// Chain is intact.
    pub ok: bool,
    /// Records checked before the failure (or in total).
    pub records: usize,
    /// Message, identical to the Python verifier's message.
    pub message: String,
}

/// Errors reading the log file.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// I/O error.
    #[error("cannot read audit log: {0}")]
    Io(#[from] std::io::Error),
}

fn py_repr_value(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(s)) => format!("{s:?}"),
        Some(Value::Bool(b)) => if *b { "True" } else { "False" }.to_string(),
        Some(other) => other.to_string(),
    }
}

/// Python `str.strip()` considers these whitespace.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python equality for `seq`: `True == 1`, `1.0 == 1`, `"0" != 0`.
fn seq_equals(seq: Option<&Value>, n: usize) -> bool {
    match seq {
        Some(Value::Bool(b)) => (*b as usize) == n,
        Some(Value::Number(num)) => {
            let t = num.as_str();
            if let Ok(i) = t.parse::<u128>() {
                return i == n as u128;
            }
            t.parse::<f64>().map(|f| f == n as f64).unwrap_or(false)
        }
        _ => false,
    }
}

/// Compute the hash a record claims to have: SHA-256 of canonical JSON without `hash`.
pub fn record_hash(record: &Value) -> String {
    let mut r = record.clone();
    if let Some(obj) = r.as_object_mut() {
        obj.remove("hash");
    }
    sha256_hex_bytes(canonical_json(&r).as_bytes())
}

/// Verify a hash-chained audit log held in memory.
pub fn verify_bytes(data: &[u8]) -> VerifyResult {
    let fail = |records: usize, message: String| VerifyResult {
        ok: false,
        records,
        message,
    };
    let text = match std::str::from_utf8(data) {
        Ok(t) => t,
        // Python raises UnicodeDecodeError here; report it as a failure instead.
        Err(_) => return fail(0, "audit log is not valid UTF-8".to_string()),
    };
    let mut prev = GENESIS.to_string();
    let mut n = 0usize;
    for (idx, line) in text.split('\n').enumerate() {
        let lineno = idx + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim_matches(is_py_space).is_empty() {
            continue;
        }
        let mut rec: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return fail(n, format!("line {lineno}: not valid JSON")),
        };
        let Some(obj) = rec.as_object_mut() else {
            // Python raises AttributeError (no .pop) for non-object records.
            return fail(n, format!("line {lineno}: not a JSON object"));
        };
        let claimed = obj.remove("hash");
        if obj.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return fail(
                n,
                format!("line {lineno}: chain broken (prev hash mismatch)"),
            );
        }
        if !seq_equals(obj.get("seq"), n) {
            return fail(
                n,
                format!(
                    "line {lineno}: sequence gap (expected {n}, got {})",
                    py_repr_value(obj.get("seq"))
                ),
            );
        }
        let computed = sha256_hex_bytes(canonical_json(&rec).as_bytes());
        if claimed.as_ref().and_then(Value::as_str) != Some(computed.as_str()) {
            return fail(
                n,
                format!("line {lineno}: record hash mismatch (record was modified)"),
            );
        }
        prev = computed;
        n += 1;
    }
    VerifyResult {
        ok: true,
        records: n,
        message: format!("OK: {n} records, head {prev}"),
    }
}

/// Verify an audit log file.
pub fn verify_path(path: &Path) -> Result<VerifyResult, AuditError> {
    Ok(verify_bytes(&std::fs::read(path)?))
}

/// Serialise a record as one log line, like `AuditLog.log`: `json.dumps(rec,
/// ensure_ascii=False, sort_keys=True)` (default separators `", "` and `": "`) plus `\n`.
pub fn record_line(record: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::String(_) => out.push_str(&canonical_json(v)),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort_unstable();
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&canonical_json(&Value::String((*k).clone())));
                    out.push_str(": ");
                    if let Some(val) = map.get(*k) {
                        write(val, out);
                    }
                }
                out.push('}');
            }
            other => out.push_str(&canonical_json(other)),
        }
    }
    let mut s = String::new();
    write(record, &mut s);
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage4_policy_sha256_and_identity_fields_verify() {
        let mut rec = serde_json::json!({
            "seq": 0,
            "ts": "2026-12-24T00:00:00Z",
            "event": "tool_call",
            "owasp": ["MCP01"],
            "prev": GENESIS,
            "policy_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "agent_id": "agent-1",
            "principal_sub": "user-42",
            "actor_act": {"sub": "svc-proxy"},
            "credential_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        });
        let h = record_hash(&rec);
        rec.as_object_mut()
            .unwrap()
            .insert("hash".into(), Value::String(h));
        let line = record_line(&rec);
        let res = verify_bytes(line.as_bytes());
        assert!(res.ok, "verify failed: {}", res.message);
        assert_eq!(res.records, 1);
        let parsed: AuditRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(
            parsed.extra.get("policy_sha256").and_then(Value::as_str),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            parsed.extra.get("agent_id").and_then(Value::as_str),
            Some("agent-1")
        );
    }
}
