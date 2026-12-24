//! Finding objects shared by all pipeline stages (port of `toolpin.findings`), plus the
//! OpenCRE / OWASP ASVS 4.0.3 / CWE reference types (port of `toolpin.references`).
//!
//! The OWASP rule map (`toolpin.owasp`) is ported later; [`Finding::new`] therefore takes
//! the OWASP IDs explicitly, or they can be filled by the caller.

pub mod references;

pub use references::{References, ReferencesCatalog};

use serde::{Deserialize, Serialize};

/// Finding severity, ordered `info < low < medium < high`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

impl Severity {
    /// Parse a severity name (`"info"`, `"low"`, `"medium"`, `"high"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    /// The lowercase name used in JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Maximum evidence length in characters (`schemas/audit-record.v1.schema.json`).
pub const MAX_EVIDENCE_CHARS: usize = 200;

/// Truncate evidence like Python does: longer than 200 characters becomes the first 197
/// characters plus `"..."`. Python counts Unicode code points, so this counts `char`s.
pub fn truncate_evidence(evidence: &str) -> String {
    if evidence.chars().count() > MAX_EVIDENCE_CHARS {
        let mut s: String = evidence.chars().take(MAX_EVIDENCE_CHARS - 3).collect();
        s.push_str("...");
        s
    } else {
        evidence.to_string()
    }
}

/// A single finding. Field order and names match `Finding.to_dict()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule ID such as `screen.zero_width` or `http.ssrf_blocked`.
    pub rule: String,
    /// Severity.
    pub severity: Severity,
    /// Human-readable message.
    pub message: String,
    /// Where the finding was made: description | instructions | result | call | lock | http ...
    #[serde(default)]
    pub location: String,
    /// Tool name, if any.
    #[serde(default)]
    pub tool: Option<String>,
    /// Short evidence excerpt (at most 200 characters).
    #[serde(default)]
    pub evidence: String,
    /// OWASP MCP / ASI / LLM Top 10 IDs.
    #[serde(default)]
    pub owasp: Vec<String>,
    /// OpenCRE, ASVS and CWE references (Stage 3; optional in older audit records).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub references: Option<References>,
}

impl Finding {
    /// Build a finding, truncating evidence. `references` is filled from `catalog` when given.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rule: &str,
        severity: Severity,
        message: &str,
        location: &str,
        tool: Option<String>,
        evidence: &str,
        owasp: Vec<String>,
        catalog: Option<&ReferencesCatalog>,
    ) -> Self {
        let references = catalog.map(|c| {
            c.lookup(
                rule,
                if location.is_empty() {
                    None
                } else {
                    Some(location)
                },
            )
        });
        Self {
            rule: rule.to_string(),
            severity,
            message: message.to_string(),
            location: location.to_string(),
            tool,
            evidence: truncate_evidence(evidence),
            owasp,
            references,
        }
    }
}

/// Highest severity among `findings`, or `info` when empty.
pub fn max_severity(findings: &[Finding]) -> Severity {
    findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info)
}

/// Findings whose severity is at least `floor`.
pub fn at_least(findings: &[Finding], floor: Severity) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| f.severity >= floor)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_truncation_counts_chars() {
        let e = "é".repeat(201);
        let t = truncate_evidence(&e);
        assert_eq!(t.chars().count(), 200);
        assert!(t.ends_with("..."));
        assert_eq!(truncate_evidence(&"a".repeat(200)).len(), 200);
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Medium < Severity::High);
        let f = |s| Finding::new("a.b", s, "m", "", None, "", vec![], None);
        let fs = vec![f(Severity::Low), f(Severity::High), f(Severity::Medium)];
        assert_eq!(max_severity(&fs), Severity::High);
        assert_eq!(at_least(&fs, Severity::Medium).len(), 2);
        assert_eq!(max_severity(&[]), Severity::Info);
    }
}
