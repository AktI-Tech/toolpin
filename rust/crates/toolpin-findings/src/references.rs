//! OpenCRE, OWASP ASVS 4.0.3 and CWE references per rule key.
//!
//! The data lives in the language-neutral file `conformance/references.json`
//! (schema `schemas/conformance-references.v1.schema.json`). Lookup order is the same as
//! `toolpin.references.references` and `toolpin.owasp.owasp_ids`: try
//! `<rule>@<location>`, `<family>@<location>`, `<rule>`, `<family>` and take the first key
//! that exists (family = the rule ID before the first dot).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Schema identifier of the references vector file.
pub const REFERENCES_SCHEMA: &str = "toolpin-conformance-references/1";

/// OpenCRE, ASVS and CWE IDs for one finding. Any list may be empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct References {
    /// OpenCRE IDs (`NNN-NNN`).
    #[serde(default)]
    pub opencre: Vec<String>,
    /// OWASP ASVS requirement IDs (`V<chapter>.<section>.<requirement>`).
    #[serde(default)]
    pub asvs: Vec<String>,
    /// CWE IDs (`CWE-<n>`).
    #[serde(default)]
    pub cwe: Vec<String>,
}

/// Source URLs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sources {
    /// OpenCRE home page.
    #[serde(rename = "OpenCRE", default)]
    pub opencre: String,
    /// ASVS release.
    #[serde(rename = "ASVS", default)]
    pub asvs: String,
    /// CWE home page.
    #[serde(rename = "CWE", default)]
    pub cwe: String,
}

/// ID -> name tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogNames {
    /// OpenCRE names.
    #[serde(default)]
    pub opencre: BTreeMap<String, String>,
    /// ASVS requirement texts.
    #[serde(default)]
    pub asvs: BTreeMap<String, String>,
    /// CWE names.
    #[serde(default)]
    pub cwe: BTreeMap<String, String>,
}

/// Parsed `conformance/references.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferencesCatalog {
    /// `toolpin-conformance-references/1`.
    pub schema: String,
    /// Free-form note.
    #[serde(default)]
    pub note: Option<String>,
    /// ASVS version the IDs refer to (`4.0.3`).
    pub asvs_version: String,
    /// Source URLs.
    #[serde(default)]
    pub sources: Sources,
    /// ID -> name tables.
    #[serde(default)]
    pub catalog: CatalogNames,
    /// Rule key -> references.
    pub rules: BTreeMap<String, References>,
}

impl ReferencesCatalog {
    /// Parse the JSON text of `conformance/references.json`.
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Lookup keys in priority order.
    pub fn lookup_keys(rule: &str, location: Option<&str>) -> Vec<String> {
        let family = rule.split('.').next().unwrap_or(rule);
        let mut keys = Vec::with_capacity(4);
        if let Some(loc) = location.filter(|l| !l.is_empty()) {
            keys.push(format!("{rule}@{loc}"));
            keys.push(format!("{family}@{loc}"));
        }
        keys.push(rule.to_string());
        keys.push(family.to_string());
        keys
    }

    /// References for a finding; empty lists when no key matches.
    pub fn lookup(&self, rule: &str, location: Option<&str>) -> References {
        for key in Self::lookup_keys(rule, location) {
            if let Some(r) = self.rules.get(&key) {
                return r.clone();
            }
        }
        References::default()
    }
}

/// `https://www.opencre.org/cre/<id>`
pub fn opencre_url(cre_id: &str) -> String {
    format!("https://www.opencre.org/cre/{cre_id}")
}

/// `https://cwe.mitre.org/data/definitions/<n>.html`
pub fn cwe_url(cwe_id: &str) -> String {
    format!(
        "https://cwe.mitre.org/data/definitions/{}.html",
        cwe_id.strip_prefix("CWE-").unwrap_or(cwe_id)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_key_order() {
        assert_eq!(
            ReferencesCatalog::lookup_keys("screen.zero_width", Some("result")),
            vec![
                "screen.zero_width@result",
                "screen@result",
                "screen.zero_width",
                "screen"
            ]
        );
        assert_eq!(
            ReferencesCatalog::lookup_keys("pin", None),
            vec!["pin", "pin"]
        );
    }
}
