//! Language-neutral conformance tests. These load the real JSON files from the repository's
//! `conformance/` directory (the same files the Python tests load) and check the Rust
//! foundation crates against them.

use std::path::{Path, PathBuf};

use serde_json::Value;

fn repo_root() -> PathBuf {
    // rust/crates/toolpin-conformance -> repository root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn load(rel: &str) -> Value {
    let path = repo_root().join(rel);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string {key}"))
        .to_string()
}

fn opt_s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

fn rule_of(f: Option<toolpin_findings::Finding>) -> Option<String> {
    f.map(|f| f.rule)
}

// ------------------------------------------------------------------ canonical.json

#[test]
fn canonical_vectors() {
    let doc = load("conformance/canonical.json");
    assert_eq!(s(&doc, "schema"), "toolpin-conformance-canonical/1");
    let cases = doc["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = s(case, "id");
        let value =
            toolpin_canonical::parse(&s(case, "json")).unwrap_or_else(|e| panic!("{id}: {e}"));
        let canon = toolpin_canonical::canonical_json(&value);
        assert_eq!(canon, s(case, "canonical"), "canonical text for {id}");
        assert_eq!(
            toolpin_canonical::sha256_hex(&value),
            s(case, "sha256"),
            "sha256 for {id}"
        );
        if let Some(fp) = opt_s(case, "tool_fingerprint") {
            assert_eq!(
                toolpin_canonical::tool_fingerprint(&value),
                fp,
                "tool fingerprint for {id}"
            );
        }
    }
    println!("canonical.json: {} cases passed", cases.len());
}

// ------------------------------------------------------------------ references.json

#[test]
fn references_vectors() {
    let path = repo_root().join("conformance/references.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let cat = toolpin_findings::ReferencesCatalog::from_json(&text).unwrap();
    assert_eq!(cat.schema, toolpin_findings::references::REFERENCES_SCHEMA);
    assert_eq!(cat.asvs_version, "4.0.3");
    assert!(!cat.rules.is_empty());

    let cre_ok = |id: &str| {
        id.len() == 7
            && id.as_bytes()[3] == b'-'
            && id
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 3 || b.is_ascii_digit())
    };
    let cwe_ok = |id: &str| {
        id.strip_prefix("CWE-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let asvs_ok = |id: &str| {
        let Some(rest) = id.strip_prefix('V') else {
            return false;
        };
        let parts: Vec<&str> = rest.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut checked = 0;
    for (key, refs) in &cat.rules {
        for id in &refs.opencre {
            assert!(
                cre_ok(id) && cat.catalog.opencre.contains_key(id),
                "{key}: opencre {id}"
            );
        }
        for id in &refs.asvs {
            assert!(
                asvs_ok(id) && cat.catalog.asvs.contains_key(id),
                "{key}: asvs {id}"
            );
        }
        for id in &refs.cwe {
            assert!(
                cwe_ok(id) && cat.catalog.cwe.contains_key(id),
                "{key}: cwe {id}"
            );
        }
        let (rule, loc) = match key.split_once('@') {
            Some((r, l)) => (r, Some(l)),
            None => (key.as_str(), None),
        };
        assert_eq!(&cat.lookup(rule, loc), refs, "lookup of {key}");
        checked += 1;
    }
    let generic = cat.lookup("screen.zero_width", Some("nowhere"));
    assert_eq!(generic, cat.rules["screen.zero_width"]);
    assert_eq!(
        cat.lookup("no_such.rule", None),
        toolpin_findings::References::default()
    );
    println!("references.json: {checked} rule keys checked");
}

// ------------------------------------------------------------------ lockfile-signing.json

#[test]
fn lockfile_signing_canonical_digest_vectors() {
    let doc = load("conformance/lockfile-signing.json");
    assert_eq!(s(&doc, "schema"), "toolpin-conformance-lockfile-signing/1");
    let cases = doc["canonical_digest_cases"].as_array().unwrap();
    for case in cases {
        let lock = &case["lock"];
        let bytes = toolpin_lock::lockfile_canonical_bytes(lock);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            s(case, "canonical_json"),
            "{}",
            s(case, "id")
        );
        let parsed = toolpin_lock::parse_lock(&serde_json::to_string(lock).unwrap()).unwrap();
        assert_eq!(
            toolpin_lock::lockfile_digest(&parsed),
            format!("sha256:{}", toolpin_canonical::sha256_hex(lock))
        );
        let typed = toolpin_lock::typed(lock).unwrap();
        assert_eq!(typed.version, 1);
    }
    println!(
        "lockfile-signing.json canonical_digest_cases: {} passed",
        cases.len()
    );
}

#[test]
fn lockfile_signing_identity_vectors() {
    let doc = load("conformance/lockfile-signing.json");
    let cases = doc["identity_match_cases"].as_array().unwrap();
    for case in cases {
        let policy = toolpin_lock::IdentityPolicy {
            cert_identity: opt_s(case, "cert_identity"),
            cert_identity_regexp: opt_s(case, "cert_identity_regexp"),
            cert_oidc_issuer: opt_s(case, "cert_oidc_issuer"),
        };
        let (ok, _) = toolpin_lock::match_identity(
            &s(case, "actual_identity"),
            &s(case, "actual_issuer"),
            &policy,
        );
        assert_eq!(
            ok,
            case["expected_ok"].as_bool().unwrap(),
            "{}",
            s(case, "id")
        );
    }
    println!(
        "lockfile-signing.json identity_match_cases: {} passed",
        cases.len()
    );
}

#[test]
fn lockfile_signing_url_sanitize_vectors() {
    let doc = load("conformance/lockfile-signing.json");
    let cases = doc["url_sanitize_cases"].as_array().unwrap();
    for case in cases {
        let got = toolpin_lock::sanitize_url(opt_s(case, "input"));
        let want = opt_s(case, "expected").map(str::to_string);
        assert_eq!(got, want, "{}", s(case, "id"));
    }
    println!(
        "lockfile-signing.json url_sanitize_cases: {} passed",
        cases.len()
    );
}

#[test]
fn lockfile_signing_provenance_diff_vectors() {
    let doc = load("conformance/lockfile-signing.json");
    let cases = doc["provenance_diff_cases"].as_array().unwrap();
    for case in cases {
        let mut lock = serde_json::Map::new();
        lock.insert("version".into(), Value::from(1));
        if !case["pinned"].is_null() {
            lock.insert("provenance".into(), case["pinned"].clone());
        }
        let live = if case["live"].is_null() {
            None
        } else {
            Some(&case["live"])
        };
        let findings = toolpin_lock::compare_provenance(
            &Value::Object(lock),
            live,
            case["require_provenance"].as_bool().unwrap(),
        );
        let rules: Vec<String> = findings.iter().map(|f| f.rule.clone()).collect();
        assert_eq!(rules, strings(case, "expected_rules"), "{}", s(case, "id"));
    }
    println!(
        "lockfile-signing.json provenance_diff_cases: {} passed",
        cases.len()
    );
}

// ------------------------------------------------------------------ http-proxy.json

#[test]
fn http_origin_vectors() {
    let doc = load("conformance/http-proxy.json");
    assert_eq!(s(&doc, "schema"), "toolpin-conformance-http-proxy/1");
    let cases = doc["origin_cases"].as_array().unwrap();
    for case in cases {
        let f = toolpin_http::validate_origin(
            opt_s(case, "origin"),
            &strings(case, "allowed"),
            case["require_origin"].as_bool().unwrap(),
        );
        assert_eq!(
            rule_of(f),
            opt_s(case, "expect_rule").map(str::to_string),
            "{}",
            s(case, "id")
        );
    }
    println!("http-proxy.json origin_cases: {} passed", cases.len());
}

#[test]
fn http_host_vectors() {
    let doc = load("conformance/http-proxy.json");
    let cases = doc["host_cases"].as_array().unwrap();
    for case in cases {
        let f = toolpin_http::validate_host(
            opt_s(case, "host"),
            &strings(case, "allowed"),
            &s(case, "bind_host"),
            case["bind_port"].as_i64().unwrap(),
        );
        assert_eq!(
            rule_of(f),
            opt_s(case, "expect_rule").map(str::to_string),
            "{}",
            s(case, "id")
        );
    }
    println!("http-proxy.json host_cases: {} passed", cases.len());
}

#[test]
fn http_protocol_version_vectors() {
    let doc = load("conformance/http-proxy.json");
    let cases = doc["protocol_version_cases"].as_array().unwrap();
    for case in cases {
        let f = toolpin_http::validate_protocol_version(
            opt_s(case, "version"),
            case["strict"].as_bool().unwrap(),
        );
        assert_eq!(
            rule_of(f),
            opt_s(case, "expect_rule").map(str::to_string),
            "{}",
            s(case, "id")
        );
    }
    println!(
        "http-proxy.json protocol_version_cases: {} passed",
        cases.len()
    );
}

#[test]
fn http_mcp_header_vectors() {
    let doc = load("conformance/http-proxy.json");
    let cases = doc["mcp_header_cases"].as_array().unwrap();
    for case in cases {
        let headers: Vec<(String, String)> = case["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let f = toolpin_http::validate_mcp_headers(
            &headers,
            &case["body"],
            case["strict"].as_bool().unwrap(),
        );
        assert_eq!(
            rule_of(f),
            opt_s(case, "expect_rule").map(str::to_string),
            "{}",
            s(case, "id")
        );
    }
    println!("http-proxy.json mcp_header_cases: {} passed", cases.len());
}

#[test]
fn http_ssrf_ip_vectors() {
    let doc = load("conformance/http-proxy.json");
    let cases = doc["ssrf_ip_cases"].as_array().unwrap();
    for case in cases {
        let blocked =
            toolpin_http::validate_ip(&s(case, "ip"), case["allow_private"].as_bool().unwrap())
                .is_some();
        assert_eq!(
            blocked,
            case["blocked"].as_bool().unwrap(),
            "{}",
            s(case, "id")
        );
    }
    println!("http-proxy.json ssrf_ip_cases: {} passed", cases.len());
}

#[test]
fn http_ssrf_url_vectors() {
    let doc = load("conformance/http-proxy.json");
    let cases = doc["ssrf_url_cases"].as_array().unwrap();
    for case in cases {
        let blocked = toolpin_http::upstream_url_blocked(
            &s(case, "url"),
            case["allow_private"].as_bool().unwrap(),
        );
        assert_eq!(
            blocked,
            case["blocked"].as_bool().unwrap(),
            "{}",
            s(case, "id")
        );
    }
    println!("http-proxy.json ssrf_url_cases: {} passed", cases.len());
}

// ------------------------------------------------------------------ Stage 1/2 files
// screen, redact, policy and relay vectors need crates that are not ported yet. Check that
// they are present, parse as JSON and carry the expected schema id, so a later port starts
// from files the Rust side can already read.

#[test]
fn stage1_2_vector_files_are_readable() {
    for (file, schema) in [
        ("conformance/screen.json", "toolpin-conformance-screen/1"),
        ("conformance/redact.json", "toolpin-conformance-redact/1"),
        ("conformance/policy.json", "toolpin-conformance-policy/1"),
        (
            "conformance/policy-invalid.json",
            "toolpin-conformance-policy-invalid/1",
        ),
        (
            "conformance/fuzz-seeds.json",
            "toolpin-conformance-fuzz-seeds/1",
        ),
    ] {
        let doc = load(file);
        assert_eq!(s(&doc, "schema"), schema, "{file}");
    }
    let mut relay = 0;
    for entry in std::fs::read_dir(repo_root().join("conformance/relay")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "json") {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            assert!(v.get("steps").is_some(), "{} has no steps", p.display());
            relay += 1;
        }
    }
    assert!(relay > 0);
    println!(
        "stage 1/2 files readable: 5 unit files + {relay} relay vectors (behaviour not ported yet)"
    );
}

#[test]
fn http_duplicate_header_vectors() {
    let doc = load("conformance/http-proxy.json");
    let cases = doc["duplicate_header_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let headers: Vec<(String, String)> = case["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| {
                let arr = pair.as_array().unwrap();
                (
                    arr[0].as_str().unwrap().to_string(),
                    arr[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let findings = toolpin_http::validate_duplicate_headers(&headers);
        let rules: Vec<String> = findings.iter().map(|f| f.rule.clone()).collect();
        assert_eq!(rules, strings(case, "expect_rules"), "{}", s(case, "id"));
        let expect_status = case["expect_status"].as_u64();
        if findings.is_empty() {
            assert_eq!(expect_status, None, "{}", s(case, "id"));
        } else {
            assert_eq!(expect_status, Some(400), "{}", s(case, "id"));
        }
    }
    println!(
        "http-proxy.json duplicate_header_cases: {} passed",
        cases.len()
    );
}

#[test]
fn pinning_fingerprint_vectors() {
    let doc = load("conformance/pinning.json");
    assert_eq!(s(&doc, "schema"), "toolpin-conformance-pinning/1");
    let cases = doc["fingerprint_cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let tools = case["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2, "{}", s(case, "id"));
        let fp0 = toolpin_canonical::tool_fingerprint(&tools[0]);
        let fp1 = toolpin_canonical::tool_fingerprint(&tools[1]);
        assert_eq!(
            fp0 == fp1,
            case["same"].as_bool().unwrap(),
            "{}",
            s(case, "id")
        );
    }
    println!(
        "pinning.json fingerprint_cases: {} passed (drift_cases deferred to Stage 5)",
        cases.len()
    );
}

#[test]
fn stage4_deferred_vector_files_are_readable() {
    // Schema readability check only: behavior for these Stage 4 modules is deferred to Stage 5.
    for (file, schema) in [
        (
            "conformance/classifier.json",
            "toolpin-conformance-classifier-v1",
        ),
        (
            "conformance/client-config.json",
            "toolpin-conformance-client-config/1",
        ),
        ("conformance/pinning.json", "toolpin-conformance-pinning/1"),
        (
            "conformance/policy-diff.json",
            "toolpin-conformance-policy-diff/1",
        ),
        (
            "conformance/multi-server.json",
            "toolpin-conformance-multi-server/1",
        ),
        ("conformance/a2a.json", "toolpin-conformance-a2a/1"),
        ("conformance/sandbox.json", "toolpin-conformance-sandbox/1"),
        (
            "conformance/audit-head.json",
            "toolpin-conformance-audit-head/1",
        ),
        (
            "conformance/advisory.json",
            "toolpin-conformance-advisory/1",
        ),
    ] {
        let doc = load(file);
        assert_eq!(s(&doc, "schema"), schema, "{file}");
    }
    println!("stage 4 deferred files readable: 9 unit files (behavior not ported yet)");
}
