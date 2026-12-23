//! Verify logs written by the Python implementation (`toolpin.audit.AuditLog`), including
//! tampered variants. Expected results are exactly what `toolpin.audit.verify` returned.

use std::path::Path;

use toolpin_audit::verify_path;

fn check(name: &str, ok: bool, records: usize, message: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let r = verify_path(&path).unwrap();
    assert_eq!(
        (r.ok, r.records, r.message.as_str()),
        (ok, records, message),
        "{name}"
    );
}

const HEAD: &str =
    "OK: 4 records, head fa3af096e2bad863f8c610db64cce2cdcd7a8b901fd90830e2909d9df7d235ce";

#[test]
fn python_written_logs() {
    check("good.jsonl", true, 4, HEAD);
    check("blank.jsonl", true, 4, HEAD);
    check("compact.jsonl", true, 4, HEAD);
    check("escaped.jsonl", true, 4, HEAD);
    check(
        "truncated.jsonl",
        true,
        2,
        "OK: 2 records, head be5542f2cc9fbe692f73ffb4fa34875c2db51219f777e69666a123523aba4492",
    );
    check(
        "modified.jsonl",
        false,
        1,
        "line 2: record hash mismatch (record was modified)",
    );
    check(
        "nohash.jsonl",
        false,
        1,
        "line 2: record hash mismatch (record was modified)",
    );
    check(
        "deleted.jsonl",
        false,
        1,
        "line 2: chain broken (prev hash mismatch)",
    );
    check(
        "reordered.jsonl",
        false,
        0,
        "line 1: chain broken (prev hash mismatch)",
    );
    check("badjson.jsonl", false, 1, "line 2: not valid JSON");
    check(
        "seqgap.jsonl",
        false,
        2,
        "line 3: sequence gap (expected 2, got 5)",
    );
    check(
        "seqfloat.jsonl",
        false,
        2,
        "line 3: chain broken (prev hash mismatch)",
    );
    // Python raises TypeError on a non-object record; Rust reports a failure instead.
    let r = verify_path(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/array.jsonl"))
        .unwrap();
    assert!(!r.ok);
}

#[test]
fn record_line_matches_python_writer() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    for line in text.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(toolpin_audit::record_line(&rec), format!("{line}\n"));
    }
}
