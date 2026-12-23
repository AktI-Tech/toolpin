"""SARIF 2.1.0 output for "toolpin scan" and "toolpin verify".

GitHub code scanning (and other SARIF viewers) can then show toolpin findings next to the
lockfile in a pull request. Each result carries its OWASP IDs as tags, and its OpenCRE, OWASP
ASVS and CWE references as tags (CWE tags use GitHub's "external/cwe/cwe-NNN" form) and in
properties.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from toolpin import __version__, owasp, references
from toolpin.findings import Finding

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/AktI-Tech/toolpin"
LEVELS = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings: list[Finding], artifact: str, command: str) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        ref = f.references
        if f.rule not in rules:
            rules[f.rule] = {
                "id": f.rule,
                "name": f.rule.replace(".", "_"),
                "shortDescription": {"text": f.rule},
                "helpUri": f"{INFO_URI}/blob/main/docs/owasp-mapping.md",
                "properties": {
                    "tags": [
                        "security",
                        *f.owasp,
                        *(f"external/cwe/{c.lower()}" for c in ref["cwe"]),
                        *(f"opencre/{c}" for c in ref["opencre"]),
                        *(f"asvs-{references.ASVS_VERSION}/{a}" for a in ref["asvs"]),
                    ],
                    "owasp": owasp.describe(f.owasp),
                    "opencre": ref["opencre"],
                    "asvs": ref["asvs"],
                    "asvsVersion": references.ASVS_VERSION,
                    "cwe": ref["cwe"],
                },
            }
        fp = hashlib.sha256(f"{f.rule}|{f.tool}|{f.location}|{f.message}".encode()).hexdigest()
        loc: dict = {
            "physicalLocation": {
                "artifactLocation": {"uri": artifact},
                "region": {"startLine": 1},
            }
        }
        if f.tool:
            loc["logicalLocations"] = [{"name": f.tool, "kind": "function"}]
        results.append(
            {
                "ruleId": f.rule,
                "level": LEVELS.get(f.severity, "warning"),
                "message": {"text": f.message + (f" (tool: {f.tool})" if f.tool else "")},
                "locations": [loc],
                "partialFingerprints": {"toolpinFinding/v1": fp},
                "properties": {
                    "severity": f.severity,
                    "location": f.location,
                    "owasp": f.owasp,
                    "references": ref,
                    "evidence": f.evidence,
                },
            }
        )
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "toolpin",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": f"toolpin/{command}/"},
                "results": results,
            }
        ],
    }


def write_sarif(path: str | Path, findings: list[Finding], artifact: str, command: str) -> None:
    data = to_sarif(findings, artifact, command)
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
