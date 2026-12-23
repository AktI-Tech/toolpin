"""Tests for server package provenance, backward-compatibility and SBOM workflow (Stage 3)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from toolpin.cli import main
from toolpin.lockfile import build_lock, read_lock, write_lock
from toolpin.provenance import compare_provenance, extract_provenance, sanitize_url

ROOT = Path(__file__).resolve().parent.parent
CONFORMANCE = json.loads(
    (ROOT / "conformance" / "lockfile-signing.json").read_text(encoding="utf-8")
)
SERVERS = ROOT / "examples" / "servers"


def test_extract_provenance_ecosystems(tmp_path):
    p_uvx = extract_provenance(["uvx", "mcp-server-git==0.6.2", "--token", "secret123"])
    assert p_uvx["ecosystem"] == "pypi"
    assert p_uvx["runner"] == "uvx"
    assert p_uvx["package"] == "mcp-server-git"
    assert p_uvx["version"] == "0.6.2"
    assert "secret123" not in json.dumps(p_uvx)

    p_uv = extract_provenance(["uv", "tool", "run", "--from", "my-mcp==2.0.0", "my-mcp"])
    assert (
        p_uv["ecosystem"] == "pypi" and p_uv["package"] == "my-mcp" and p_uv["version"] == "2.0.0"
    )

    p_pipx = extract_provenance(["pipx", "run", "pkg-demo==1.4.0"])
    assert (
        p_pipx["ecosystem"] == "pypi"
        and p_pipx["runner"] == "pipx"
        and p_pipx["version"] == "1.4.0"
    )

    p_npx = extract_provenance(
        ["npx", "-y", "@modelcontextprotocol/server-filesystem@0.5.1", "/tmp"]
    )
    assert p_npx["ecosystem"] == "npm"
    assert p_npx["runner"] == "npx"
    assert p_npx["package"] == "@modelcontextprotocol/server-filesystem"
    assert p_npx["version"] == "0.5.1"

    p_pnpm = extract_provenance(["pnpm", "dlx", "simple-mcp@3.1.0"])
    assert (
        p_pnpm["ecosystem"] == "npm"
        and p_pnpm["package"] == "simple-mcp"
        and p_pnpm["version"] == "3.1.0"
    )

    script = tmp_path / "srv.py"
    script.write_text("print(1)\n", encoding="utf-8")
    p_local = extract_provenance([sys.executable, str(script), "--api-key=supersecret"])
    assert p_local["ecosystem"] == "local"
    assert p_local["executable_sha256"] is not None and len(p_local["executable_sha256"]) == 64
    assert p_local["script_sha256"] is not None and len(p_local["script_sha256"]) == 64
    assert "supersecret" not in json.dumps(p_local)

    p_http = extract_provenance(
        upstream_url="https://user:pass@mcp.example.com:8443/v1/mcp?token=abc#frag",
        source_repository="https://tok@github.com/AktI-Tech/toolpin?x=1",
        attestation="slsa:sha256:deadbeef",
    )
    assert p_http["ecosystem"] == "http"
    assert p_http["upstream_url"] == "https://mcp.example.com:8443/v1/mcp"
    assert p_http["source_repository"] == "https://github.com/AktI-Tech/toolpin"
    assert p_http["attestation"] == "slsa:sha256:deadbeef"
    assert "pass" not in json.dumps(p_http) and "token=abc" not in json.dumps(p_http)


def test_unsigned_legacy_v1_lockfile_without_provenance_remains_compatible(tmp_path):
    lock = build_lock(
        {"name": "legacy", "version": "0.1"},
        None,
        [{"name": "t", "description": "d", "inputSchema": {"type": "object"}}],
    )
    assert "provenance" not in lock
    p = tmp_path / "legacy.lock"
    write_lock(p, lock)
    loaded = read_lock(p)
    live = extract_provenance(["uvx", "demo==1.0.0"])
    assert compare_provenance(loaded, live, require_provenance=False) == []
    req = compare_provenance(loaded, live, require_provenance=True)
    assert [f.rule for f in req] == ["pin.provenance_missing"]


def test_cli_lock_records_provenance_and_detects_script_drift(tmp_path, capsys):
    (tmp_path / "_minimcp.py").write_text(
        (SERVERS / "_minimcp.py").read_text(encoding="utf-8"), encoding="utf-8"
    )
    srv = tmp_path / "server_copy.py"
    srv.write_text((SERVERS / "benign_server.py").read_text(encoding="utf-8"), encoding="utf-8")
    lock_path = tmp_path / "toolpin.lock"

    rc = main(["lock", "--lock", str(lock_path), "--", sys.executable, str(srv)])
    assert rc == 0
    lock = read_lock(lock_path)
    assert lock["provenance"]["ecosystem"] == "local"
    assert lock["provenance"]["script_sha256"]

    # Validate against lockfile.v1.schema.json
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / "schemas" / "lockfile.v1.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(lock)

    # Verify passes before tampering
    assert main(["verify", "--lock", str(lock_path), "--", sys.executable, str(srv)]) == 0

    # Append a comment to the script (same tools, different script SHA-256)
    srv.write_text(srv.read_text(encoding="utf-8") + "\n# modified\n", encoding="utf-8")
    capsys.readouterr()
    rc_drift = main(["verify", "--lock", str(lock_path), "--json", "--", sys.executable, str(srv)])
    assert rc_drift == 1
    out = json.loads(capsys.readouterr().out)
    assert out["drift"] is True
    assert any(f["rule"] == "pin.provenance_changed" for f in out["findings"])

    # --require-provenance on run fails closed with exit 2
    rc_run = main(
        [
            "run",
            "--lock",
            str(lock_path),
            "--require-provenance",
            "--",
            sys.executable,
            str(srv),
        ]
    )
    assert rc_run == 2
    assert "pin.provenance_changed" in capsys.readouterr().err


def test_cli_http_require_provenance_fails_closed_on_upstream_mismatch(tmp_path, capsys):
    src = tmp_path / "tools.json"
    src.write_text(json.dumps({"serverInfo": {"name": "s"}, "tools": []}), encoding="utf-8")
    lock_path = tmp_path / "http.lock"
    assert (
        main(
            [
                "lock",
                "--lock",
                str(lock_path),
                "--from-json",
                str(src),
                "--upstream-url",
                "https://mcp.example.com/v1?secret=nope",
            ]
        )
        == 0
    )
    lock = read_lock(lock_path)
    assert lock["provenance"]["upstream_url"] == "https://mcp.example.com/v1"

    rc = main(
        [
            "http",
            "--upstream",
            "https://other.example.com/v1",
            "--lock",
            str(lock_path),
            "--require-provenance",
        ]
    )
    assert rc == 2
    assert "pin.provenance_changed" in capsys.readouterr().err


def test_conformance_provenance_and_url_vectors():
    for case in CONFORMANCE["url_sanitize_cases"]:
        assert sanitize_url(case["input"]) == case["expected"], case["id"]

    for case in CONFORMANCE["provenance_diff_cases"]:
        lock = {"version": 1, "tools": {}}
        if case["pinned"] is not None:
            lock["provenance"] = case["pinned"]
        fs = compare_provenance(
            lock,
            case["live"],
            require_provenance=case["require_provenance"],
        )
        assert [f.rule for f in fs] == case["expected_rules"], case["id"]


def test_sbom_workflow_yaml_and_sha_pins():
    wf_path = ROOT / ".github" / "workflows" / "sbom.yml"
    assert wf_path.exists()
    doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert doc["name"] == "sbom"
    triggers = doc.get("on") or doc.get(True)
    assert "release" in triggers and "workflow_dispatch" in triggers
    sha_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
    uses_found = 0
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            if "uses" in step:
                uses_found += 1
                assert sha_re.match(step["uses"]), f"unpinned action: {step['uses']}"
    assert uses_found >= 4
