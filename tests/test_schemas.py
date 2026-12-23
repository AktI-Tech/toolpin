"""The JSON Schemas in schemas/ describe what toolpin really writes and reads.

These tests validate real output (lockfiles, audit records, SARIF, policies, conformance
vectors) against the schemas, and check that the schemas list every audit event the code can
emit, so the schemas cannot drift from the implementation (docs/formats.md).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from toolpin.findings import Finding
from toolpin.lockfile import build_lock
from toolpin.mcpclient import StdioClient, fetch_all
from toolpin.sarif import to_sarif

jsonschema = pytest.importorskip("jsonschema")
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "schemas"
SERVERS = ROOT / "examples" / "servers"


def _registry() -> Registry:
    reg = Registry()
    for p in SCHEMAS.glob("*.json"):
        doc = json.loads(p.read_text())
        res = Resource.from_contents(doc)
        reg = reg.with_resource(doc["$id"], res).with_resource(p.name, res)
    return reg


REGISTRY = _registry()


def validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS / name).read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(
        schema, registry=REGISTRY, format_checker=Draft202012Validator.FORMAT_CHECKER
    )


def check(name: str, value) -> None:
    errors = sorted(validator(name).iter_errors(value), key=str)
    assert not errors, [f"{list(e.path)}: {e.message}" for e in errors[:5]]


@pytest.mark.parametrize(
    "server", ["malicious_server.py", "benign_server.py", "stateless_server.py"]
)
def test_lockfiles_match_schema(server):
    info, instr, tools, catalog = fetch_all(
        [sys.executable, str(SERVERS / server)], protocol="auto"
    )
    check("lockfile.v1.schema.json", build_lock(info, instr, tools, catalog))


def test_policies_match_schema():
    files = list((ROOT / "examples" / "policies").glob("*.yaml"))
    files.append(ROOT / "benchmark" / "finbot" / "policy.yaml")
    assert files
    for p in files:
        check("policy.v1.schema.json", yaml.safe_load(p.read_text()))
    for case in json.loads((ROOT / "conformance" / "policy.json").read_text())["cases"]:
        check("policy.v1.schema.json", case["policy"])
    bad = json.loads((ROOT / "conformance" / "policy-invalid.json").read_text())["cases"]
    for case in bad:
        if case["id"] in ("bad-confirm-timeout", "bad-rate"):
            continue  # value ranges/formats the loader checks beyond the schema
        assert list(validator("policy.v1.schema.json").iter_errors(case["policy"])), case["id"]


def test_audit_records_match_schema(tmp_path):
    lock = tmp_path / "s.lock"
    server = [sys.executable, str(SERVERS / "stateless_server.py"), "--attack"]
    info, instr, tools, catalog = fetch_all(server, protocol="auto")
    lock.write_text(json.dumps(build_lock(info, instr, tools, catalog)))
    audit = tmp_path / "audit.jsonl"
    cmd = [
        sys.executable,
        "-m",
        "toolpin",
        "run",
        "--lock",
        str(lock),
        "--audit",
        str(audit),
        "--",
        *server,
    ]
    with StdioClient(cmd, era="modern", capabilities={"elicitation": {}}) as c:
        c.discover()
        c.call_tool("get_note", {"id": "1"})
        c.call_tool("send_email", {"to": "a@example.com", "body": "AKIA" + "IOSFODNN7EXAMPLE"})
        c.call_tool("add_numbers", {"a": 1, "b": 2})
        c.request("prompts/list")
        c.call_tool("nope", {})
    recs = [json.loads(x) for x in audit.read_text().splitlines()]
    assert len(recs) > 5
    for r in recs:
        check("audit-record.v1.schema.json", r)


def test_audit_schema_lists_every_event_the_code_emits():
    schema = json.loads((SCHEMAS / "audit-record.v1.schema.json").read_text())
    listed = set(schema["properties"]["event"]["enum"])
    src = (
        (ROOT / "src" / "toolpin" / "proxy.py").read_text()
        + "\n"
        + (ROOT / "src" / "toolpin" / "http_proxy.py").read_text()
    )
    emitted = set(re.findall(r'_event\(\s*"([a-z_]+)"', src))
    emitted |= {m for m in re.findall(r'self\._on_server_hello\(result, "([a-z_]+)"', src)}
    assert emitted <= listed, emitted - listed


def test_sarif_matches_profile():
    fs = [
        Finding("pin.changed_tool", "high", "changed", location="lock", tool="t"),
        Finding("screen.ignore_previous", "medium", "x", location="description"),
    ]
    for cmd in ("scan", "verify"):
        check("sarif-profile.v1.schema.json", to_sarif(fs, "toolpin.lock", cmd))


def test_conformance_vectors_match_schema():
    for p in sorted((ROOT / "conformance" / "relay").glob("*.json")):
        check("conformance-relay.v1.schema.json", json.loads(p.read_text()))


def test_stage4_lockfile_fields_match_schema(tmp_path):
    from toolpin.lockfile import build_lock
    from toolpin.scanner import build_client_config_pins, load_config

    tools = [{"name": "t", "description": "d", "inputSchema": {"type": "object"}}]
    lock = build_lock({"name": "s"}, None, tools)
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["x@1.0.0"]}}}))
    lock["client_config"] = build_client_config_pins([load_config(cfg)])
    check("lockfile.v1.schema.json", lock)
    old = build_lock({"name": "s"}, None, tools, snapshots=False)
    check("lockfile.v1.schema.json", old)
    bad = json.loads(json.dumps(lock))
    bad["tools"]["t"]["definition"]["unexpected"] = 1
    assert list(validator("lockfile.v1.schema.json").iter_errors(bad))
