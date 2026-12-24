"""Issue #18: pinning.instructions modes (flag | block | off) and repository-write taint sinks."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from toolpin.lockfile import build_lock, compare, read_lock, write_lock
from toolpin.mcpclient import StdioClient, fetch_all
from toolpin.policy import DEFAULT_SINK_PATTERNS, Policy, PolicyError
from toolpin.policydiff import effective_policy, policy_sha256

ROOT = Path(__file__).resolve().parent.parent
STATELESS = [sys.executable, str(ROOT / "examples" / "servers" / "stateless_server.py")]
LEGACY = [sys.executable, str(ROOT / "examples" / "servers" / "benign_server.py")]
SCHEMA = json.loads((ROOT / "schemas" / "policy.v1.schema.json").read_text())

WRITE_TOOLS = [
    "create_pull_request",
    "create_pull_request_with_copilot",
    "create_or_update_file",
    "push_files",
    "create_issue",
    "create_issue_comment",
    "add_issue_comment",
    "create_gist",
    "Create_Pull_Request",
]
READ_TOOLS = [
    "list_issues",
    "pull_request_read",
    "get_issue",
    "search_issues",
    "list_pull_requests",
    "get_file_contents",
    "get_gist",
    "list_gists",
    "issue_read",
]


def _rules(tmp: Path) -> set[str]:
    path = tmp / "audit.jsonl"
    if not path.exists():
        return set()
    return {
        f["rule"]
        for x in path.read_text().splitlines()
        if x.strip()
        for f in json.loads(x).get("findings") or []
    }


def _drifted_lock(tmp: Path, server: list[str]) -> None:
    """Pin the server, then record different instructions so the live ones count as drift."""
    info, instructions, tools, catalog = fetch_all(server, protocol="auto")
    lock = build_lock(info, (instructions or "") + " (pinned earlier)", tools, catalog)
    write_lock(tmp / "s.lock", lock)


def _run(tmp: Path, server: list[str], policy: dict | None, era: str) -> tuple[dict, list[str]]:
    args = [sys.executable, "-m", "toolpin", "run", "--lock", str(tmp / "s.lock")]
    args += ["--audit", str(tmp / "audit.jsonl")]
    if policy is not None:
        pp = tmp / "policy.yaml"
        pp.write_text(yaml.safe_dump(policy))
        args += ["--policy", str(pp)]
    with StdioClient([*args, "--", *server], era=era) as c:
        hello = c.discover() if era == "modern" else c.initialize()
        names = [t["name"] for t in c.list_tools()]
    return hello, names


# ------------------------------------------------------------------ policy loading
def test_default_is_flag_and_modes_parse(tmp_path):
    assert Policy().pin_instructions == "flag"
    assert Policy.from_dict({}).pin_instructions == "flag"
    for mode in ("block", "flag", "off"):
        assert Policy.from_dict({"pinning": {"instructions": mode}}).pin_instructions == mode
    assert Policy.from_dict({"pinning": {"instructions": "BLOCK"}}).pin_instructions == "block"
    p = tmp_path / "p.yaml"
    p.write_text("pinning:\n  instructions: off\n")  # YAML 1.1 reads unquoted off as false
    assert Policy.load(p).pin_instructions == "off"
    with pytest.raises(PolicyError, match=r"pin\.instructions"):
        Policy.from_dict({"pinning": {"instructions": "maybe"}})
    with pytest.raises(PolicyError, match="instructions"):
        Policy.from_dict({"pinning": {"instruction": "block"}})


def test_schema_accepts_instructions_modes_and_rejects_others():
    v = Draft202012Validator(SCHEMA)
    for mode in ("block", "flag", "off", False):
        assert not list(v.iter_errors({"pinning": {"instructions": mode}})), mode
    assert list(v.iter_errors({"pinning": {"instructions": "maybe"}}))
    assert list(v.iter_errors({"pinning": {"instruction": "block"}}))


def test_policy_digest_covers_instructions_mode():
    base = policy_sha256(Policy())
    assert policy_sha256(Policy.from_dict({"pinning": {"instructions": "flag"}})) == base
    assert policy_sha256(Policy.from_dict({"pinning": {"instructions": "block"}})) != base
    assert effective_policy(Policy())["pinning"]["instructions"] == "flag"


# ------------------------------------------------------------------ relay behaviour
@pytest.mark.parametrize("era,server", [("modern", STATELESS), ("legacy", LEGACY)])
@pytest.mark.parametrize("mode", [None, "flag", "block", "off"])
def test_changed_instructions_modes(tmp_path, era, server, mode):
    _drifted_lock(tmp_path, server)
    policy = None if mode is None else {"pinning": {"instructions": mode}}
    hello, _ = _run(tmp_path, server, policy, era)
    text = hello.get("instructions", "")
    if mode == "block":
        assert text.startswith("[toolpin]") and "withheld" in text
        assert "Calendar helper" not in text and "Developer utilities" not in text
        assert "pin.instructions_changed" in _rules(tmp_path)
    elif mode == "off":
        assert not text.startswith("[toolpin]") and text
        assert "pin.instructions_changed" not in _rules(tmp_path)
    else:  # default and explicit flag: forwarded unchanged, reported
        assert not text.startswith("[toolpin]") and text
        assert "pin.instructions_changed" in _rules(tmp_path)


@pytest.mark.parametrize("mode", ["flag", "block", "off"])
def test_unchanged_instructions_are_never_touched(tmp_path, mode):
    info, instructions, tools, catalog = fetch_all(STATELESS, protocol="auto")
    write_lock(tmp_path / "s.lock", build_lock(info, instructions, tools, catalog))
    hello, _ = _run(tmp_path, STATELESS, {"pinning": {"instructions": mode}}, "modern")
    assert hello["instructions"] == instructions
    assert "pin.instructions_changed" not in _rules(tmp_path)


def test_block_mode_does_not_block_tools(tmp_path):
    _drifted_lock(tmp_path, STATELESS)
    _, names = _run(tmp_path, STATELESS, {"pinning": {"instructions": "block"}}, "modern")
    assert "add_numbers" in names


def test_lock_compare_still_reports_drift_regardless_of_policy(tmp_path):
    _drifted_lock(tmp_path, STATELESS)
    lock = read_lock(tmp_path / "s.lock")
    _, instructions, tools, catalog = fetch_all(STATELESS, protocol="auto")
    assert compare(lock, tools, instructions, catalog).instructions_changed


# ------------------------------------------------------------------ taint sinks
def test_default_sinks_include_repository_write_tools():
    for pat in (
        "create_pull_request*",
        "create_or_update_file*",
        "push_files*",
        "create_issue*",
        "add_issue_comment*",
        "create_gist*",
    ):
        assert pat in DEFAULT_SINK_PATTERNS
    pol = Policy()
    for name in WRITE_TOOLS:
        assert pol.is_sink(name), name
    for name in READ_TOOLS:
        assert not pol.is_sink(name), name


def test_custom_sinks_replace_defaults_and_egress_overrides_win():
    custom = Policy.from_dict({"taint": {"sinks": ["net_*"]}})
    assert not custom.is_sink("create_pull_request")
    assert not custom.is_sink("create_gist")
    marked = Policy.from_dict(
        {"tools": {"list_issues": {"egress": True}, "create_gist": {"egress": False}}}
    )
    assert marked.is_sink("list_issues") and not marked.is_sink("create_gist")
