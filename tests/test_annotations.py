"""Annotation-aware policy: MCP tool annotations can only add restrictions."""

from __future__ import annotations

import io
import json

import pytest

from toolpin.policy import Policy, PolicyError
from toolpin.proxy import Proxy, ProxyConfig

RO = {"annotations": {"readOnlyHint": True}}
DESTRUCTIVE = {"annotations": {"readOnlyHint": False, "destructiveHint": True}}
ADDITIVE = {"annotations": {"readOnlyHint": False, "destructiveHint": False}}
CLOSED = {"annotations": {"readOnlyHint": True, "openWorldHint": False}}


def pol(**ann):
    return Policy.from_dict({"annotations": ann})


def test_default_policy_ignores_annotations():
    assert Policy().check_call("x", {}, DESTRUCTIVE).allowed


@pytest.mark.parametrize(
    ("tool_def", "allowed"),
    [(RO, True), (ADDITIVE, True), (DESTRUCTIVE, False), (None, False), ({}, False)],
)
def test_destructive_confirm_follows_mcp_defaults(tool_def, allowed):
    d = pol(destructive="confirm").check_call("t", {}, tool_def)
    assert d.allowed is allowed
    if not allowed:
        assert d.findings[0].rule == "policy.confirm_required"


def test_confirm_flag_satisfies_annotation_confirm():
    p = pol(destructive="confirm")
    p.confirmed_tools = {"t"}
    assert p.check_call("t", {}, DESTRUCTIVE).allowed


def test_deny_and_open_world():
    assert pol(destructive="deny").check_call("t", {}, DESTRUCTIVE).findings[0].rule == (
        "policy.annotation_denied"
    )
    p = pol(open_world="deny")
    assert not p.check_call("t", {}, RO).allowed  # openWorldHint defaults to true
    assert p.check_call("t", {}, CLOSED).allowed


def test_explicit_tool_entry_wins_over_annotations():
    p = Policy.from_dict({"annotations": {"destructive": "deny"}, "tools": {"t": {}}})
    assert p.check_call("t", {}, DESTRUCTIVE).allowed


def test_bad_annotation_policy_rejected():
    with pytest.raises(PolicyError):
        pol(destructive="sometimes")
    with pytest.raises(PolicyError):
        Policy.from_dict({"annotations": {"readonly": "allow"}})


class FakeChild:
    def __init__(self, out: bytes = b"") -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(out)

    def poll(self) -> None:
        return None


def test_proxy_uses_live_annotations_and_hides_denied_tools():
    tools = [{"name": "wipe", **DESTRUCTIVE}, {"name": "read", **CLOSED}]
    p = Proxy(
        ProxyConfig(command=["x"], policy=pol(destructive="deny")),
        client_in=io.BytesIO(),
        client_out=io.BytesIO(),
    )
    p.child = FakeChild()  # type: ignore[assignment]
    listed = p._on_tools_list({"tools": tools})
    assert [t["name"] for t in listed["tools"]] == ["read"]
    blocked = p._check_call({"id": 1, "params": {"name": "wipe", "arguments": {}}})
    assert blocked is not None and blocked["result"]["isError"]
    assert p._check_call({"id": 2, "params": {"name": "read", "arguments": {}}}) is None
    assert json.dumps(blocked).count("annotations") >= 1
