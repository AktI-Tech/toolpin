"""Runs the language-neutral conformance suite in conformance/ against the Python engine.

The same JSON files are meant to drive the Rust port (docs/rust-port.md). See
conformance/README.md for the format.
"""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from toolpin.canonical import canonical_json, sha256_hex, tool_fingerprint
from toolpin.lockfile import build_lock
from toolpin.policy import Policy
from toolpin.proxy import Proxy, ProxyConfig
from toolpin.redact import Redactor
from toolpin.screen import Screener

ROOT = Path(__file__).resolve().parent.parent / "conformance"


def load(name: str) -> dict:
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


# ------------------------------------------------------------------ matching
def match(expected: Any, actual: Any, caps: dict, path: str = "$") -> None:
    """expected is a pattern: objects match a subset of keys; "re:..." strings are regex
    searches; {"$absent": true} requires a key to be missing; lists match element-wise and
    must have the same length."""
    if isinstance(expected, dict) and expected.get("$absent") is True:
        raise AssertionError(f"{path}: should be absent")
    if isinstance(expected, dict):
        assert isinstance(actual, dict), f"{path}: expected object, got {actual!r}"[:300]
        for k, v in expected.items():
            if isinstance(v, dict) and v.get("$absent") is True:
                assert k not in actual, f"{path}.{k}: should be absent"
                continue
            assert k in actual, f"{path}.{k}: missing in {json.dumps(actual)[:300]}"
            match(v, actual[k], caps, f"{path}.{k}")
    elif isinstance(expected, list):
        assert isinstance(actual, list) and len(actual) == len(expected), (
            f"{path}: expected {len(expected)} items, got {json.dumps(actual)[:300]}"
        )
        for i, (e, a) in enumerate(zip(expected, actual, strict=True)):
            match(e, a, caps, f"{path}[{i}]")
    elif isinstance(expected, str) and expected.startswith("re:"):
        assert isinstance(actual, str) and re.search(expected[3:], actual), (
            f"{path}: {actual!r} does not match {expected[3:]!r}"[:300]
        )
    else:
        assert expected == actual, f"{path}: expected {expected!r}, got {actual!r}"[:300]


def substitute(value: Any, caps: dict) -> Any:
    if isinstance(value, str) and value.startswith("$capture:"):
        return caps[value[len("$capture:") :]]
    if isinstance(value, dict):
        return {k: substitute(v, caps) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, caps) for v in value]
    return value


def get_path(obj: Any, path: str) -> Any:
    for part in path.split("."):
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj


# ------------------------------------------------------------------ relay vectors
class Child:
    def __init__(self) -> None:
        self.stdin = io.BytesIO()

    def poll(self) -> None:
        return None


class Harness:
    def __init__(self, vec: dict, tmp: Path) -> None:
        lock = None
        if vec.get("lock") is not None:
            lk = vec["lock"]
            catalog = {k: lk[k] for k in ("prompts", "resources", "resourceTemplates") if k in lk}
            lock = build_lock(lk.get("server"), lk.get("instructions"), lk["tools"], catalog)
        cfg = vec.get("config", {})
        self.audit = tmp / "audit.jsonl"
        self.p = Proxy(
            ProxyConfig(
                command=["conformance"],
                policy=Policy.from_dict(vec.get("policy") or {}),
                lock=lock,
                audit_path=str(self.audit),
                refresh_timeout=float(cfg.get("refresh_timeout", 0.05)),
                peer_tools=cfg.get("peer_tools", {}),
            ),
            client_in=io.BytesIO(),
            client_out=io.BytesIO(),
        )
        self.p.child = Child()  # type: ignore[assignment]
        self.policy_confirmed = set(cfg.get("confirmed_tools", []))
        self.p.policy.confirmed_tools = self.policy_confirmed
        self.seen_client = 0
        self.seen_server = 0
        self.seen_audit = 0

    def drain(self) -> tuple[list[dict], list[dict], list[dict]]:
        out_c = self.p.client_out.getvalue().splitlines()[self.seen_client :]
        out_s = self.p.child.stdin.getvalue().splitlines()[self.seen_server :]  # type: ignore[union-attr]
        self.seen_client += len(out_c)
        self.seen_server += len(out_s)
        events = []
        if self.audit.exists():
            lines = self.audit.read_text(encoding="utf-8").splitlines()
            events = [json.loads(x) for x in lines[self.seen_audit :]]
            self.seen_audit = len(lines)
        return [json.loads(x) for x in out_c], [json.loads(x) for x in out_s], events


def rules_of(events: list[dict]) -> set[str]:
    out: set[str] = set()
    for e in events:
        for f in e.get("findings") or []:
            out.add(f["rule"])
    return out


RELAY = sorted((ROOT / "relay").glob("*.json"))


@pytest.mark.parametrize("path", RELAY, ids=[p.stem for p in RELAY])
def test_relay_vector(path: Path, tmp_path: Path) -> None:
    vec = json.loads(path.read_text(encoding="utf-8"))
    assert vec["schema"] == "toolpin-conformance-relay/1"
    h = Harness(vec, tmp_path)
    caps: dict = {}
    for i, step in enumerate(vec["steps"]):
        where = f"{path.stem} step {i}"
        if "client" in step:
            h.p._from_client(substitute(step["client"], caps))
        elif "client_raw" in step:  # bytes the client sends, as text (not parsed by the harness)
            h.p.client_in = io.BytesIO(step["client_raw"].encode("utf-8"))
            h.p._client_loop()
        elif "server" in step:
            h.p._from_server(substitute(step["server"], caps))
        elif step.get("expire_confirmations"):
            h.p._expire_confirmations(now=float("inf"))
        else:
            raise AssertionError(f"{where}: unknown step {step}")
        to_client, to_server, events = h.drain()
        exp = step.get("expect", {})
        try:
            match(exp.get("client", []), to_client, caps, "client")
            match(exp.get("server", []), to_server, caps, "server")
        except AssertionError as exc:
            raise AssertionError(f"{where}: {exc}") from exc
        got = rules_of(events)
        for r in exp.get("rules", []):
            assert r in got, f"{where}: rule {r} not in {sorted(got)}"
        for r in exp.get("no_rules", []):
            assert r not in got, f"{where}: rule {r} should not fire"
        names = {e["event"] for e in events}
        for ev in exp.get("events", []):
            assert ev in names, f"{where}: event {ev} not in {sorted(names)}"
        for name, spec in exp.get("capture", {}).items():
            src = to_client if spec["from"] == "client" else to_server
            caps[name] = get_path(src[spec["index"]], spec["path"])


# ------------------------------------------------------------------ unit vectors
SCREENER = Screener(["img.shields.io"])


@pytest.mark.parametrize("case", load("screen.json")["cases"], ids=lambda c: c["id"])
def test_screen_vector(case: dict) -> None:
    fs = SCREENER.screen(case["text"], case.get("location", "result"))
    rules = {f.rule for f in fs}
    for r in case.get("rules", []):
        assert r in rules, (r, sorted(rules))
    if case.get("clean"):
        assert not [f for f in fs if f.severity in ("medium", "high")], sorted(rules)


@pytest.mark.parametrize("case", load("redact.json")["cases"], ids=lambda c: c["id"])
def test_redact_vector(case: dict) -> None:
    text = "".join(case["parts"])
    out, fs = Redactor().redact_text(text)
    if "pattern" in case:
        assert f"[REDACTED:{case['pattern']}]" in out, out
        assert fs and all(f.owasp for f in fs)
    else:
        assert out == text and not fs


@pytest.mark.parametrize("case", load("policy.json")["cases"], ids=lambda c: c["id"])
def test_policy_vector(case: dict) -> None:
    pol = Policy.from_dict(case["policy"])
    for call in case["calls"]:
        d = pol.check_call(call["tool"], call.get("arguments"), call.get("tool_def"))
        assert d.allowed == call["allowed"], (call, d.reason)
        if "rule" in call:
            assert [f.rule for f in d.findings][:1] == [call["rule"]], d.findings
        if "needs_confirm" in call:
            assert d.needs_confirm == call["needs_confirm"]
    for name, expected in case.get("sinks", {}).items():
        assert pol.is_sink(name) == expected, name


@pytest.mark.parametrize("case", load("policy-invalid.json")["cases"], ids=lambda c: c["id"])
def test_invalid_policy_vector(case: dict) -> None:
    from toolpin.policy import PolicyError

    with pytest.raises(PolicyError, match=case["error"]):
        Policy.from_dict(case["policy"])


@pytest.mark.parametrize("case", load("canonical.json")["cases"], ids=lambda c: c["id"])
def test_canonical_vector(case: dict) -> None:
    value = json.loads(case["json"])
    assert canonical_json(value) == case["canonical"]
    assert sha256_hex(value) == case["sha256"]
    if "tool_fingerprint" in case:
        assert tool_fingerprint(value) == case["tool_fingerprint"]
