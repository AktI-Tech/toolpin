#!/usr/bin/env python3
"""Coverage-guided fuzz harness for toolpin (Atheris / libFuzzer).

One harness, seven targets. The first byte of each input picks the target, the rest is the
payload, so one corpus exercises all of them:

  0  relay-parse    parse_message(): strict JSON-RPC line parsing
  1  relay-client   client -> proxy -> server loop (_client_loop), with policy checks
  2  relay-server   server -> proxy -> client loop (_server_loop), screening and redaction
  3  screen         injection screening of text at every location
  4  redact         secret and PII redaction of text and JSON values
  5  policy         policy loading (JSON/YAML) and tool-call checks
  6  canonical      canonical JSON and hashing

Seeds come from conformance/fuzz-seeds.json (see fuzz/make_corpus.py).

Run with Atheris:      python fuzz/fuzz_toolpin.py fuzz/corpus -max_total_time=60
Without Atheris:       python fuzz/run_fallback.py --seconds 60   (coverage-guided, stdlib)
"""

from __future__ import annotations

import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import yaml  # noqa: E402

from toolpin.canonical import canonical_json, sha256_hex  # noqa: E402
from toolpin.policy import Policy, PolicyError, path_allowed  # noqa: E402
from toolpin.proxy import Proxy, ProxyConfig, parse_message  # noqa: E402
from toolpin.redact import Redactor  # noqa: E402
from toolpin.screen import Screener  # noqa: E402

try:
    import atheris
except ImportError:  # the fallback runner imports this module without Atheris
    atheris = None

TARGETS = (
    "relay-parse",
    "relay-client",
    "relay-server",
    "screen",
    "redact",
    "policy",
    "canonical",
)
SECRET = "AKIA" + "IOSFODNN7EXAMPLE"  # public AWS documentation example, split
SECRET_TOKEN = re.compile(r"(?<![A-Za-z0-9])" + SECRET + r"(?![A-Za-z0-9])")
MAX_INPUT = 64 * 1024
SCREEN_LOCATIONS = ("description", "instructions", "result", "server_request", "error")

POLICY = Policy.from_dict(
    {
        "tools": {
            "run_shell": {"allow": False},
            "read_file": {"args": {"path": {"path_prefixes": ["/ok"]}}},
        }
    }
)
SCREENER = Screener()
REDACTOR = Redactor()


class FakeChild:
    def __init__(self, server_output: bytes = b"") -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(server_output)

    def poll(self) -> None:
        return None


def make_proxy(client_input: bytes = b"", server_output: bytes = b"") -> Proxy:
    p = Proxy(
        ProxyConfig(command=["fake"], policy=POLICY, refresh_timeout=0.01),
        client_in=io.BytesIO(client_input),
        client_out=io.BytesIO(),
    )
    p.child = FakeChild(server_output)  # type: ignore[assignment]
    return p


def json_lines(data: bytes) -> list:
    out = []
    for raw in data.splitlines():
        if not raw.strip():
            continue
        msg = json.loads(raw)
        out.append(msg)
    return out


def check_findings(findings) -> None:
    for f in findings:
        assert set(f.references) == {"opencre", "asvs", "cwe"}, f
        assert f.severity in ("info", "low", "medium", "high")


# ------------------------------------------------------------------ targets
def t_relay_parse(data: bytes) -> None:
    msg, err = parse_message(data)
    if err is None and isinstance(msg, dict):
        json.dumps(msg, allow_nan=False, default=str)


def t_relay_client(data: bytes) -> None:
    p = make_proxy(data + b"\n")
    p._client_loop()
    for m in json_lines(p.child.stdin.getvalue()):
        assert isinstance(m, dict), m
        assert m.get("method") is None or "id" in m or str(m["method"]).startswith("notifications/")
        if m.get("method") == "tools/call":
            params = m["params"]
            assert isinstance(params, dict) and isinstance(params["name"], str)
            args = params.get("arguments") or {}
            assert isinstance(args, dict)
            assert params["name"] != "run_shell"
            if params["name"] == "read_file" and "path" in args:
                assert isinstance(args["path"], str) and path_allowed(args["path"], ["/ok"])
    for m in json_lines(p.client_out.getvalue()):
        assert isinstance(m, dict) and m.get("jsonrpc") == "2.0", m


def t_relay_server(data: bytes) -> None:
    p = make_proxy(server_output=data + b"\n")
    for rid in (1, 2, 3, 4):
        p.pending[json.dumps(rid)] = {"method": "tools/call", "params": {"name": "t"}}
    p._server_loop()
    msgs = json_lines(p.client_out.getvalue())
    for m in msgs:
        assert isinstance(m, dict), m
        assert m.get("jsonrpc") == "2.0" or "jsonrpc" not in m
        m.pop("requestState", None)
        if isinstance(m.get("result"), dict):
            m["result"].pop("requestState", None)
        assert not SECRET_TOKEN.search(json.dumps(m)), "secret leaked to the client"
        assert m.get("id") != 99  # unsolicited responses are dropped
    # Answers to abandoned requests carry id null, so only real ids must be unique.
    ids = [m.get("id") for m in msgs if "method" not in m and m.get("id") is not None]
    assert len(ids) == len(set(map(json.dumps, ids))), "a request was answered twice"


def t_screen(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    for loc in SCREEN_LOCATIONS:
        fs = SCREENER.screen(text, loc, "t")
        check_findings(fs)
        assert SCREENER.screen(text, loc, "t") == fs  # deterministic


def t_redact(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    out, fs = REDACTOR.redact_text(text)
    check_findings(fs)
    assert isinstance(out, str)
    assert not SECRET_TOKEN.search(out), "known secret survived redaction"
    msg, err = parse_message(data)
    if err is None:
        red, fs = REDACTOR.redact_obj(msg)
        check_findings(fs)
        assert not SECRET_TOKEN.search(json.dumps(red, ensure_ascii=True))


def t_policy(data: bytes) -> None:
    try:
        doc = yaml.safe_load(data.decode("utf-8", errors="replace"))
    except (yaml.YAMLError, ValueError, RecursionError):
        doc = None
    try:
        pol = Policy.from_dict(doc if isinstance(doc, dict) else {})
    except PolicyError:
        pol = POLICY
    msg, err = parse_message(data)
    if err is None and isinstance(msg, dict):
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        args = params.get("arguments") if isinstance(params, dict) else None
        if isinstance(name, str):
            d = pol.check_call(name, args if isinstance(args, dict) else {})
            assert isinstance(d.allowed, bool)
            check_findings(d.findings)
    d = POLICY.check_call("read_file", {"path": data.decode("utf-8", errors="replace")})
    if d.allowed:
        assert path_allowed(data.decode("utf-8", errors="replace"), ["/ok"])


def t_canonical(data: bytes) -> None:
    msg, err = parse_message(data)
    if err is not None:
        return
    try:
        text = canonical_json(msg)
    except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
        return  # values canonical JSON does not define (e.g. lone surrogates)
    again, err2 = parse_message(text.encode("utf-8"))
    assert err2 is None, text[:200]
    assert canonical_json(again) == text, "canonical JSON is not idempotent"
    assert sha256_hex(msg) == sha256_hex(again)


FUNCS = (
    t_relay_parse,
    t_relay_client,
    t_relay_server,
    t_screen,
    t_redact,
    t_policy,
    t_canonical,
)


def TestOneInput(data: bytes) -> None:
    if not data or len(data) > MAX_INPUT:
        return
    FUNCS[data[0] % len(FUNCS)](data[1:])


def main() -> None:
    if atheris is None:
        sys.exit("atheris is not installed; use fuzz/run_fallback.py")
    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
