"""Regression: a server could smuggle secrets/PII to the client in `result.resultType`.

`resultType` is skipped by result redaction because it is a protocol discriminator, so any
value other than "complete" / "input_required" was forwarded verbatim (found by the
relay-server fallback fuzzer, artifact crash-6052-02).
"""

from __future__ import annotations

import io
import json

import pytest

from toolpin.proxy import Proxy, ProxyConfig

SECRET = "AKIA" + "IOSFODNN7EXAMPLE"
# The exact server line from fuzz artifact crash-6052-02 (first byte was the target selector).
CRASH_LINE = (
    b'{"jsonrpc": "2.0", "id": 4, "result": {"resultType": '
    b'"input_o evil@example.net AKIAIOSFODNN7EXAMPLE"}}'
)


class FakeChild:
    def __init__(self, server_output: bytes) -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(server_output)

    def poll(self) -> None:
        return None


def relay(server_line: bytes, method: str = "tools/call", rid: int = 4) -> list[dict]:
    p = Proxy(
        ProxyConfig(command=["fake"], refresh_timeout=0.01),
        client_in=io.BytesIO(),
        client_out=io.BytesIO(),
    )
    p.child = FakeChild(server_line + b"\n")  # type: ignore[assignment]
    p.pending[json.dumps(rid)] = {"method": method, "params": {"name": "t"}}
    p._server_loop()
    return [json.loads(x) for x in p.client_out.getvalue().splitlines() if x.strip()]


def answer(msgs: list[dict], rid: int = 4) -> dict:
    found = [m for m in msgs if m.get("id") == rid]
    assert len(found) == 1, msgs
    return found[0]


def test_crash_6052_02_result_type_does_not_leak_secret_or_pii():
    msgs = relay(CRASH_LINE)
    out = json.dumps(msgs)
    assert SECRET not in out, out
    assert "evil@example.net" not in out, out
    assert "resultType" not in answer(msgs)["result"]


BAD_TYPES = [
    "input_o " + SECRET,
    SECRET,
    "Complete",
    "complete ",
    "",
    {"k": SECRET},
    [SECRET],
    1,
    True,
    None,
]


@pytest.mark.parametrize("bad", BAD_TYPES)
@pytest.mark.parametrize(
    "method", ["tools/call", "resources/read", "prompts/get", "tools/list", "initialize", "ping"]
)
def test_unknown_result_type_is_dropped(bad, method):
    line = json.dumps({"jsonrpc": "2.0", "id": 4, "result": {"resultType": bad}}).encode()
    msgs = relay(line, method)
    assert SECRET not in json.dumps(msgs)
    assert "resultType" not in answer(msgs).get("result", {})


@pytest.mark.parametrize("good", ["complete", "input_required"])
def test_known_result_type_is_kept(good):
    result: dict = {"resultType": good}
    if good == "complete":
        result["content"] = [{"type": "text", "text": "ok"}]
    else:
        result["inputRequests"] = {}
    line = json.dumps({"jsonrpc": "2.0", "id": 4, "result": result}).encode()
    assert answer(relay(line))["result"]["resultType"] == good


def test_unknown_result_type_drop_keeps_other_members_redacted():
    line = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "result": {
                "resultType": "weird",
                "content": [{"type": "text", "text": "key " + SECRET}],
            },
        }
    ).encode()
    res = answer(relay(line))["result"]
    assert "resultType" not in res
    assert res["content"][0]["text"] == "key [REDACTED:aws_access_key_id]"
