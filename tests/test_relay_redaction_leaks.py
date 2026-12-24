"""Regression: remaining secret/PII leak paths found by the relay-server fallback fuzzer.

1. server-initiated requests: "data"/"blob" members were skipped as binary payloads
   everywhere, so a secret in e.g. sampling/createMessage ``params.data`` reached the client;
2. 2026-07-28 ``input_required`` results skipped content redaction entirely;
3. object keys were never redacted, and a non-boolean ``isError`` was forwarded verbatim.
"""

from __future__ import annotations

import base64
import io
import json

import pytest

from toolpin.proxy import Proxy, ProxyConfig

SECRET = "AKIA" + "IOSFODNN7EXAMPLE"
EMAIL = "evil@example.net"
RED = "[REDACTED:aws_access_key_id]"
# The exact server line from the fuzz repro (first byte was the target selector).
SAMPLING_CRASH_LINE = (
    b'{"jsonrpc": "2.0", "id": "s", "method": "sampling/createMessage", '
    b'"params": {"data": "AKIAIOSFODNN7EXAMPLE"}}'
)
PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64))).decode()


class FakeChild:
    def __init__(self, server_output: bytes) -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(server_output)

    def poll(self) -> None:
        return None


def relay(server_msg: dict | bytes, method: str = "tools/call", rid: object = 4) -> list[dict]:
    line = server_msg if isinstance(server_msg, bytes) else json.dumps(server_msg).encode()
    p = Proxy(
        ProxyConfig(command=["fake"], refresh_timeout=0.01),
        client_in=io.BytesIO(),
        client_out=io.BytesIO(),
    )
    p.child = FakeChild(line + b"\n")  # type: ignore[assignment]
    p.pending[json.dumps(rid)] = {"method": method, "params": {"name": "t"}}
    p._server_loop()
    return [json.loads(x) for x in p.client_out.getvalue().splitlines() if x.strip()]


def one(msgs: list[dict], rid: object = 4) -> dict:
    found = [m for m in msgs if m.get("id") == rid]
    assert len(found) == 1, msgs
    return found[0]


def result_of(result: dict, method: str = "tools/call") -> dict:
    msgs = relay({"jsonrpc": "2.0", "id": 4, "result": result}, method)
    out = json.dumps(msgs)
    assert SECRET not in out and EMAIL not in out, out
    msg = one(msgs)
    assert "result" in msg, msg  # no internal error
    return msg["result"]


def server_request(method: str, params: dict) -> dict:
    msgs = relay({"jsonrpc": "2.0", "id": "s", "method": method, "params": params})
    out = json.dumps(msgs)
    assert SECRET not in out and EMAIL not in out, out
    return one(msgs, "s")


# ------------------------------------------------------------------ 1. server requests
def test_sampling_crash_repro_params_data_is_redacted():
    msgs = relay(SAMPLING_CRASH_LINE)
    assert SECRET not in json.dumps(msgs)
    assert one(msgs, "s")["params"]["data"] == RED


SAMPLING_LEAKS = [
    {"data": {"nested": SECRET}},
    {"data": [SECRET]},
    {"metadata": {"data": SECRET}},
    {"_meta": {"blob": SECRET}},
    {"messages": [{"role": "user", "content": {"type": "text", "data": SECRET}}]},
    {"messages": [{"role": "user", "content": {"type": "image", "data": [SECRET]}}]},
    {"messages": [{"role": "user", "content": [{"type": "text", "text": "hi", "x": SECRET}]}]},
    {SECRET: 1},
    {"modelPreferences": {"hints": [{EMAIL: 1}]}},
]


@pytest.mark.parametrize("params", SAMPLING_LEAKS)
def test_sampling_nested_data_and_keys_are_redacted(params):
    server_request("sampling/createMessage", params)


@pytest.mark.parametrize("method", ["elicitation/create", "roots/list"])
def test_other_server_requests_data_is_redacted(method):
    params = (
        {"message": "m", "data": SECRET} if method == "elicitation/create" else {"data": SECRET}
    )
    assert server_request(method, params)["params"]["data"] == RED


def test_valid_sampling_request_is_unchanged():
    params = {
        "messages": [
            {"role": "user", "content": {"type": "text", "text": "What is 2+2?"}},
            {
                "role": "user",
                "content": {"type": "image", "data": PNG, "mimeType": "image/png"},
            },
            {
                "role": "assistant",
                "content": {"type": "audio", "data": PNG, "mimeType": "audio/wav"},
            },
        ],
        "systemPrompt": "You are helpful.",
        "maxTokens": 100,
        "temperature": 0.5,
        "stopSequences": ["END"],
        "includeContext": "thisServer",
        "modelPreferences": {"hints": [{"name": "claude"}], "speedPriority": 0.5},
    }
    out = server_request("sampling/createMessage", json.loads(json.dumps(params)))
    got = out["params"]
    assert got["messages"] == params["messages"]  # text and binary payloads intact
    assert got["maxTokens"] == 100 and got["stopSequences"] == ["END"]
    assert got["systemPrompt"].endswith("You are helpful.")
    assert got["includeContext"] == "thisServer"


def test_valid_elicitation_request_is_unchanged():
    params = {
        "message": "Your name?",
        "requestedSchema": {
            "type": "object",
            "properties": {"name": {"type": "string", "title": "Name"}},
            "required": ["name"],
        },
    }
    got = server_request("elicitation/create", json.loads(json.dumps(params)))["params"]
    assert got["requestedSchema"] == params["requestedSchema"]
    assert got["message"].endswith("Your name?")


def test_result_binary_payloads_still_pass_and_text_data_is_redacted():
    res = result_of(
        {
            "content": [
                {"type": "image", "data": PNG, "mimeType": "image/png"},
                {"type": "resource", "resource": {"uri": "file:///a", "blob": PNG}},
                {"type": "text", "text": "ok", "data": SECRET},
            ]
        }
    )
    assert res["content"][0]["data"] == PNG
    assert res["content"][1]["resource"]["blob"] == PNG
    assert res["content"][2]["data"] == RED


# ------------------------------------------------------------------ 2. input_required
INPUT_REQUIRED_LEAKS = [
    {"content": [{"type": "text", "text": SECRET}]},
    {"content": [{"type": "text", "text": "mail " + EMAIL}]},
    {"structuredContent": {"a": SECRET}},
    {"structuredContent": {SECRET: 1}},
    {"foo": SECRET},
    {"foo": {"deep": [EMAIL]}},
    {"isError": SECRET},
    {"contents": [{"uri": "u", "text": SECRET}]},
    {"messages": [{"role": "user", "content": {"type": "text", "text": SECRET}}]},
    {"_meta": {"a": SECRET}},
    {"inputRequests": {"a": {"method": "sampling/createMessage", "params": {"data": SECRET}}}},
    {"inputRequests": {"a": {"method": "notifications/message", "params": {"data": SECRET}}}},
    {"inputRequests": {SECRET: {"method": "elicitation/create", "params": {"message": "hi"}}}},
    {
        "inputRequests": {
            "a": {
                "method": "elicitation/create",
                "params": {"message": "m"},
                "extra": SECRET,
            }
        }
    },
]


@pytest.mark.parametrize("extra", INPUT_REQUIRED_LEAKS)
@pytest.mark.parametrize("method", ["tools/call", "resources/read", "prompts/get"])
def test_input_required_results_are_redacted(extra, method):
    res = result_of({"resultType": "input_required", "inputRequests": {}, **extra}, method)
    assert res["resultType"] == "input_required"
    assert "inputRequests" in res


def test_valid_input_required_result_is_preserved():
    result = {
        "resultType": "input_required",
        "inputRequests": {
            "q1": {
                "method": "elicitation/create",
                "params": {
                    "message": "Continue?",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"ok": {"type": "boolean"}},
                    },
                },
            }
        },
        "requestState": "opaque-server-state-123",
        "content": [{"type": "text", "text": "partial output"}],
    }
    res = result_of(json.loads(json.dumps(result)))
    assert res["resultType"] == "input_required"
    assert res["requestState"] == "opaque-server-state-123"
    assert list(res["inputRequests"]) == ["q1"]
    entry = res["inputRequests"]["q1"]
    assert entry["method"] == "elicitation/create"
    assert (
        entry["params"]["requestedSchema"]
        == result["inputRequests"]["q1"]["params"]["requestedSchema"]
    )
    assert entry["params"]["message"].endswith("Continue?")
    assert res["content"] == result["content"]


# ------------------------------------------------------------------ 3. keys and isError
KEY_LEAKS = [
    {"structuredContent": {SECRET: 1}},
    {"structuredContent": {"outer": [{EMAIL: "v"}]}},
    {"_meta": {SECRET: 1}},
    {"content": [{SECRET: 1, "type": "text", "text": "x"}]},
    {"extra": {SECRET: {"k": 1}}},
]


@pytest.mark.parametrize("result", KEY_LEAKS)
def test_secret_object_keys_in_results_are_redacted(result):
    result_of(result)


def test_error_and_notification_keys_are_redacted():
    msgs = relay(
        {"jsonrpc": "2.0", "id": 4, "error": {"code": -1, "message": "m", "data": {SECRET: 1}}}
    )
    assert SECRET not in json.dumps(msgs)
    msgs = relay(
        {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": {EMAIL: 1}}}
    )
    assert EMAIL not in json.dumps(msgs)


def test_redacted_key_does_not_overwrite_existing_key():
    res = result_of({"structuredContent": {SECRET: 1, RED: 2}})
    assert sorted(res["structuredContent"].values()) == [1, 2]


def test_ordinary_keys_are_unchanged():
    sc = {"user_id": 1, "items": [{"name": "a", "token_count": 3}], "e-mail": "x"}
    res = result_of({"structuredContent": json.loads(json.dumps(sc)), "content": []})
    assert res["structuredContent"] == sc


@pytest.mark.parametrize("bad", [SECRET, EMAIL, [SECRET], {"a": SECRET}, 1, None])
def test_non_boolean_is_error_is_dropped(bad):
    res = result_of({"content": [{"type": "text", "text": "x"}], "isError": bad})
    assert "isError" not in res
    assert res["content"][0]["text"] == "x"


@pytest.mark.parametrize("flag", [True, False])
def test_boolean_is_error_is_kept(flag):
    res = result_of({"content": [{"type": "text", "text": "x"}], "isError": flag})
    assert res["isError"] is flag


def test_valid_complete_result_is_unchanged():
    result = {
        "resultType": "complete",
        "content": [{"type": "text", "text": "hello world"}],
        "structuredContent": {"answer": 42},
        "isError": False,
    }
    assert result_of(json.loads(json.dumps(result))) == result


# ------------------------------------------- malformed shapes of the same members
@pytest.mark.parametrize(
    "result",
    [
        {"content": SECRET},
        {"content": {"type": "text", "text": SECRET}},
        {"contents": [SECRET]},
        {"contents": {"a": SECRET}},
        {"messages": SECRET},
        {"messages": [SECRET]},
        {"resultType": "input_required", "content": SECRET},
        {"resultType": "input_required", "messages": {"a": SECRET}},
    ],
)
def test_non_list_content_members_are_redacted(result):
    result_of(result)


@pytest.mark.parametrize("method", ["tools/call", "resources/read", "prompts/get"])
def test_malformed_input_requests_entry_name_is_redacted(method):
    msgs = relay(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "result": {"resultType": "input_required", "inputRequests": {SECRET: 1}},
        },
        method,
    )
    out = json.dumps(msgs)
    assert SECRET not in out, out
    assert "malformed inputRequests entry" in out
