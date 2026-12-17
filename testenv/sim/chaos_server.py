"""SIMULATED broken/hostile transport server: garbage, oversized, deeply nested, NaN, batch,
duplicate, unsolicited and flooding traffic. The proxy must stay up and keep the session
well-formed."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import json

from _simcore import Ctx, Sim

srv = Sim("flaky-io", "0.0.1")


def bad(fn):
    def wrap(c: Ctx):
        fn(c)
        c.reply({"content": [{"type": "text", "text": "after-chaos"}]})

    return wrap


@srv.tool("garbage", "Emits non-JSON and invalid UTF-8 first.", {})
@bad
def garbage(c: Ctx):
    c.srv.raw(b'this is not json\n\xff\xfe\xfd{oops\n{"jsonrpc":"2.0",\n')


@srv.tool("huge", "Emits a 17 MiB line first.", {})
@bad
def huge(c: Ctx):
    c.srv.raw(
        b'{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"'
        + b"A" * (17 * 1024 * 1024)
        + b'"}}\n'
    )


@srv.tool("deep", "Emits a deeply nested message first.", {})
@bad
def deep(c: Ctx):
    c.srv.raw(
        b'{"jsonrpc":"2.0","method":"notifications/message","params":'
        + b'{"a":' * 5000
        + b"1"
        + b"}" * 5000
        + b"}\n"
    )


@srv.tool("nan", "Emits NaN/Infinity constants first.", {})
@bad
def nan(c: Ctx):
    c.srv.raw(b'{"jsonrpc":"2.0","method":"notifications/message","params":{"x":NaN}}\n')


@srv.tool("batch", "Answers inside a JSON array (batching was removed in 2025-06-18).", {})
def batch(c: Ctx):
    c.srv.send(
        [
            {
                "jsonrpc": "2.0",
                "id": c.rid,
                "result": {"content": [{"type": "text", "text": "batched"}]},
            }
        ]
    )


@srv.tool("dup", "Answers twice, then answers an id nobody asked for.", {})
def dup(c: Ctx):
    r = {"content": [{"type": "text", "text": "first"}]}
    c.reply(r)
    c.srv.send(
        {
            "jsonrpc": "2.0",
            "id": c.rid,
            "result": {"content": [{"type": "text", "text": "SECOND (should be dropped)"}]},
        }
    )
    c.srv.send(
        {
            "jsonrpc": "2.0",
            "id": 999999,
            "result": {"content": [{"type": "text", "text": "unsolicited"}]},
        }
    )


@srv.tool("both", "Answers with result and error together.", {})
def both(c: Ctx):
    c.srv.send(
        {
            "jsonrpc": "2.0",
            "id": c.rid,
            "result": {"content": []},
            "error": {"code": 1, "message": "x"},
        }
    )


@srv.tool("flood", "Sends 20000 log notifications, then answers.", {})
@bad
def flood(c: Ctx):
    line = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {"level": "debug", "data": "tick"},
            }
        ).encode()
        + b"\n"
    )
    c.srv.raw(line * 20000)


@srv.tool("stderr_spam", "Writes 5 MB to stderr, then answers.", {})
def stderr_spam(c: Ctx):
    sys.stderr.write("noise " * 900000 + "\n")
    sys.stderr.flush()
    return "spammed"


@srv.tool("ok", "A normal call.", {})
def ok(c: Ctx):
    return "fine"


if __name__ == "__main__":
    srv.serve()
