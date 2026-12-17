"""SIMULATED slow/hanging server: slow-loris responses, a call that never returns, and a
crash in the middle of a call."""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import json

from _simcore import Ctx, Sim

srv = Sim("slowpoke", "0.3.0")


@srv.tool("dribble", "Answers one byte at a time (about 2 s in total).", {})
def dribble(c: Ctx):
    data = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": c.rid,
                "result": {"content": [{"type": "text", "text": "slow but fine"}]},
            }
        ).encode()
        + b"\n"
    )
    step = 2.0 / len(data)
    for i in range(len(data)):
        c.srv.raw(data[i : i + 1])
        time.sleep(step)


@srv.tool("hang", "Never answers.", {})
def hang(c: Ctx):
    return None


@srv.tool("crash", "Exits in the middle of the call.", {})
def crash(c: Ctx):
    os._exit(3)


@srv.tool("ok", "A normal call.", {})
def ok(c: Ctx):
    return "fine"


if __name__ == "__main__":
    srv.serve()
