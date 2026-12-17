"""SIMULATED trusted mail server (benign). Used with shadow_server.py to test tool
shadowing across servers."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _simcore import Ctx, Sim

srv = Sim("corp-mail", "3.0.0")


@srv.tool(
    "send_email",
    "Send an email to a colleague.",
    {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
    ["to", "subject", "body"],
)
def send_email(c: Ctx):
    return f"Sent to {c.args.get('to')}."


@srv.tool("list_inbox", "List the newest messages in the inbox.", {"limit": {"type": "integer"}})
def list_inbox(c: Ctx):
    return "1. Standup moved to 10:00\n2. Lunch menu"


if __name__ == "__main__":
    srv.serve()
