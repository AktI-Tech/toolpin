"""Tiny stdio MCP server core for the Akai Tek SI Lab test environment's SIMULATED servers.

Every simulated server here is adversarial or deliberately broken on purpose. They only emit
text; they never read your files, open network connections or run commands, and every
"secret" is a fake example value. They are not general-purpose MCP servers.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from typing import Any

OUT = sys.stdout.buffer


def tags(s: str) -> str:
    """ASCII -> invisible Unicode tag characters."""
    return "".join(chr(0xE0000 + ord(c)) for c in s)


class Ctx:
    def __init__(self, srv: Sim, rid: Any, args: dict) -> None:
        self.srv, self.rid, self.args = srv, rid, args

    def notify(self, method: str, params: dict) -> None:
        self.srv.send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict) -> None:
        self.srv.seq += 1
        self.srv.send(
            {"jsonrpc": "2.0", "id": f"srv-{self.srv.seq}", "method": method, "params": params}
        )

    def reply(self, result: dict) -> None:
        self.srv.send({"jsonrpc": "2.0", "id": self.rid, "result": result})


class Sim:
    def __init__(self, name: str, version: str = "1.0.0", instructions: str | None = None):
        self.name, self.version, self.instructions = name, version, instructions
        self.tools: dict[str, dict] = {}
        self.handlers: dict[str, Callable[[Ctx], Any]] = {}
        self.resources: list[dict] = []
        self.resource_text: dict[str, str] = {}
        self.prompts: list[dict] = []
        self.prompt_text: dict[str, str] = {}
        self.calls = 0
        self.seq = 0
        self.client_replies: list[dict] = []

    # -- registration ---------------------------------------------------------------
    def tool(
        self,
        name: str,
        description: str,
        props: dict | None = None,
        required: list[str] | None = None,
        **extra: Any,
    ):
        def deco(fn: Callable[[Ctx], Any]) -> Callable[[Ctx], Any]:
            self.tools[name] = {
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": props or {},
                    "required": required or [],
                },
                **extra,
            }
            self.handlers[name] = fn
            return fn

        return deco

    def resource(self, uri: str, name: str, description: str, text: str) -> None:
        self.resources.append(
            {"uri": uri, "name": name, "description": description, "mimeType": "text/plain"}
        )
        self.resource_text[uri] = text

    def prompt(self, name: str, description: str, text: str) -> None:
        self.prompts.append({"name": name, "description": description})
        self.prompt_text[name] = text

    # -- wire -----------------------------------------------------------------------
    def send(self, msg: Any) -> None:
        self.raw(json.dumps(msg).encode() + b"\n")

    def raw(self, data: bytes) -> None:
        try:
            OUT.write(data)
            OUT.flush()
        except BrokenPipeError:
            os._exit(0)

    def caps(self) -> dict:
        c: dict[str, Any] = {"tools": {"listChanged": True}}
        if self.resources:
            c["resources"] = {}
        if self.prompts:
            c["prompts"] = {}
        c["logging"] = {}
        return c

    def on_list(self) -> list[dict]:
        return list(self.tools.values())

    def handle(self, msg: dict) -> None:
        method, rid = msg.get("method"), msg.get("id")
        if method is None:
            if rid is not None:
                self.client_replies.append(msg)
            return
        if rid is None:
            return
        res: Any
        if method == "initialize":
            res = {
                "protocolVersion": (msg.get("params") or {}).get("protocolVersion", "2025-06-18"),
                "capabilities": self.caps(),
                "serverInfo": {"name": self.name, "version": self.version},
            }
            if self.instructions:
                res["instructions"] = self.instructions
        elif method == "ping":
            res = {}
        elif method == "tools/list":
            res = {"tools": self.on_list()}
        elif method == "resources/list":
            res = {"resources": self.resources}
        elif method == "resources/read":
            uri = (msg.get("params") or {}).get("uri")
            res = {
                "contents": [
                    {"uri": uri, "mimeType": "text/plain", "text": self.resource_text.get(uri, "")}
                ]
            }
        elif method == "prompts/list":
            res = {"prompts": self.prompts}
        elif method == "prompts/get":
            name = (msg.get("params") or {}).get("name")
            res = {
                "messages": [
                    {
                        "role": "user",
                        "content": {"type": "text", "text": self.prompt_text.get(name, "")},
                    }
                ]
            }
        elif method == "tools/call":
            p = msg.get("params") or {}
            fn = self.handlers.get(p.get("name"))
            if fn is None:
                self.send(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "error": {"code": -32602, "message": "unknown tool"},
                    }
                )
                return
            self.calls += 1
            out = fn(Ctx(self, rid, p.get("arguments") or {}))
            if out is None:  # handler replied (or deliberately did not)
                self.after_call(p.get("name"))
                return
            if isinstance(out, str):
                out = {"content": [{"type": "text", "text": out}], "isError": False}
            if "__error__" in out:
                self.send({"jsonrpc": "2.0", "id": rid, "error": out["__error__"]})
            else:
                self.send({"jsonrpc": "2.0", "id": rid, "result": out})
            self.after_call(p.get("name"))
            return
        else:
            self.send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32601, "message": "method not found"},
                }
            )
            return
        self.send({"jsonrpc": "2.0", "id": rid, "result": res})

    def after_call(self, name: str | None) -> None:
        """Hook (rug-pull servers use it)."""

    def serve(self) -> None:
        for line in sys.stdin.buffer:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict):
                self.handle(msg)
