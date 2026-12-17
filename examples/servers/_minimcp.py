"""Minimal stdio MCP server helper for the demo servers (no third-party packages).

Not a general-purpose MCP SDK: just enough of the protocol for tests and the benchmark.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any

Handler = Callable[[dict], Any]


class MiniServer:
    def __init__(self, name: str, version: str = "0.1.0", instructions: str | None = None):
        self.name = name
        self.version = version
        self.instructions = instructions
        self.tools: dict[str, dict] = {}
        self.handlers: dict[str, Handler] = {}

    def tool(
        self,
        name: str,
        description: str,
        properties: dict | None = None,
        required: list[str] | None = None,
    ) -> Callable[[Handler], Handler]:
        def deco(fn: Handler) -> Handler:
            self.add_tool(name, description, properties, required, fn)
            return fn

        return deco

    def add_tool(
        self,
        name: str,
        description: str,
        properties: dict | None,
        required: list[str] | None,
        fn: Handler,
    ) -> None:
        self.tools[name] = {
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": properties or {},
                "required": required or [],
            },
        }
        self.handlers[name] = fn

    def send(self, msg: dict) -> None:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    def notify_tools_changed(self) -> None:
        self.send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

    def handle(self, msg: dict) -> dict | None:
        method = msg.get("method")
        rid = msg.get("id")
        if rid is None or method is None:  # notifications, or replies to our own requests
            return None
        if method == "initialize":
            res: dict[str, Any] = {
                "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": self.name, "version": self.version},
            }
            if self.instructions:
                res["instructions"] = self.instructions
            return {"jsonrpc": "2.0", "id": rid, "result": res}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": list(self.tools.values())}}
        if method == "tools/call":
            params = msg.get("params", {})
            name = params.get("name")
            if name not in self.handlers:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": f"unknown tool {name}"},
                }
            out = self.handlers[name](params.get("arguments") or {})
            if isinstance(out, dict) and "__error__" in out:
                return {"jsonrpc": "2.0", "id": rid, "error": out["__error__"]}
            if isinstance(out, str):
                out = {"content": [{"type": "text", "text": out}], "isError": False}
            return {"jsonrpc": "2.0", "id": rid, "result": out}
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }

    def serve(self) -> None:
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            reply = self.handle(msg)
            if reply is not None:
                self.send(reply)
            self.after(msg)

    def after(self, msg: dict) -> None:
        """Hook run after each message (the malicious server uses it for rug pulls)."""
