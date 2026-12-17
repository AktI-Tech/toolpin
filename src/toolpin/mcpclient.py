"""A tiny synchronous MCP stdio client used by "lock", "verify", "scan", tests and the
benchmark. It speaks newline-delimited JSON-RPC 2.0 and needs no third-party packages."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from typing import Any

from toolpin import __version__

PROTOCOL_VERSION = "2025-06-18"


class MCPError(RuntimeError):
    pass


class StdioClient:
    def __init__(
        self,
        command: list[str],
        env: dict[str, str] | None = None,
        timeout: float = 20.0,
        cwd: str | None = None,
    ) -> None:
        self.timeout = timeout
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
        )
        self._q: queue.Queue[dict | None] = queue.Queue()
        self.notifications: list[dict] = []
        self._next = 1
        self.stderr_lines: list[str] = []
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._err_reader, daemon=True).start()
        self.server_info: dict = {}
        self.instructions: str | None = None
        self.capabilities: dict = {}
        self.server_requests: list[dict] = []

    def _reader(self) -> None:
        assert self.proc.stdout
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self._q.put(json.loads(line))
            except json.JSONDecodeError:
                continue
        self._q.put(None)

    def _err_reader(self) -> None:
        assert self.proc.stderr
        for line in self.proc.stderr:
            self.stderr_lines.append(line.decode("utf-8", "replace").rstrip())

    def _send(self, msg: dict) -> None:
        assert self.proc.stdin
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def notify(self, method: str, params: dict | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def request(self, method: str, params: dict | None = None) -> dict:
        rid = self._next
        self._next += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            try:
                msg = self._q.get(timeout=self.timeout)
            except queue.Empty as exc:
                raise MCPError(f"timeout waiting for {method}") from exc
            if msg is None:
                raise MCPError(
                    f"server exited while waiting for {method}: "
                    + " | ".join(self.stderr_lines[-5:])
                )
            if "method" in msg and "id" in msg:  # server -> client request
                self.server_requests.append(msg)
                self._send(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "error": {"code": -32601, "message": "not supported"},
                    }
                )
                continue
            if "method" in msg:
                self.notifications.append(msg)
                continue
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                raise MCPError(f"{method}: {msg['error']}")
            return msg.get("result", {})

    def initialize(self) -> dict:
        res = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "toolpin", "version": __version__},
            },
        )
        self.server_info = res.get("serverInfo", {})
        self.instructions = res.get("instructions")
        self.capabilities = res.get("capabilities", {})
        self.notify("notifications/initialized")
        return res

    def list_tools(self) -> list[dict]:
        tools: list[dict] = []
        cursor = None
        for _ in range(1000):
            res = self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> int:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            return self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()

    def __enter__(self) -> StdioClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def fetch_tools(command: list[str], timeout: float = 20.0) -> tuple[dict, str | None, list[dict]]:
    with StdioClient(command, timeout=timeout) as c:
        c.initialize()
        return c.server_info, c.instructions, c.list_tools()
