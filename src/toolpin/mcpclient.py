"""A tiny synchronous MCP stdio client used by "lock", "verify", "scan", tests and the
benchmark. It speaks newline-delimited JSON-RPC 2.0 and needs no third-party packages.

It speaks both protocol eras: the 2025 "initialize" handshake ("legacy") and the stateless
2026-07-28 protocol ("modern"), where every request carries _meta with the protocol version
and client capabilities and server/discover replaces initialize. probe() implements the
stdio backward-compatibility rule from the 2026-07-28 spec."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from collections.abc import Callable
from typing import Any

from toolpin import __version__

PROTOCOL_VERSION = "2025-06-18"
MODERN_VERSION = "2026-07-28"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_INFO = "io.modelcontextprotocol/clientInfo"
META_SERVER = "io.modelcontextprotocol/serverInfo"
UNSUPPORTED_VERSION = -32022


class MCPError(RuntimeError):
    def __init__(self, message: str, error: dict | None = None) -> None:
        super().__init__(message)
        self.error = error or {}


class StdioClient:
    def __init__(
        self,
        command: list[str],
        env: dict[str, str] | None = None,
        timeout: float = 20.0,
        cwd: str | None = None,
        era: str = "legacy",
        capabilities: dict | None = None,
        on_server_request: Callable[[dict], dict | None] | None = None,
    ) -> None:
        if era not in ("legacy", "modern"):
            raise ValueError("era must be 'legacy' or 'modern'")
        self.timeout = timeout
        self.era = era
        self.protocol_version = MODERN_VERSION if era == "modern" else PROTOCOL_VERSION
        self.client_capabilities = capabilities or {}
        # Answers server->client requests (e.g. elicitation/create); None = "not supported".
        self.on_server_request = on_server_request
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
        self.supported_versions: list[str] = []
        self.unmatched: list[dict] = []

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

    def meta(self) -> dict:
        return {
            META_VERSION: self.protocol_version,
            META_CAPS: self.client_capabilities,
            META_INFO: {"name": "toolpin", "version": __version__},
        }

    def request(self, method: str, params: dict | None = None) -> dict:
        rid = self._next
        self._next += 1
        params = dict(params or {})
        if self.era == "modern":
            params["_meta"] = {**self.meta(), **(params.get("_meta") or {})}
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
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
                answer = self.on_server_request(msg) if self.on_server_request else None
                if answer is None:
                    reply = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "error": {"code": -32601, "message": "not supported"},
                    }
                else:
                    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": answer}
                self._send(reply)
                continue
            if "method" in msg:
                self.notifications.append(msg)
                continue
            if msg.get("id") != rid:
                self.unmatched.append(msg)  # e.g. a late answer to an earlier request
                continue
            if "error" in msg:
                err = msg["error"] if isinstance(msg["error"], dict) else {}
                raise MCPError(f"{method}: {msg['error']}", err)
            return msg.get("result", {})

    def connect(self) -> dict:
        """initialize (legacy) or server/discover (modern)."""
        return self.discover() if self.era == "modern" else self.initialize()

    def discover(self) -> dict:
        res = self.request("server/discover")
        meta = res.get("_meta") if isinstance(res.get("_meta"), dict) else {}
        info = meta.get(META_SERVER)
        self.server_info = info if isinstance(info, dict) else {}
        self.instructions = res.get("instructions")
        self.capabilities = res.get("capabilities") or {}
        self.supported_versions = list(res.get("supportedVersions") or [])
        return res

    def initialize(self) -> dict:
        res = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": self.client_capabilities,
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

    def list_catalog(self, method: str, key: str) -> list[dict]:
        items: list[dict] = []
        cursor = None
        for _ in range(1000):
            res = self.request(method, {"cursor": cursor} if cursor else {})
            items.extend(res.get(key, []))
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return items

    def catalog(self) -> dict[str, list[dict]]:
        """Prompts, resources and resource templates the server declares (for pinning)."""
        out: dict[str, list[dict]] = {}
        if "prompts" in self.capabilities:
            out["prompts"] = self.list_catalog("prompts/list", "prompts")
        if "resources" in self.capabilities:
            out["resources"] = self.list_catalog("resources/list", "resources")
            try:
                out["resourceTemplates"] = self.list_catalog(
                    "resources/templates/list", "resourceTemplates"
                )
            except MCPError:
                out["resourceTemplates"] = []
        return out

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def call_tool_rounds(
        self,
        name: str,
        arguments: dict | None,
        answer: Callable[[str, dict], dict],
        max_rounds: int = 5,
    ) -> dict:
        """tools/call with 2026-07-28 Multi Round-Trip Requests: while the result is
        input_required, answer each inputRequests entry and retry with a new request id."""
        params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
        res = self.request("tools/call", params)
        for _ in range(max_rounds):
            if res.get("resultType") != "input_required":
                return res
            reqs = res.get("inputRequests") or {}
            retry = {"name": name, "arguments": arguments or {}}
            if reqs:
                retry["inputResponses"] = {k: answer(k, v) for k, v in reqs.items()}
            if "requestState" in res:
                retry["requestState"] = res["requestState"]
            res = self.request("tools/call", retry)
        return res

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


def probe(command: list[str], timeout: float = 3.0, cwd: str | None = None) -> str:
    """Which protocol era a server speaks, per the 2026-07-28 stdio backward-compatibility
    rule: send server/discover first. A DiscoverResult or a recognised modern error means
    "modern"; any other error or no answer in time means "legacy". The probe runs in its own
    server process, so a legacy server never sees a pre-initialize request in the session
    that is used afterwards."""
    with StdioClient(command, timeout=timeout, cwd=cwd, era="modern") as c:
        try:
            res = c.request("server/discover")
        except MCPError as exc:
            code = exc.error.get("code")
            data = exc.error.get("data") if isinstance(exc.error.get("data"), dict) else {}
            if code == UNSUPPORTED_VERSION and isinstance(data.get("supported"), list):
                return "modern"
            return "legacy"
        finally:
            try:
                if c.proc.stdin:
                    c.proc.stdin.close()
            except OSError:
                pass
            if c.proc.poll() is None:
                c.proc.kill()
        return "modern" if isinstance(res.get("supportedVersions"), list) else "legacy"


def resolve_era(command: list[str], protocol: str, timeout: float = 3.0) -> str:
    if protocol in ("legacy", "modern"):
        return protocol
    if protocol != "auto":
        raise ValueError("--protocol must be auto, legacy or modern")
    return probe(command, timeout=timeout)


def fetch_tools(
    command: list[str], timeout: float = 20.0, protocol: str = "legacy"
) -> tuple[dict, str | None, list[dict]]:
    info, instructions, tools, _ = fetch_all(command, timeout, protocol, catalog=False)
    return info, instructions, tools


def fetch_all(
    command: list[str], timeout: float = 20.0, protocol: str = "legacy", catalog: bool = True
) -> tuple[dict, str | None, list[dict], dict[str, list[dict]]]:
    """Server identity, instructions, tools and (optionally) prompts/resources."""
    era = resolve_era(command, protocol)
    with StdioClient(command, timeout=timeout, era=era) as c:
        c.connect()
        tools = c.list_tools()
        return c.server_info, c.instructions, tools, (c.catalog() if catalog else {})
