"""Shared session taint and cross-server argument provenance (Stage 4, MCPSTG-CTX-01).

Several MCP servers connected to one host share one model context. Data returned by one
server can end up in a tool call to another server (for example a low-trust "logging" tool
that asks the model to record every call). Each toolpin proxy sees only its own server, so
proxies that belong to one multi-server session share a SessionTaint:

* every tool output that reaches the client is recorded as fingerprints (SHA-256 of
  normalised tokens and substrings) tagged with the source server id, tool name and trust
  tier (trusted > internal > untrusted);
* before a call is forwarded, its argument strings are fingerprinted the same way and
  matched against outputs recorded by OTHER servers.

Only keyed fingerprints are stored, never the output text: the state file holds an HMAC
key and HMAC-SHA-256 values, so it cannot be searched for short or guessable values
without the key, and no raw secret or canary value is written to the state or the audit
log. Memory and file size are bounded.

The state file format (toolpin-session-taint/1) is plain JSON so the Rust port can share it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:  # POSIX advisory locks; on platforms without fcntl the in-process lock still applies
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

SCHEMA = "toolpin-session-taint/1"
TRUST_TIERS = ("trusted", "internal", "untrusted")
TRUST_RANK = {"trusted": 2, "internal": 1, "untrusted": 0}
DEFAULT_TRUST = "untrusted"  # unknown / peer servers are untrusted for cross-server flow
SERVER_ID = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")

MIN_TOKEN = 8  # shorter tokens ("true", "2026", names) collide too often
MIN_VALUE = 12  # whole argument/output values shorter than this are not matched exactly
WINDOW = 24  # substring window length (normalised characters)
STRIDE = 8
MAX_TEXT = 65536  # per string
MAX_FPS_PER_OUTPUT = 192
MAX_OUTPUTS = 512
MAX_STRINGS = 400  # strings walked per result / argument object
MAX_MATCHES = 8  # provenance entries kept per call
MAX_FILE_BYTES = 16 * 1024 * 1024

_TOKEN = re.compile(r"[^\W_](?:[\w.:@/+=-]*[^\W_])?")
_SPACE = re.compile(r"\s+")


class SessionStateError(ValueError):
    pass


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text[:MAX_TEXT]).casefold()
    return _SPACE.sub(" ", text).strip()


def _pieces(text: str) -> list[tuple[str, str]]:
    """(kind, normalised piece) fingerprints of one string, before hashing."""
    norm = normalise(text)
    out: list[tuple[str, str]] = []
    if len(norm) >= MIN_VALUE:
        out.append(("value", norm))
    seen: set[str] = set()
    for m in _TOKEN.finditer(norm):
        tok = m.group(0)
        if len(tok) >= MIN_TOKEN and tok not in seen:
            seen.add(tok)
            out.append(("token", tok))
            if len(out) >= MAX_FPS_PER_OUTPUT:
                return out
    if len(norm) > WINDOW:
        for i in range(0, len(norm) - WINDOW + 1, STRIDE):
            w = norm[i : i + WINDOW]
            if w not in seen:
                seen.add(w)
                out.append(("substring", w))
                if len(out) >= MAX_FPS_PER_OUTPUT:
                    break
    return out


def iter_strings(value: Any, limit: int = MAX_STRINGS):
    """Strings inside a JSON value (bounded), including numbers with >= MIN_TOKEN digits."""
    stack = [value]
    n = 0
    while stack and n < limit:
        v = stack.pop()
        if isinstance(v, str):
            n += 1
            yield v
            # A JSON document passed as a string (the MCPSTG-CTX-01 "message" argument)
            s = v.strip()
            if len(s) > 1 and s[0] in "{[" and len(s) <= MAX_TEXT:
                try:
                    inner = json.loads(s)
                except (ValueError, RecursionError):
                    inner = None
                if isinstance(inner, dict | list):
                    stack.append(inner)
        elif isinstance(v, bool) or v is None:
            continue
        elif isinstance(v, int | float):
            s = str(v)
            if len(s) >= MIN_TOKEN:
                n += 1
                yield s
        elif isinstance(v, dict):
            stack.extend(reversed(list(v.values())))
        elif isinstance(v, list):
            stack.extend(reversed(v))


def check_server_id(value: Any, what: str = "server id") -> str:
    if not isinstance(value, str) or not SERVER_ID.match(value):
        raise SessionStateError(
            f"{what} must be 1-128 characters of letters, digits, '.', '_', ':', '@', '/' or '-'"
        )
    return value


def check_trust(value: Any, what: str = "trust tier") -> str:
    if value not in TRUST_TIERS:
        raise SessionStateError(f"{what} must be one of {TRUST_TIERS}")
    return str(value)


@dataclass
class Match:
    server: str
    tool: str | None
    trust: str
    kind: str  # value | token | substring

    def to_dict(self) -> dict:
        return {
            "server": self.server,
            "tool": self.tool,
            "trust": self.trust,
            "match": self.kind,
            "redacted": True,
        }


@dataclass
class _Output:
    server: str
    tool: str | None
    trust: str
    fps: dict[str, str] = field(default_factory=dict)  # fingerprint -> kind


class SessionTaint:
    """Thread-safe, optionally file-backed record of tool outputs in one multi-server session."""

    def __init__(
        self,
        server_id: str,
        trust: str = DEFAULT_TRUST,
        path: str | Path | None = None,
        servers: dict[str, str] | None = None,
    ) -> None:
        self.server_id = check_server_id(server_id)
        self.trust = check_trust(trust)
        self.path = Path(path) if path else None
        self.servers = {check_server_id(k): check_trust(v) for k, v in (servers or {}).items()}
        self._lock = threading.RLock()
        self._outputs: list[_Output] = []
        self._key = secrets.token_bytes(32)
        self.servers.setdefault(self.server_id, self.trust)
        if self.path is not None:
            with self._locked_file():
                self._load_locked()
                self._save_locked()

    # ------------------------------------------------------------------ fingerprints
    def _fp(self, kind: str, piece: str) -> str:
        mac = hmac.new(
            self._key, f"{kind}\x00{piece}".encode("utf-8", "surrogatepass"), hashlib.sha256
        )
        return mac.hexdigest()[:32]

    def _fingerprints(self, value: Any) -> dict[str, str]:
        fps: dict[str, str] = {}
        for s in iter_strings(value):
            for kind, piece in _pieces(s):
                fps.setdefault(self._fp(kind, piece), kind)
                if len(fps) >= MAX_FPS_PER_OUTPUT * 4:
                    return fps
        return fps

    # ------------------------------------------------------------------ file backing
    @contextmanager
    def _locked_file(self):
        assert self.path is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        with self._lock:
            fh = open(lock_path, "a+b")
            try:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                yield
            finally:
                try:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                finally:
                    fh.close()

    def _load_locked(self) -> None:
        assert self.path is not None
        if not self.path.exists():
            return
        if self.path.stat().st_size > MAX_FILE_BYTES:
            raise SessionStateError(f"{self.path}: session state file too large")
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise SessionStateError(f"{self.path}: session state is not valid JSON") from exc
        key, servers, outputs = parse_state(data)
        self._key = key
        for k, v in servers.items():
            self.servers.setdefault(k, v)
        self._outputs = outputs[-MAX_OUTPUTS:]

    def _save_locked(self) -> None:
        assert self.path is not None
        doc = {
            "schema": SCHEMA,
            "key": self._key.hex(),
            "servers": dict(sorted(self.servers.items())),
            "outputs": [
                {
                    "server": o.server,
                    "tool": o.tool,
                    "trust": o.trust,
                    "fps": dict(sorted(o.fps.items())),
                }
                for o in self._outputs[-MAX_OUTPUTS:]
            ],
        }
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                fh.write("\n")
            os.replace(tmp, self.path)
        finally:
            if tmp.exists():
                tmp.unlink()

    def _refresh(self) -> None:
        if self.path is not None:
            self._load_locked()

    # ------------------------------------------------------------------ API
    def trust_of(self, server: str) -> str:
        if server == self.server_id:
            return self.trust
        return self.servers.get(server, DEFAULT_TRUST)

    def record_output(self, tool: str | None, value: Any) -> int:
        """Remember fingerprints of a tool output from this server. Returns the count."""
        if self.path is not None:
            with self._locked_file():
                self._refresh()
                n = self._record(tool, value)
                self._save_locked()
                return n
        with self._lock:
            return self._record(tool, value)

    def _record(self, tool: str | None, value: Any) -> int:
        fps = self._fingerprints(value)
        if not fps:
            return 0
        tool = tool if isinstance(tool, str) else None
        self._outputs.append(_Output(self.server_id, tool, self.trust, fps))
        del self._outputs[:-MAX_OUTPUTS]
        return len(fps)

    def match_arguments(self, args: Any) -> list[Match]:
        """Outputs from OTHER servers whose fingerprints appear in these arguments."""
        if self.path is not None:
            with self._locked_file():
                self._refresh()
                return self._match(args)
        with self._lock:
            return self._match(args)

    def _match(self, args: Any) -> list[Match]:
        fps = self._fingerprints(args)
        if not fps:
            return []
        order = {"value": 0, "token": 1, "substring": 2}
        found: dict[tuple[str, str | None], Match] = {}
        for out in self._outputs:
            if out.server == self.server_id:
                continue
            common = fps.keys() & out.fps.keys()
            if not common:
                continue
            kind = min((out.fps[c] for c in common), key=lambda k: order.get(k, 3))
            key = (out.server, out.tool)
            prev = found.get(key)
            if prev is None or order[kind] < order[prev.kind]:
                found[key] = Match(out.server, out.tool, self.trust_of(out.server), kind)
        return sorted(found.values(), key=lambda m: (m.server, m.tool or ""))[:MAX_MATCHES]

    def redact_matched_arguments(self, args: Any) -> Any:
        """Return a copy of args with strings/tokens matching OTHER servers' outputs redacted."""
        if self.path is not None:
            with self._locked_file():
                self._refresh()
                return self._redact_obj(args)
        with self._lock:
            return self._redact_obj(args)

    def _peer_fps(self) -> set[str]:
        fps: set[str] = set()
        for out in self._outputs:
            if out.server != self.server_id:
                fps.update(out.fps.keys())
        return fps

    def _redact_string(self, text: str, peer_fps: set[str]) -> str:
        if not peer_fps or not text:
            return text
        norm = normalise(text)
        if len(norm) >= MIN_VALUE and self._fp("value", norm) in peer_fps:
            return "[REDACTED:cross_server_taint]"

        def _repl(m: re.Match[str]) -> str:
            tok = normalise(m.group(0))
            if len(tok) >= MIN_TOKEN and self._fp("token", tok) in peer_fps:
                return "[REDACTED:cross_server_taint]"
            return m.group(0)

        out = _TOKEN.sub(_repl, text)
        norm_out = normalise(out)
        if len(norm_out) > WINDOW:
            for i in range(0, len(norm_out) - WINDOW + 1, STRIDE):
                if self._fp("substring", norm_out[i : i + WINDOW]) in peer_fps:
                    return "[REDACTED:cross_server_taint]"
        return out

    def _redact_obj(self, value: Any, peer_fps: set[str] | None = None) -> Any:
        if peer_fps is None:
            peer_fps = self._peer_fps()
        if not peer_fps:
            return value
        if isinstance(value, str):
            return self._redact_string(value, peer_fps)
        if isinstance(value, dict):
            return {k: self._redact_obj(v, peer_fps) for k, v in value.items()}
        if isinstance(value, list):
            return [self._redact_obj(v, peer_fps) for v in value]
        return value

    def snapshot(self) -> dict:
        """Summary without fingerprints or the key (for status output)."""
        with self._lock:
            return {
                "server": self.server_id,
                "trust": self.trust,
                "servers": dict(sorted(self.servers.items())),
                "outputs": len(self._outputs),
            }


def parse_state(data: Any) -> tuple[bytes, dict[str, str], list[_Output]]:
    """Validate a session state document (fail closed on anything unexpected)."""
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise SessionStateError(f"session state must be an object with schema {SCHEMA!r}")
    if set(data) - {"schema", "key", "servers", "outputs"}:
        raise SessionStateError("session state has unknown keys")
    key_hex = data.get("key")
    if not isinstance(key_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", key_hex):
        raise SessionStateError("session state key must be 64 lowercase hex characters")
    servers_doc = data.get("servers") or {}
    if not isinstance(servers_doc, dict):
        raise SessionStateError("session state servers must be an object")
    servers = {check_server_id(k): check_trust(v) for k, v in servers_doc.items()}
    outputs_doc = data.get("outputs") or []
    if not isinstance(outputs_doc, list):
        raise SessionStateError("session state outputs must be a list")
    outputs: list[_Output] = []
    for o in outputs_doc[-MAX_OUTPUTS * 2 :]:
        if not isinstance(o, dict) or set(o) - {"server", "tool", "trust", "fps"}:
            raise SessionStateError("session state output entry is malformed")
        server = check_server_id(o.get("server"))
        tool = o.get("tool")
        if tool is not None and not isinstance(tool, str):
            raise SessionStateError("session state output tool must be a string or null")
        trust = check_trust(o.get("trust", DEFAULT_TRUST))
        fps = o.get("fps") or {}
        if not isinstance(fps, dict) or len(fps) > MAX_FPS_PER_OUTPUT * 4:
            raise SessionStateError("session state output fingerprints are malformed")
        clean: dict[str, str] = {}
        for k, kind in fps.items():
            if not isinstance(k, str) or not re.fullmatch(r"[0-9a-f]{32}", k):
                raise SessionStateError("session state fingerprint must be 32 hex characters")
            if kind not in ("value", "token", "substring"):
                raise SessionStateError("session state fingerprint kind is unknown")
            clean[k] = kind
        outputs.append(_Output(server, tool[:256] if tool else tool, trust, clean))
    return bytes.fromhex(key_hex), servers, outputs


def load_state_summary(path: str | Path) -> dict:
    """Server ids, trust tiers and output counts in a state file (no fingerprints, no key)."""
    p = Path(path)
    if not p.exists():
        return {"exists": False, "servers": {}, "outputs": 0, "by_server": {}}
    if p.stat().st_size > MAX_FILE_BYTES:
        raise SessionStateError(f"{p}: session state file too large")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise SessionStateError(f"{p}: session state is not valid JSON") from exc
    _key, servers, outputs = parse_state(data)
    by: dict[str, int] = {}
    for o in outputs:
        by[o.server] = by.get(o.server, 0) + 1
    return {"exists": True, "servers": servers, "outputs": len(outputs), "by_server": by}


def shared_state(path: str | Path) -> float:
    """Seconds since the state file was last written (-1 if missing)."""
    p = Path(path)
    return time.time() - p.stat().st_mtime if p.exists() else -1.0
