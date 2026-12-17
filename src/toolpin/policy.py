"""Per-tool least-privilege policy loaded from YAML."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from toolpin.findings import Finding

SCREEN_MODES_DESC = ("flag", "block")
SCREEN_MODES_RESULT = ("flag", "quarantine", "block")
SCREEN_MODES_SERVER_REQ = ("flag", "block")
ANNOTATION_MODES = ("allow", "confirm", "deny")
SERVER_REQUEST_MODES = ("allow", "deny")
SERVER_REQUEST_KINDS = ("sampling", "elicitation", "roots")


class PolicyError(ValueError):
    pass


@dataclass
class ArgRule:
    path_prefixes: list[str] | None = None
    hosts: list[str] | None = None
    regex: str | None = None
    max_length: int | None = None


@dataclass
class ToolRule:
    allow: bool = True
    confirm: bool = False
    rate_limit: tuple[int, float] | None = None
    args: dict[str, ArgRule] = field(default_factory=dict)
    deny_unknown_args: bool = False


@dataclass
class Decision:
    allowed: bool
    findings: list[Finding] = field(default_factory=list)

    @property
    def reason(self) -> str:
        return "; ".join(f.message for f in self.findings)


def parse_rate(spec: str) -> tuple[int, float]:
    m = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)?\s*(s|sec|m|min|h|hour)\s*", str(spec))
    if not m:
        raise PolicyError(f"bad rate_limit {spec!r}; use e.g. '5/60s', '10/m', '100/h'")
    count = int(m.group(1))
    mult = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hour": 3600}[m.group(3)]
    window = float(m.group(2) or 1) * mult
    return count, window


@dataclass
class Policy:
    default_allow: bool = True
    tools: dict[str, ToolRule] = field(default_factory=dict)
    screen_descriptions: str = "flag"
    screen_results: str = "flag"
    strip_invisible: bool = True
    defang_exfil_links: bool = True
    allowed_image_hosts: list[str] = field(default_factory=list)
    redact_secrets: bool = True
    redact_pii: bool = True
    confirmed_tools: set[str] = field(default_factory=set)
    # MCP tool annotations (readOnlyHint/destructiveHint/openWorldHint). They are untrusted
    # hints, so toolpin only ever uses them to add restrictions, never to relax one.
    annotation_destructive: str = "allow"
    annotation_open_world: str = "allow"
    # Requests the server sends towards the client (sampling, elicitation, roots).
    screen_server_requests: str = "flag"
    server_requests: dict[str, str] = field(default_factory=dict)
    sensitive_forms: str = "block"
    server_request_rate: tuple[int, float] | None = None  # per kind, e.g. 20/60s
    # Secrets in tool-call arguments (data leaving through a call): off | flag | block.
    screen_arguments: str = "flag"

    def __post_init__(self) -> None:
        self._calls: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> Policy:
        data = data or {}
        if not isinstance(data, dict):
            raise PolicyError("policy must be a mapping")
        default = str(data.get("default", "allow")).lower()
        if default not in ("allow", "deny"):
            raise PolicyError("default must be 'allow' or 'deny'")
        tools: dict[str, ToolRule] = {}
        for name, raw in (data.get("tools") or {}).items():
            raw = raw or {}
            args = {}
            for aname, araw in (raw.get("args") or {}).items():
                araw = araw or {}
                unknown = set(araw) - {"path_prefixes", "hosts", "regex", "max_length"}
                if unknown:
                    raise PolicyError(f"tools.{name}.args.{aname}: unknown keys {sorted(unknown)}")
                if araw.get("regex"):
                    re.compile(araw["regex"])
                args[aname] = ArgRule(
                    path_prefixes=araw.get("path_prefixes"),
                    hosts=araw.get("hosts"),
                    regex=araw.get("regex"),
                    max_length=araw.get("max_length"),
                )
            tools[str(name)] = ToolRule(
                allow=bool(raw.get("allow", True)),
                confirm=bool(raw.get("confirm", False)),
                rate_limit=parse_rate(raw["rate_limit"]) if raw.get("rate_limit") else None,
                args=args,
                deny_unknown_args=bool(raw.get("deny_unknown_args", False)),
            )
        scr = data.get("screening") or {}
        red = data.get("redaction") or {}
        ann = data.get("annotations") or {}
        if not isinstance(ann, dict) or set(ann) - {"destructive", "open_world"}:
            raise PolicyError("annotations: allowed keys are 'destructive' and 'open_world'")
        sreq = data.get("server_requests") or {}
        if not isinstance(sreq, dict) or set(sreq) - {
            *SERVER_REQUEST_KINDS,
            "sensitive_forms",
            "rate_limit",
        }:
            raise PolicyError(
                "server_requests: allowed keys are sampling, elicitation, roots, "
                "sensitive_forms, rate_limit"
            )
        pol = cls(
            default_allow=default == "allow",
            tools=tools,
            screen_descriptions=str(scr.get("descriptions", "flag")),
            screen_results=str(scr.get("results", "flag")),
            strip_invisible=bool(scr.get("strip_invisible", True)),
            defang_exfil_links=bool(scr.get("defang_exfil_links", True)),
            allowed_image_hosts=list(scr.get("allowed_image_hosts") or []),
            redact_secrets=bool(red.get("secrets", True)),
            redact_pii=bool(red.get("pii", True)),
            annotation_destructive=str(ann.get("destructive", "allow")),
            annotation_open_world=str(ann.get("open_world", "allow")),
            screen_server_requests=str(scr.get("server_requests", "flag")),
            server_requests={k: str(sreq.get(k, "allow")) for k in SERVER_REQUEST_KINDS},
            sensitive_forms=str(sreq.get("sensitive_forms", "block")),
            server_request_rate=parse_rate(sreq["rate_limit"]) if sreq.get("rate_limit") else None,
            screen_arguments=str(scr.get("arguments", "flag")),
        )
        if pol.screen_arguments not in ("off", "flag", "block"):
            raise PolicyError("screening.arguments must be one of ('off', 'flag', 'block')")
        for key in ("annotation_destructive", "annotation_open_world"):
            if getattr(pol, key) not in ANNOTATION_MODES:
                raise PolicyError(f"annotations values must be one of {ANNOTATION_MODES}")
        if pol.screen_server_requests not in SCREEN_MODES_SERVER_REQ:
            raise PolicyError(f"screening.server_requests must be one of {SCREEN_MODES_SERVER_REQ}")
        if any(v not in SERVER_REQUEST_MODES for v in pol.server_requests.values()):
            raise PolicyError(f"server_requests values must be one of {SERVER_REQUEST_MODES}")
        if pol.sensitive_forms not in SCREEN_MODES_SERVER_REQ:
            raise PolicyError(
                f"server_requests.sensitive_forms must be one of {SCREEN_MODES_SERVER_REQ}"
            )
        if pol.screen_descriptions not in SCREEN_MODES_DESC:
            raise PolicyError(f"screening.descriptions must be one of {SCREEN_MODES_DESC}")
        if pol.screen_results not in SCREEN_MODES_RESULT:
            raise PolicyError(f"screening.results must be one of {SCREEN_MODES_RESULT}")
        return pol

    @classmethod
    def load(cls, path: str | Path | None) -> Policy:
        if path is None:
            return cls()
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh))

    # --------------------------------------------------------------- evaluation
    def is_tool_allowed(self, name: str) -> bool:
        rule = self.tools.get(name)
        return rule.allow if rule else self.default_allow

    def server_request_rate_ok(self, kind: str) -> bool:
        """Count one server request of this kind; False once over the rate limit."""
        if self.server_request_rate is None:
            return True
        limit, window = self.server_request_rate
        now = time.monotonic()
        with self._lock:
            q = self._calls.setdefault(f"server_request:{kind}", deque())
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def server_request_allowed(self, kind: str) -> bool:
        return self.server_requests.get(kind, "allow") == "allow"

    def annotation_verdict(self, tool_def: dict | None) -> tuple[str, str]:
        """("allow" | "confirm" | "deny", label) for a tool that has no explicit policy entry.

        Follows the MCP defaults: a tool is destructive unless it says readOnlyHint: true or
        destructiveHint: false, and open-world unless it says openWorldHint: false. A tool
        whose definition is unknown gets the defaults (fail closed).
        """
        ann = tool_def.get("annotations") if isinstance(tool_def, dict) else None
        ann = ann if isinstance(ann, dict) else {}
        read_only = ann.get("readOnlyHint") is True
        destructive = not read_only and ann.get("destructiveHint", True) is not False
        open_world = ann.get("openWorldHint", True) is not False
        verdict, label = "allow", ""
        for applies, mode, what in (
            (destructive, self.annotation_destructive, "destructive"),
            (open_world, self.annotation_open_world, "open-world"),
        ):
            if not applies or mode == "allow":
                continue
            if mode == "deny":
                return "deny", what
            verdict, label = "confirm", label or what
        return verdict, label

    def check_call(
        self, name: str, arguments: dict[str, Any] | None, tool_def: dict | None = None
    ) -> Decision:
        arguments = arguments or {}
        rule = self.tools.get(name)
        f: list[Finding] = []

        def deny(rule_id: str, msg: str, ev: str = "") -> Decision:
            f.append(Finding(rule_id, "high", msg, location="call", tool=name, evidence=ev))
            return Decision(False, f)

        if not self.is_tool_allowed(name):
            return deny("policy.tool_denied", f"tool '{name}' is not allowed by policy")
        if rule is None:
            # No explicit entry: MCP tool annotations (or their defaults) may add limits.
            verdict, label = self.annotation_verdict(tool_def)
            if verdict == "deny":
                return deny(
                    "policy.annotation_denied",
                    f"tool '{name}' is {label} (from its MCP annotations or their defaults) "
                    f"and the policy denies {label} tools",
                )
            if verdict == "confirm" and name not in self.confirmed_tools:
                return deny(
                    "policy.confirm_required",
                    f"tool '{name}' is {label} (from its MCP annotations or their defaults) and "
                    f"needs human confirmation; re-run with --confirm {name} or "
                    f"TOOLPIN_CONFIRM={name} after reviewing",
                )
            return Decision(True)

        if rule.deny_unknown_args:
            extra = sorted(set(arguments) - set(rule.args))
            if extra:
                return deny("policy.arg_unknown", f"unexpected arguments {extra}", ",".join(extra))

        for aname, arule in rule.args.items():
            if aname not in arguments:
                continue
            value = arguments[aname]
            if not isinstance(value, str):
                return deny("policy.arg_regex", f"argument '{aname}' must be a string")
            if arule.max_length is not None and len(value) > arule.max_length:
                return deny(
                    "policy.arg_length", f"argument '{aname}' exceeds {arule.max_length} chars"
                )
            if arule.path_prefixes is not None and not path_allowed(value, arule.path_prefixes):
                return deny("policy.arg_path", f"path '{value}' is outside allowed prefixes", value)
            if arule.hosts is not None and not url_host_allowed(value, arule.hosts):
                return deny("policy.arg_host", f"URL host not in allowlist: {value}", value)
            if arule.regex is not None and not re.fullmatch(arule.regex, value):
                return deny(
                    "policy.arg_regex", f"argument '{aname}' does not match policy pattern", value
                )

        if rule.confirm and name not in self.confirmed_tools:
            return deny(
                "policy.confirm_required",
                f"tool '{name}' requires human confirmation; re-run with --confirm {name} "
                f"or TOOLPIN_CONFIRM={name} after reviewing",
            )

        if rule.rate_limit:
            count, window = rule.rate_limit
            now = time.monotonic()
            with self._lock:
                q = self._calls.setdefault(name, deque())
                while q and now - q[0] > window:
                    q.popleft()
                if len(q) >= count:
                    return deny(
                        "policy.rate_limited",
                        f"rate limit {count} calls per {window:g}s exceeded for '{name}'",
                    )
                q.append(now)
        return Decision(True, f)


def path_allowed(value: str, prefixes: list[str]) -> bool:
    """Allow only absolute paths that stay inside one of the prefixes after normalisation."""
    if "\x00" in value:
        return False
    expanded = os.path.expanduser(value)
    if not expanded.startswith("/"):
        return False  # relative paths are ambiguous: the server's cwd is unknown
    norm = posixpath.normpath(expanded)
    for p in prefixes:
        pnorm = posixpath.normpath(os.path.expanduser(p))
        if norm == pnorm or norm.startswith(pnorm.rstrip("/") + "/"):
            return True
    return False


def url_host_allowed(value: str, hosts: list[str]) -> bool:
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    if parts.username or parts.password:
        return False
    host = parts.hostname.lower().rstrip(".")
    return any(fnmatch.fnmatchcase(host, h.lower()) and _wild_ok(host, h.lower()) for h in hosts)


def _wild_ok(host: str, pattern: str) -> bool:
    # "*.example.org" must not match "example.org.evil.net" (fnmatch already prevents that)
    # and must not match the bare apex unless listed.
    return not (pattern.startswith("*.") and host == pattern[2:])
