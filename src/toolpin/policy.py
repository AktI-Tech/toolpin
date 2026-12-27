"""Per-tool least-privilege policy loaded from YAML."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import socket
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
CLASSIFIER_MODES = ("off", "local")
ANNOTATION_MODES = ("allow", "confirm", "deny")
SERVER_REQUEST_MODES = ("allow", "deny")
SERVER_REQUEST_KINDS = ("sampling", "elicitation", "roots")
CONFIRM_METHODS = ("elicit", "refuse")
TAINT_MODES = ("off", "confirm", "deny")
TAINT_SOURCES = ("results", "errors", "notifications", "server_requests", "descriptions")
PIN_MODES = ("block", "flag", "off")
UI_APP_MODES = ("flag", "block", "off")
CROSS_SERVER_MODES = ("off", "flag", "confirm", "deny")
TRUST_TIERS = ("trusted", "internal", "untrusted")
NEW_RESOURCE_MODES = ("allow", "flag", "block")
# Tool names that usually send data out of the session (matched case-insensitively). Used by
# the taint rules; a policy can replace the list or mark tools with "egress: true/false".
# Fetch-style tools (a URL can carry data too) are not in the default list because agents
# that browse see flagged pages all the time; add them with "egress: true" where it matters.
DEFAULT_SINK_PATTERNS = (
    "send_*",
    "*_send",
    "*email*",
    "*mail_*",
    "*webhook*",
    "*upload*",
    "post_*",
    "*_post",
    "*transfer*",
    "publish*",
    "share*",
    "*message*",
    "*comment*",
    "create_issue",
    "*notify*",
    # Repository write tools that can publish data where others can read it (pull requests,
    # issues, files and gists). Prefix patterns only, so read tools such as "list_issues",
    # "pull_request_read" or "get_gist" are not treated as sinks.
    "create_pull_request*",
    "create_or_update_file*",
    "push_files*",
    "create_issue*",
    "add_issue_comment*",
    "create_gist*",
)
# Regex syntax that Python's re accepts but linear-time engines (Rust regex, RE2) do not.
_NON_PORTABLE_REGEX = re.compile(r"\(\?<?[=!]|\(\?P=|\\[1-9]|\(\?>|\(\?\(|[*+?}]\+")


class PolicyError(ValueError):
    pass


@dataclass
class ArgRule:
    path_prefixes: list[str] | None = None
    hosts: list[str] | None = None
    regex: str | None = None
    max_length: int | None = None
    # hosts rules only: also resolve the URL host and deny private/loopback/link-local/
    # metadata addresses (opt-in; performs a DNS lookup).
    resolve_dns: bool = False


@dataclass
class ToolRule:
    allow: bool = True
    confirm: bool = False
    rate_limit: tuple[int, float] | None = None
    args: dict[str, ArgRule] = field(default_factory=dict)
    deny_unknown_args: bool = False
    egress: bool | None = None  # taint rules: True = sends data out, False = never does


@dataclass
class Decision:
    allowed: bool
    findings: list[Finding] = field(default_factory=list)
    needs_confirm: bool = False  # denied only because a person has not confirmed it yet

    @property
    def reason(self) -> str:
        return "; ".join(f.message for f in self.findings)


def _parse_optional_prob(val: object, name: str) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int | float):
        raise PolicyError(f"{name} must be a number between 0 and 1")
    f = float(val)
    if not (0.0 < f < 1.0):
        raise PolicyError(f"{name} must be strictly between 0 and 1")
    return f


def _mode(value: Any, default: str) -> str:
    """A mode value from YAML. YAML 1.1 reads an unquoted off/no as false: accept that."""
    if value is None:
        return default
    if value is False:
        return "off"
    return str(value).strip().lower()


def regex_portability(pattern: str) -> str | None:
    """Why a policy regex would not work in a linear-time engine (None = portable)."""
    m = _NON_PORTABLE_REGEX.search(pattern)
    if not m:
        return None
    return f"uses {m.group(0)!r} (look-around, back-reference, atomic or possessive syntax)"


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
    classifier_mode: str = "off"
    classifier_model: str | None = None
    classifier_threshold: float | None = None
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
    # Interactive confirmation for "confirm" tools: ask the person through an elicitation
    # (when the client supports form elicitation), otherwise refuse.
    confirm_method: str = "elicit"
    confirm_timeout: float = 120.0
    # Session taint: once flagged untrusted content entered the session, calls to tools that
    # can send data out need confirmation (or are denied).
    taint_mode: str = "confirm"
    taint_sources: tuple[str, ...] = TAINT_SOURCES
    taint_sinks: tuple[str, ...] = DEFAULT_SINK_PATTERNS
    taint_open_world: bool = False
    # Pinning of prompts and resources (only when the lockfile has those sections).
    pin_prompts: str = "block"
    pin_resources: str = "block"
    pin_new_resources: str = "allow"
    # Changed server instructions: flag (report, forward) | block (withhold, send a notice) | off.
    pin_instructions: str = "flag"
    # MCP App UI delivery (ui:// resources, HTML/JS resources/read payloads): flag (audit and
    # warn, forward) | block (deny resources/read of UI resources with a JSON-RPC error and
    # hide UI resources from lists) | off.
    screen_ui_apps: str = "flag"
    warnings: list[str] = field(default_factory=list)
    # Stage 4 cross-server flow control (only active with a shared session state).
    # mode None = not set: proxies sharing session state default to "confirm".
    cross_server_mode: str | None = None
    cross_server_trust: str = "untrusted"  # this server's tier when no --server-trust is given
    cross_server_servers: dict[str, str] = field(default_factory=dict)  # peer id -> tier
    cross_server_redact_matched_args: bool = False
    # SHA-256 of the effective policy (set by Policy.load / cli); written on audit decisions.
    digest: str | None = None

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
        warnings: list[str] = []
        unknown_top = set(data) - {
            "version",
            "default",
            "tools",
            "screening",
            "redaction",
            "annotations",
            "server_requests",
            "confirmation",
            "taint",
            "pinning",
            "cross_server",
        }
        if unknown_top:
            raise PolicyError(f"unknown top-level keys {sorted(map(str, unknown_top))}")
        tools_doc = data.get("tools") or {}
        if not isinstance(tools_doc, dict):
            raise PolicyError("tools must be a mapping of tool name to rule")
        tools_non_str = (
            [k for k in tools_doc if not isinstance(k, str)] if isinstance(tools_doc, dict) else []
        )
        if tools_non_str:
            raise PolicyError(f"tool names must be strings, got {tools_non_str!r}")
        if data.get("version", 1) != 1:
            raise PolicyError(f"unsupported policy version {data.get('version')!r}")
        for name, raw in tools_doc.items():
            raw = raw or {}
            if not isinstance(raw, dict):
                raise PolicyError(f"tools.{name} must be a mapping")
            args = {}
            args_doc = raw.get("args") or {}
            if not isinstance(args_doc, dict):
                raise PolicyError(f"tools.{name}.args must be a mapping of argument name to rule")
            for aname, araw in args_doc.items():
                araw = araw or {}
                if not isinstance(araw, dict):
                    raise PolicyError(f"tools.{name}.args.{aname} must be a mapping")
                unknown = set(araw) - {
                    "path_prefixes",
                    "hosts",
                    "regex",
                    "max_length",
                    "resolve_dns",
                }
                if unknown:
                    keys = sorted(map(str, unknown))
                    raise PolicyError(f"tools.{name}.args.{aname}: unknown keys {keys}")
                if araw.get("regex"):
                    re.compile(araw["regex"])
                    why = regex_portability(str(araw["regex"]))
                    if why:
                        warnings.append(
                            f"tools.{name}.args.{aname}.regex {why}; this will not be "
                            f"supported by the Rust engine. Rewrite it without that syntax."
                        )
                args[aname] = ArgRule(
                    path_prefixes=araw.get("path_prefixes"),
                    hosts=araw.get("hosts"),
                    regex=araw.get("regex"),
                    max_length=araw.get("max_length"),
                    resolve_dns=_parse_resolve_dns(
                        araw.get("resolve_dns", False), f"tools.{name}.args.{aname}.resolve_dns"
                    ),
                )
            tools[str(name)] = ToolRule(
                allow=bool(raw.get("allow", True)),
                confirm=bool(raw.get("confirm", False)),
                rate_limit=parse_rate(raw["rate_limit"]) if raw.get("rate_limit") else None,
                args=args,
                deny_unknown_args=bool(raw.get("deny_unknown_args", False)),
                egress=None if raw.get("egress") is None else bool(raw.get("egress")),
            )
        scr = data.get("screening") or {}
        red = data.get("redaction") or {}
        if not isinstance(scr, dict):
            raise PolicyError("screening must be a mapping")
        if not isinstance(red, dict):
            raise PolicyError("redaction must be a mapping")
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
        conf = data.get("confirmation") or {}
        if not isinstance(conf, dict) or set(conf) - {"method", "timeout"}:
            raise PolicyError("confirmation: allowed keys are 'method' and 'timeout'")
        taint = data.get("taint") or {}
        if not isinstance(taint, dict) or set(taint) - {"mode", "sources", "sinks", "open_world"}:
            raise PolicyError("taint: allowed keys are 'mode', 'sources', 'sinks', 'open_world'")
        cross = data.get("cross_server") or {}
        if not isinstance(cross, dict) or set(cross) - {
            "mode",
            "trust",
            "servers",
            "redact_matched_args",
        }:
            raise PolicyError(
                "cross_server: allowed keys are 'mode', 'trust', 'servers', 'redact_matched_args'"
            )
        cross_servers = cross.get("servers") or {}
        if not isinstance(cross_servers, dict) or not all(
            isinstance(k, str) and v in TRUST_TIERS for k, v in cross_servers.items()
        ):
            raise PolicyError(
                "cross_server.servers must map server ids to trusted, internal or untrusted"
            )
        cross_mode = cross.get("mode")
        if cross_mode is not None:
            cross_mode = _mode(cross_mode, "confirm")
            if cross_mode not in CROSS_SERVER_MODES:
                raise PolicyError(f"cross_server.mode must be one of {CROSS_SERVER_MODES}")
        cross_trust = str(cross.get("trust", "untrusted")).lower()
        if cross_trust not in TRUST_TIERS:
            raise PolicyError(f"cross_server.trust must be one of {TRUST_TIERS}")
        pin = data.get("pinning") or {}
        pin_keys = {"prompts", "resources", "new_resources", "instructions"}
        if not isinstance(pin, dict) or set(pin) - pin_keys:
            raise PolicyError(
                "pinning: allowed keys are 'prompts', 'resources', 'new_resources', 'instructions'"
            )
        sources = tuple(str(x) for x in taint.get("sources", TAINT_SOURCES))
        if set(sources) - set(TAINT_SOURCES):
            raise PolicyError(f"taint.sources must be a subset of {TAINT_SOURCES}")
        sinks = taint.get("sinks", DEFAULT_SINK_PATTERNS)
        if not isinstance(sinks, list | tuple) or not all(isinstance(x, str) for x in sinks):
            raise PolicyError("taint.sinks must be a list of tool-name patterns")
        try:
            timeout = float(conf.get("timeout", 120))
        except (TypeError, ValueError) as exc:
            raise PolicyError("confirmation.timeout must be a number of seconds") from exc
        if not 0 < timeout <= 3600:
            raise PolicyError("confirmation.timeout must be between 0 and 3600 seconds")
        pol = cls(
            default_allow=default == "allow",
            tools=tools,
            screen_descriptions=str(scr.get("descriptions", "flag")),
            screen_results=str(scr.get("results", "flag")),
            strip_invisible=bool(scr.get("strip_invisible", True)),
            defang_exfil_links=bool(scr.get("defang_exfil_links", True)),
            allowed_image_hosts=list(scr.get("allowed_image_hosts") or []),
            classifier_mode=_mode(scr.get("classifier"), "off"),
            classifier_model=None
            if scr.get("classifier_model") is None
            else str(scr.get("classifier_model")),
            classifier_threshold=_parse_optional_prob(
                scr.get("classifier_threshold"), "screening.classifier_threshold"
            ),
            redact_secrets=bool(red.get("secrets", True)),
            redact_pii=bool(red.get("pii", True)),
            annotation_destructive=str(ann.get("destructive", "allow")),
            annotation_open_world=str(ann.get("open_world", "allow")),
            screen_server_requests=str(scr.get("server_requests", "flag")),
            server_requests={k: str(sreq.get(k, "allow")) for k in SERVER_REQUEST_KINDS},
            sensitive_forms=str(sreq.get("sensitive_forms", "block")),
            server_request_rate=parse_rate(sreq["rate_limit"]) if sreq.get("rate_limit") else None,
            screen_arguments=_mode(scr.get("arguments"), "flag"),
            confirm_method=_mode(conf.get("method"), "elicit"),
            confirm_timeout=timeout,
            taint_mode=_mode(taint.get("mode"), "confirm"),
            taint_sources=sources,
            taint_sinks=tuple(sinks),
            taint_open_world=bool(taint.get("open_world", False)),
            pin_prompts=_mode(pin.get("prompts"), "block"),
            pin_resources=_mode(pin.get("resources"), "block"),
            pin_new_resources=_mode(pin.get("new_resources"), "allow"),
            pin_instructions=_mode(pin.get("instructions"), "flag"),
            screen_ui_apps=_mode(scr.get("ui_apps"), "flag"),
            cross_server_mode=cross_mode,
            cross_server_trust=cross_trust,
            cross_server_servers=dict(cross_servers),
            cross_server_redact_matched_args=bool(cross.get("redact_matched_args", False)),
            warnings=warnings,
        )
        for key, allowed in (
            ("confirm_method", CONFIRM_METHODS),
            ("taint_mode", TAINT_MODES),
            ("pin_prompts", PIN_MODES),
            ("pin_resources", PIN_MODES),
            ("pin_new_resources", NEW_RESOURCE_MODES),
            ("pin_instructions", PIN_MODES),
        ):
            if getattr(pol, key) not in allowed:
                raise PolicyError(f"{key.replace('_', '.', 1)} must be one of {allowed}")
        if pol.screen_arguments not in ("off", "flag", "block"):
            raise PolicyError("screening.arguments must be one of ('off', 'flag', 'block')")
        if pol.screen_ui_apps not in UI_APP_MODES:
            raise PolicyError(f"screening.ui_apps must be one of {UI_APP_MODES}")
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
        if pol.classifier_mode not in CLASSIFIER_MODES:
            raise PolicyError(f"screening.classifier must be one of {CLASSIFIER_MODES}")
        return pol

    @classmethod
    def load(cls, path: str | Path | None) -> Policy:
        if path is None:
            pol = cls()
        else:
            try:
                with open(path, encoding="utf-8") as fh:
                    data = yaml.safe_load(fh)
            except yaml.YAMLError as exc:
                raise PolicyError(f"{path}: not valid YAML ({str(exc).splitlines()[0]})") from exc
            except UnicodeDecodeError as exc:
                raise PolicyError(f"{path}: not valid UTF-8") from exc
            pol = cls.from_dict(data)
        from toolpin.policydiff import policy_sha256

        pol.digest = policy_sha256(pol)
        return pol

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

    def is_sink(self, name: str, tool_def: dict | None = None) -> bool:
        """True if a call to this tool can send data out of the session (taint rules)."""
        rule = self.tools.get(name)
        if rule is not None and rule.egress is not None:
            return rule.egress
        low = name.lower()
        if any(fnmatch.fnmatchcase(low, p.lower()) for p in self.taint_sinks):
            return True
        if self.taint_open_world and isinstance(tool_def, dict):
            ann = tool_def.get("annotations")
            return isinstance(ann, dict) and ann.get("openWorldHint") is True
        return False

    def check_call(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        tool_def: dict | None = None,
        confirmed: bool = False,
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
            if verdict == "confirm" and not confirmed and name not in self.confirmed_tools:
                d = deny(
                    "policy.confirm_required",
                    f"tool '{name}' is {label} (from its MCP annotations or their defaults) and "
                    f"needs human confirmation; re-run with --confirm {name} or "
                    f"TOOLPIN_CONFIRM={name} after reviewing",
                )
                d.needs_confirm = True
                return d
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
            if (
                arule.hosts is not None
                and arule.resolve_dns
                and not url_host_resolves_public(value)
            ):
                return deny(
                    "policy.arg_host",
                    f"URL host resolves to a non-public address or could not be resolved: {value}",
                    value,
                )
            if arule.regex is not None and not re.fullmatch(arule.regex, value):
                return deny(
                    "policy.arg_regex", f"argument '{aname}' does not match policy pattern", value
                )

        if rule.confirm and not confirmed and name not in self.confirmed_tools:
            d = deny(
                "policy.confirm_required",
                f"tool '{name}' requires human confirmation; re-run with --confirm {name} "
                f"or TOOLPIN_CONFIRM={name} after reviewing",
            )
            d.needs_confirm = True
            return d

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


def _real_posix(path: str) -> str:
    """Resolve symlinks (and the nearest existing parent) and return a POSIX-style path."""
    resolved = os.path.realpath(path)
    if os.sep != "/":  # Windows: compare drive-relative POSIX paths, as the lexical check does
        resolved = resolved.replace(os.sep, "/")
        if len(resolved) >= 2 and resolved[1] == ":":
            resolved = resolved[2:] or "/"
    return posixpath.normpath(resolved)


def _within(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def path_allowed(value: str, prefixes: list[str]) -> bool:
    """Allow only absolute paths that stay inside one of the prefixes after normalisation.

    Both the path as written and the path with symlinks resolved must stay inside a prefix
    (each prefix is resolved the same way). The lexical check stops ``..`` traversal and
    colliding prefixes such as ``/workspace/projectX``; resolving with ``os.path.realpath``
    denies a symlink inside an allowed prefix that points outside it. For a path that does
    not exist yet, the nearest existing parent is resolved. A path written outside every
    prefix is allowed only when it resolves inside a resolved prefix (for example the prefix
    is configured through a symlink).

    Limits: resolution reads the filesystem of the machine running toolpin, so it is only
    meaningful for local stdio servers that share that filesystem (for remote servers a path
    that does not exist locally is checked lexically). It is check-then-use: a symlink can
    still be swapped between this check and the server opening the path (TOCTOU).
    """
    if "\x00" in value:
        return False
    expanded = os.path.expanduser(value)
    if not expanded.startswith("/"):
        return False  # relative paths are ambiguous: the server's cwd is unknown
    norm = posixpath.normpath(expanded)
    pnorms = [posixpath.normpath(os.path.expanduser(p)) for p in prefixes]
    candidates = [pnorm for pnorm in pnorms if _within(norm, pnorm)]
    if candidates:
        try:
            real = _real_posix(norm)
            return any(_within(real, _real_posix(pnorm)) for pnorm in candidates)
        except (OSError, ValueError):
            return False  # unresolvable paths fail closed
    # Written outside every prefix: allow only when the path reaches an allowed prefix
    # through a symlink (for example /alias/a.txt where /alias -> /allowed).
    try:
        real = _real_posix(norm)
        return any(pnorm.startswith("/") and _within(real, _real_posix(pnorm)) for pnorm in pnorms)
    except (OSError, ValueError):
        return False  # unresolvable paths (for example embedded NULs) fail closed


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


def _parse_resolve_dns(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{name} must be true or false")
    return value


def url_host_resolves_public(value: str, resolver=None) -> bool:
    """Opt-in DNS check for ``hosts`` rules: True only if every resolved address is public.

    Resolves the URL host with ``socket.getaddrinfo`` (or ``resolver``) and checks each
    address with ``validate_ip`` from ``toolpin.http_proxy``, which rejects private,
    loopback, link-local, CGNAT, metadata and other non-public IPv4/IPv6 ranges, including
    IPv4-mapped IPv6. Fails closed when the host does not resolve or has no addresses.

    Limits: the lookup adds latency and needs network/DNS access. It is check-then-use: the
    server resolves the name again when it connects, so a DNS rebinding answer can still
    change between this check and that connection.
    """
    try:
        parts = urlsplit(value.strip())
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    # Imported lazily: toolpin.http_proxy imports toolpin.proxy, which imports this module.
    from toolpin.http_proxy import validate_ip

    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError, ValueError):
        return False
    addresses = [info[4][0] for info in infos if info[4]]
    if not addresses:
        return False
    return all(validate_ip(str(addr)) is None for addr in addresses)


def _wild_ok(host: str, pattern: str) -> bool:
    # "*.example.org" must not match "example.org.evil.net" (fnmatch already prevents that)
    # and must not match the bare apex unless listed.
    return not (pattern.startswith("*.") and host == pattern[2:])
