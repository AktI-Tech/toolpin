"""Permission checks for agent host settings files (Claude Code settings).

Claude Code stores tool permission rules in the "permissions" object of
.claude/settings.json (shared, often committed) and .claude/settings.local.json (personal),
and in ~/.claude/settings.json for the user. Rules look like "Bash(npm run test:*)",
"Read(./.env.*)" or "mcp__server__tool". A few shapes give an agent far more freedom than
the author probably meant:

* config.host_allow_wildcard_mcp: "mcp__*", "mcp__server__*" or "*" allows every MCP tool,
  including tools a server adds later.
* config.host_allow_shell_wildcard: "Bash", "Bash(*)" or "Bash(:*)" allows any shell command.
* config.host_allow_risky_shell: shell rules that allow network transfer or interpreter
  commands (curl, wget, nc, ssh, python, node, sh -c, ...), which can download, exfiltrate
  or run arbitrary code.
* config.host_missing_env_deny: no "deny" rule keeps the agent away from .env files, which
  commonly hold secrets.
* config.host_permissions_invalid: "permissions" or one of its lists has the wrong type.

Only rule strings are reported, redacted and truncated. Other settings values are never
included in findings. Pure standard library, no network access.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

from toolpin.findings import Finding
from toolpin.scanner import _safe

HOST_SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})
MAX_RULES = 1000

# Commands whose shell rules allow network transfer, remote access or arbitrary code.
_NETWORK_COMMANDS = frozenset(
    {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "telnet", "ftp"}
)
_EXEC_COMMANDS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "eval",
        "exec",
        "source",
        "python",
        "python2",
        "python3",
        "node",
        "nodejs",
        "deno",
        "bun",
        "perl",
        "ruby",
        "php",
        "pwsh",
        "powershell",
        "cmd",
        "osascript",
    }
)
_RULE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\((.*)\))?\s*$", re.DOTALL)
_ENV_PROBE = ".env"


def is_host_settings_path(path: str | Path) -> bool:
    """True for .claude/settings.json and .claude/settings.local.json (any parent)."""
    p = Path(path)
    return p.name in HOST_SETTINGS_NAMES and p.parent.name == ".claude"


def _rule_parts(rule: str) -> tuple[str, str | None]:
    m = _RULE.match(rule)
    if not m:
        return rule.strip(), None
    return m.group(1), m.group(2)


def _wildcard_only(spec: str | None) -> bool:
    if spec is None:
        return True
    return spec.strip().strip(":*").strip() == ""


def _command_of(spec: str) -> str:
    head = spec.strip().split(":", 1)[0].strip()
    head = head.split(None, 1)[0] if head.split(None, 1) else ""
    head = head.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd"):
        if head.endswith(ext):
            head = head[: -len(ext)]
    return head.rstrip("*")


def _deny_covers_env(rules: list[str]) -> bool:
    """True when a Read deny rule keeps the agent away from .env files in the project.

    Leading "./", "/" and "~/" are ignored. A rule counts when its pattern matches a
    project .env file (".env", "./.env.local") or when its last path segment names .env
    files ("**/.env*", "~/.env"). A bare "*" or "**" counts only when it covers the whole
    project ("**", "./**"), not a subdirectory ("secrets/**").
    """
    probes = (".env", ".env.local", ".env.production", "config/.env")
    for rule in rules:
        tool, spec = _rule_parts(rule)
        if tool != "Read" or spec is None:
            continue
        pattern = spec.strip().replace(chr(92), "/")
        while pattern.startswith(("./", "/", "~/")):
            pattern = pattern.split("/", 1)[1]
        if not pattern:
            continue
        if any(fnmatch.fnmatchcase(probe, pattern) for probe in probes):
            return True
        tail = pattern.rsplit("/", 1)[-1]
        if ".env" in tail and any(fnmatch.fnmatchcase(probe, tail) for probe in (".env", ".env.x")):
            return True
        if pattern in ("*", "**", "**/*"):
            return True
    return False


def check_host_permissions(path: str, data: Any) -> list[Finding]:
    """Findings for the permissions block of a parsed Claude Code settings file."""
    out: list[Finding] = []
    if not isinstance(data, dict):
        return out

    def add(rule: str, sev: str, msg: str, evidence: str = "") -> None:
        out.append(Finding(rule, sev, msg, location=path, evidence=evidence))

    perms = data.get("permissions")
    if perms is None:
        add(
            "config.host_missing_env_deny",
            "low",
            "settings define no permissions.deny rule that keeps the agent away from .env "
            "files (for example Read(./.env.*))",
        )
        return out
    if not isinstance(perms, dict):
        add("config.host_permissions_invalid", "medium", "'permissions' is not an object")
        return out

    lists: dict[str, list[str]] = {}
    for key in ("allow", "deny", "ask"):
        value = perms.get(key)
        if value is None:
            lists[key] = []
            continue
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            add(
                "config.host_permissions_invalid",
                "medium",
                "'permissions." + key + "' is not a list of rule strings",
            )
            lists[key] = [v for v in value if isinstance(v, str)] if isinstance(value, list) else []
            continue
        lists[key] = value[:MAX_RULES]

    for rule in lists["allow"]:
        shown = _safe(rule)
        tool, spec = _rule_parts(rule)
        if _mcp_wildcard(rule):
            add(
                "config.host_allow_wildcard_mcp",
                "high" if _mcp_all(rule) else "medium",
                "permissions.allow grants MCP tools by wildcard ('" + shown + "')",
                shown,
            )
            continue
        if tool == "Bash" and _wildcard_only(spec):
            add(
                "config.host_allow_shell_wildcard",
                "high",
                "permissions.allow grants every shell command ('" + shown + "')",
                shown,
            )
            continue
        if tool == "Bash" and spec is not None:
            cmd = _command_of(spec)
            if cmd in _NETWORK_COMMANDS or cmd in _EXEC_COMMANDS:
                kind = "network transfer" if cmd in _NETWORK_COMMANDS else "code execution"
                add(
                    "config.host_allow_risky_shell",
                    "medium",
                    "permissions.allow pre-approves a shell command that allows "
                    + kind
                    + " ('"
                    + shown
                    + "')",
                    shown,
                )

    if not _deny_covers_env(lists["deny"]):
        add(
            "config.host_missing_env_deny",
            "low",
            "permissions.deny has no rule that keeps the agent away from .env files "
            "(for example Read(./.env.*))",
        )
    return out


def _mcp_wildcard(rule: str) -> bool:
    s = rule.strip()
    if s == "*":
        return True
    if not s.lower().startswith("mcp__"):
        return False
    return "*" in s


def _mcp_all(rule: str) -> bool:
    s = rule.strip().lower()
    return s in ("*", "mcp__*", "mcp__**")
