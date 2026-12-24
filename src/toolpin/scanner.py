"""Static MCP client-config scanner and server-entry pinning (Stage 4).

Reads MCP client configuration files (Claude Desktop, Claude Code, Cursor, VS Code,
Windsurf and generic `mcp.json`), lists every configured server, and runs static checks on
each server entry: floating launchers, plaintext secrets, credentials over plain HTTP, shell
wrappers and unsafe command paths, project-scoped configs, and open tool schemas.

Server entries are fingerprinted over command + args + url + the sorted env and header *key
names* (never env/header values), so pins can live in a secret-free lockfile. Findings,
text, JSON and SARIF output never contain secret values: values are redacted or omitted.

Pure standard library. No network access (live probes are a separate, opt-in module).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from toolpin.canonical import sha256_hex
from toolpin.findings import Finding
from toolpin.redact import Redactor

HOST_SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})

MAX_CONFIG_BYTES = 4 * 1024 * 1024
REDACTED = "[REDACTED]"

# Config formats: top-level key -> format name
SERVER_MAP_KEYS = (("mcpServers", "mcpServers"), ("servers", "servers"))

# Known discovery locations. (relative path, scope). "~" paths are user-scoped.
USER_CONFIG_PATHS = (
    "~/.claude.json",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "~/AppData/Roaming/Claude/claude_desktop_config.json",
    "~/.claude/settings.json",
    "~/.cursor/mcp.json",
    "~/.codeium/windsurf/mcp_config.json",
    "~/.vscode/mcp.json",
)
PROJECT_CONFIG_PATHS = (
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".windsurf/mcp_config.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
)
PROJECT_SCOPED_NAMES = frozenset({".mcp.json"})
PROJECT_SCOPED_DIRS = frozenset({".cursor", ".vscode", ".windsurf"})

_SENSITIVE_KEY = re.compile(
    r"(?i)(token|secret|passw|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"auth|credential|cookie|session[_-]?id|bearer|signature|client[_-]?secret)"
)
_PLACEHOLDER = re.compile(
    r"^\s*(\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"\{\{[^}]*\}\}|\$\{env:[^}]*\}|<[^>]*>|\$\{input:[^}]*\})\s*$"
)
_AUTH_HEADER = re.compile(r"(?i)^(authorization|proxy-authorization|cookie|x-api-key|api-key)$")

_SHELLS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)
_SHELL_FLAGS = frozenset({"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-e"})
_FLOAT_TAGS = frozenset({"latest", "next", "canary", "beta", "alpha", "dev", "main", "master"})
_VERSION_PIN = re.compile(r"^v?\d+\.\d+(\.\d+)?([-+][0-9A-Za-z.-]+)?$")
_PY_PIN = re.compile(r"(==|@)\s*v?\d+(\.\d+)*")
_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
_LOOPBACK_NAMES = frozenset({"localhost"})

_REDACTOR = Redactor(secrets=True, pii=False)


def redact_value_text(text: str) -> str:
    """Redact secret-looking substrings (tokens, URL credentials, key=value secrets)."""
    return _REDACTOR.redact_text(text, location="config")[0]


def looks_like_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value))


def is_sensitive_key(name: str) -> bool:
    return bool(_SENSITIVE_KEY.search(name))


def value_has_secret(value: str) -> bool:
    return redact_value_text(value) != value


# ------------------------------------------------------------------ model
@dataclass
class ServerEntry:
    name: str
    config_path: str
    scope: str  # "user" | "project" | "explicit"
    fmt: str  # "mcpServers" | "servers"
    raw: dict[str, Any]

    @property
    def command(self) -> str | None:
        c = self.raw.get("command")
        return c if isinstance(c, str) else None

    @property
    def args(self) -> list[str]:
        a = self.raw.get("args")
        return (
            [x if isinstance(x, str) else json.dumps(x, sort_keys=True) for x in a]
            if isinstance(a, list)
            else []
        )

    @property
    def url(self) -> str | None:
        u = self.raw.get("url")
        return u if isinstance(u, str) else None

    @property
    def env(self) -> dict[str, Any]:
        e = self.raw.get("env")
        return e if isinstance(e, dict) else {}

    @property
    def headers(self) -> dict[str, Any]:
        h = self.raw.get("headers")
        return h if isinstance(h, dict) else {}

    @property
    def transport(self) -> str:
        t = self.raw.get("type")
        if isinstance(t, str) and t:
            return t
        if self.url:
            return "http"
        return "stdio"


@dataclass
class ConfigFile:
    path: str
    scope: str
    fmt: str | None = None
    entries: list[ServerEntry] = field(default_factory=list)
    error: str | None = None  # set when the file could not be parsed (fail closed)
    projects: int = 0  # ~/.claude.json per-project sections scanned
    data: dict[str, Any] | None = field(default=None, repr=False)  # parsed root object
    host_settings: bool = False  # .claude/settings.json or settings.local.json


# ------------------------------------------------------------------ discovery
def classify_scope(path: Path, explicit: bool = False) -> str:
    name = path.name
    parent = path.parent.name
    if parent == ".claude" and name in HOST_SETTINGS_NAMES:
        try:
            if path.expanduser().resolve().parent.parent == Path.home().resolve():
                return "user"
        except OSError:
            pass
        return "project"
    if name in PROJECT_SCOPED_NAMES or parent in PROJECT_SCOPED_DIRS:
        try:
            home = Path.home().resolve()
            rp = path.expanduser().resolve()
            # ~/.cursor/mcp.json and ~/.vscode/mcp.json are user-scoped
            if rp.parent.parent == home and parent in PROJECT_SCOPED_DIRS:
                return "user"
            if rp.parent == home and name in PROJECT_SCOPED_NAMES:
                return "user"
        except OSError:
            pass
        return "project"
    return "explicit" if explicit else "user"


def discover(project_dir: str | Path | None = None, home: str | Path | None = None) -> list[Path]:
    """Known user-scoped config files that exist, plus project-scoped ones under project_dir."""
    h = Path(home).expanduser() if home else Path.home()
    out: list[Path] = []
    for p in USER_CONFIG_PATHS:
        cand = h / p[2:] if p.startswith("~/") else Path(p)
        if cand.is_file():
            out.append(cand)
    base = Path(project_dir) if project_dir else Path.cwd()
    for p in PROJECT_CONFIG_PATHS:
        cand = base / p
        if cand.is_file():
            out.append(cand)
    return out


def configs_in_dir(directory: str | Path) -> list[Path]:
    base = Path(directory)
    names = (
        ".mcp.json",
        "mcp.json",
        "claude_desktop_config.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".windsurf/mcp_config.json",
        ".claude.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
    )
    return [base / n for n in names if (base / n).is_file()]


# ------------------------------------------------------------------ parsing
def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (VS Code JSONC)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        out.append(c)
        i += 1
    s = "".join(out)
    # trailing commas
    res: list[str] = []
    in_str = False
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if in_str:
            res.append(c)
            if c == "\\" and i + 1 < n:
                res.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
        if c == ",":
            j = i + 1
            while j < n and s[j] in " \t\r\n":
                j += 1
            if j < n and s[j] in "}]":
                i += 1
                continue
        res.append(c)
        i += 1
    return "".join(res)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-standard JSON constant {value}")


def parse_config_text(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        pass
    return json.loads(_strip_jsonc(text), parse_constant=_reject_constant)


def _entries_from_map(
    servers: Any, path: str, scope: str, fmt: str, prefix: str = ""
) -> tuple[list[ServerEntry], str | None]:
    if not isinstance(servers, dict):
        return [], f"'{fmt}' must be an object mapping server names to entries"
    out = []
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            return out, f"server entry {prefix + str(name)!r} is not an object"
        out.append(ServerEntry(prefix + str(name), path, scope, fmt, entry))
    return out, None


def load_config(path: str | Path, explicit: bool = True) -> ConfigFile:
    p = Path(path)
    scope = classify_scope(p, explicit)
    cf = ConfigFile(str(path), scope)
    try:
        size = p.stat().st_size
        if size > MAX_CONFIG_BYTES:
            cf.error = f"config file larger than {MAX_CONFIG_BYTES} bytes"
            return cf
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        cf.error = f"cannot read config: {type(exc).__name__}"
        return cf
    try:
        data = parse_config_text(text)
    except (ValueError, RecursionError) as exc:
        msg = getattr(exc, "msg", None) or type(exc).__name__
        line = getattr(exc, "lineno", None)
        cf.error = f"malformed JSON ({msg}" + (f", line {line}" if line else "") + ")"
        return cf
    if not isinstance(data, dict):
        cf.error = "config root must be a JSON object"
        return cf
    cf.data = data
    cf.host_settings = p.name in HOST_SETTINGS_NAMES and p.parent.name == ".claude"
    found = False
    for key, fmt in SERVER_MAP_KEYS:
        if key in data:
            found = True
            cf.fmt = cf.fmt or fmt
            entries, err = _entries_from_map(data[key], str(path), scope, fmt)
            cf.entries.extend(entries)
            if err:
                cf.error = err
                return cf
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and "mcpServers" in pdata:
                found = True
                cf.projects += 1
                cf.fmt = cf.fmt or "mcpServers"
                label = redact_value_text(str(proj))
                entries, err = _entries_from_map(
                    pdata["mcpServers"], str(path), "project", "mcpServers", f"{label}::"
                )
                for e in entries:
                    e.scope = "project"
                cf.entries.extend(entries)
                if err:
                    cf.error = err
                    return cf
    if not found:
        cf.fmt = "claude-settings" if cf.host_settings else None
    return cf


# ------------------------------------------------------------------ fingerprint
def _sanitize_url_for_pin(url: str | None) -> str | None:
    if url is None:
        return None
    try:
        p = urlsplit(url)
    except ValueError:
        return REDACTED
    host = p.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{p.port}" if p.port else "") if _port_ok(p) else host
    userinfo = "<userinfo>@" if (p.username is not None or p.password is not None) else ""
    query = "?<query>" if p.query else ""
    return redact_value_text(f"{p.scheme}://{userinfo}{netloc}{p.path}{query}")


def _port_ok(p: Any) -> bool:
    try:
        return p.port is not None
    except ValueError:
        return False


def entry_material(entry: ServerEntry) -> dict[str, Any]:
    """Canonical fingerprint input: command, args, url, env key names, header key names.

    Env and header *values* are never part of the fingerprint input that is stored, and the
    fingerprint itself is a hash, so lockfiles stay secret-free. Args and URL are included in
    the hash (a changed argument is a changed launch), but only redacted copies are stored.
    """
    return {
        "command": entry.command,
        "args": entry.args,
        "url": entry.url,
        "env_keys": sorted(str(k) for k in entry.env),
        "header_keys": sorted(str(k) for k in entry.headers),
    }


def entry_fingerprint(entry: ServerEntry) -> str:
    return "sha256:" + sha256_hex(entry_material(entry))


def pin_record(entry: ServerEntry) -> dict[str, Any]:
    return {
        "fingerprint": entry_fingerprint(entry),
        "transport": entry.transport,
        "command": redact_value_text(entry.command) if entry.command is not None else None,
        "args": [redact_value_text(a) for a in entry.args],
        "url": _sanitize_url_for_pin(entry.url),
        "env_keys": sorted(str(k) for k in entry.env),
        "header_keys": sorted(str(k) for k in entry.headers),
    }


def config_key(path: str) -> str:
    """Stable key for a config file inside the lockfile: the path as given, with '~' kept."""
    return str(path)


def build_client_config_pins(configs: list[ConfigFile]) -> dict[str, Any]:
    files = {}
    for cf in configs:
        if cf.error:
            continue
        files[config_key(cf.path)] = {
            "servers": dict(sorted((e.name, pin_record(e)) for e in cf.entries))
        }
    return {"files": dict(sorted(files.items()))}


def compare_client_config_pins(lock: dict, configs: list[ConfigFile]) -> list[Finding]:
    pinned_files = ((lock.get("client_config") or {}).get("files")) or {}
    out: list[Finding] = []
    for cf in configs:
        key = config_key(cf.path)
        if cf.error:
            continue
        if key not in pinned_files:
            out.append(
                Finding(
                    "pin.config_not_pinned",
                    "medium",
                    f"config {key} has no pinned server entries in the lockfile",
                    location=key,
                )
            )
            continue
        pinned = (pinned_files[key] or {}).get("servers") or {}
        live = {e.name: e for e in cf.entries}
        for name in sorted(live):
            e = live[name]
            if name not in pinned:
                out.append(
                    Finding(
                        "pin.server_entry_added",
                        "high",
                        f"server entry '{_safe(name)}' in {key} is not pinned",
                        location=key,
                        tool=name,
                    )
                )
            elif (pinned[name] or {}).get("fingerprint") != entry_fingerprint(e):
                out.append(
                    Finding(
                        "pin.server_entry_changed",
                        "high",
                        f"server entry '{_safe(name)}' in {key} changed since it was pinned "
                        "(command, args, url, env keys or header keys differ)",
                        location=key,
                        tool=name,
                    )
                )
        for name in sorted(set(pinned) - set(live)):
            out.append(
                Finding(
                    "pin.server_entry_removed",
                    "low",
                    f"pinned server entry '{_safe(name)}' in {key} is gone",
                    location=key,
                    tool=name,
                )
            )
    return out


def _safe(text: str) -> str:
    return redact_value_text(text)[:120]


# ------------------------------------------------------------------ checks
def _basename(cmd: str) -> str:
    b = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if b.endswith(ext):
            b = b[: -len(ext)]
    return b


def _npm_spec_pinned(spec: str) -> bool:
    if spec.startswith("@"):
        at = spec.find("@", 1)
        if at < 0:
            return False
        ver = spec[at + 1 :]
    else:
        if "@" not in spec:
            return False
        ver = spec.split("@", 1)[1]
    if ver.lower() in _FLOAT_TAGS:
        return False
    return bool(_VERSION_PIN.match(ver))


def _positional(args: list[str], takes_value: frozenset[str] = frozenset()) -> list[str]:
    out = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in takes_value:
            skip = True
            continue
        if a.startswith("-"):
            continue
        out.append(a)
    return out


def check_launcher(entry: ServerEntry) -> list[tuple[str, str, str]]:
    """Return (rule, severity, message) for floating launchers."""
    cmd = entry.command
    if not cmd:
        return []
    base = _basename(cmd)
    args = entry.args
    res: list[tuple[str, str, str]] = []
    runner = base
    rest = args
    if base in ("pnpm", "bun", "yarn") and args and args[0] in ("dlx", "x"):
        runner = "npx"
        rest = args[1:]
    if runner in ("npx", "bunx"):
        pos = _positional(rest, frozenset({"-p", "--package", "-c", "--call"}))
        specs = [a.split("=", 1)[1] for a in rest if a.startswith("--package=")]
        if "-p" in rest or "--package" in rest:
            for flag in ("-p", "--package"):
                if flag in rest:
                    i = rest.index(flag)
                    if i + 1 < len(rest):
                        specs.append(rest[i + 1])
        elif pos:
            specs.append(pos[0])
        for spec in specs:
            if spec.startswith((".", "/", "file:")) or "://" in spec or spec.endswith((".tgz",)):
                continue
            if not _npm_spec_pinned(spec):
                res.append(
                    (
                        "config.floating_launcher",
                        "medium",
                        f"{base} runs npm package '{_safe(spec)}' without an exact pinned "
                        "version (use pkg@x.y.z); a new release would run unreviewed",
                    )
                )
    elif runner in ("uvx", "pipx"):
        pos = _positional(rest, frozenset({"--from", "--with", "--python", "-p", "--spec"}))
        src = None
        if "--from" in rest:
            i = rest.index("--from")
            if i + 1 < len(rest):
                src = rest[i + 1]
        elif pos:
            src = pos[0]
        if base == "pipx" and pos and pos[0] == "run":
            src = pos[1] if len(pos) > 1 else None
        if src and not src.startswith((".", "/")) and not _PY_PIN.search(src):
            res.append(
                (
                    "config.floating_launcher",
                    "medium",
                    f"{base} runs Python package '{_safe(src)}' without a pinned version "
                    "(use pkg==x.y.z)",
                )
            )
    elif runner in ("docker", "podman", "nerdctl"):
        if "run" in rest or "create" in rest:
            i = rest.index("run") if "run" in rest else rest.index("create")
            tail = rest[i + 1 :]
            takes = frozenset(
                {
                    "-e",
                    "--env",
                    "-v",
                    "--volume",
                    "-p",
                    "--publish",
                    "--name",
                    "-w",
                    "--workdir",
                    "--network",
                    "--net",
                    "-u",
                    "--user",
                    "--entrypoint",
                    "--mount",
                    "--env-file",
                    "--platform",
                    "-l",
                    "--label",
                }
            )
            pos = _positional(tail, takes)
            if pos:
                image = pos[0]
                if not _DIGEST.search(image):
                    tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else "latest"
                    res.append(
                        (
                            "config.floating_launcher",
                            "medium",
                            f"{base} runs image '{_safe(image)}' (tag '{_safe(tag)}') without "
                            "an @sha256: digest pin",
                        )
                    )
    return res


def _host_is_loopback(host: str) -> bool:
    h = host.strip("[]").lower().rstrip(".")
    if h in _LOOPBACK_NAMES or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def check_entry(entry: ServerEntry) -> list[Finding]:
    out: list[Finding] = []
    loc = entry.config_path
    name = _safe(entry.name)

    def add(rule: str, sev: str, msg: str, evidence: str = "") -> None:
        out.append(
            Finding(
                rule,
                sev,
                f"server '{name}': {msg}",
                location=loc,
                tool=entry.name,
                evidence=evidence,
            )
        )

    raw = entry.raw
    if "command" in raw and not isinstance(raw["command"], str):
        add("config.invalid_entry", "medium", "'command' is not a string")
    if "args" in raw and not isinstance(raw["args"], list):
        add("config.invalid_entry", "medium", "'args' is not a list")
    if entry.command is None and entry.url is None:
        add("config.invalid_entry", "medium", "entry has neither 'command' nor 'url'")

    for rule, sev, msg in check_launcher(entry):
        add(rule, sev, msg)

    # plaintext secrets in env / headers
    for where, mapping in (("env", entry.env), ("headers", entry.headers)):
        for k, v in mapping.items():
            if not isinstance(v, str) or not v.strip():
                continue
            if looks_like_placeholder(v):
                continue
            sensitive = is_sensitive_key(str(k)) or (
                where == "headers" and bool(_AUTH_HEADER.match(str(k)))
            )
            detected = value_has_secret(v)
            if (sensitive and len(v.strip()) >= 4) or detected:
                why = "secret-looking value" if detected else "sensitive key name"
                add(
                    "config.plaintext_secret",
                    "high",
                    f"{where} '{_safe(str(k))}' holds a plaintext value ({why}); "
                    "reference an environment variable or secret store instead",
                    evidence=f"{where}.{_safe(str(k))}",
                )

    # credentials over plain http to non-loopback hosts
    if entry.url:
        try:
            p = urlsplit(entry.url)
            scheme = p.scheme.lower()
            host = p.hostname or ""
        except ValueError:
            p, scheme, host = None, "", ""
            add("config.invalid_entry", "medium", "'url' is not a valid URL")
        if p is not None and scheme == "http" and host and not _host_is_loopback(host):
            creds = p.username is not None or p.password is not None
            auth_headers = [
                str(k)
                for k, v in entry.headers.items()
                if isinstance(v, str)
                and v.strip()
                and not looks_like_placeholder(v)
                and (_AUTH_HEADER.match(str(k)) or is_sensitive_key(str(k)))
            ]
            if creds or auth_headers:
                what = (
                    "URL userinfo"
                    if creds
                    else "header(s) " + ", ".join(f"'{_safe(h)}'" for h in sorted(auth_headers))
                )
                add(
                    "config.cleartext_credentials",
                    "high",
                    f"credentials ({what}) are sent over plain http:// to non-loopback host "
                    f"'{_safe(host)}'",
                )
        if p is not None and (p.username is not None or p.password is not None):
            add(
                "config.plaintext_secret",
                "high",
                "URL contains userinfo credentials",
                evidence="url.userinfo",
            )

    # args that carry secrets inline
    for i, a in enumerate(entry.args):
        if value_has_secret(a) and not looks_like_placeholder(a):
            add(
                "config.plaintext_secret",
                "high",
                f"argument #{i} contains a secret-looking value",
                evidence=f"args[{i}]",
            )
        if (
            i > 0
            and is_sensitive_key(entry.args[i - 1])
            and entry.args[i - 1].startswith("-")
            and len(a) >= 8
            and not looks_like_placeholder(a)
        ):
            add(
                "config.plaintext_secret",
                "high",
                f"argument #{i} after '{_safe(entry.args[i - 1])}' looks like an inline secret",
                evidence=f"args[{i}]",
            )

    # shell wrappers
    cmd = entry.command
    if cmd:
        base = _basename(cmd)
        if base in _SHELLS:
            flags = {a.lower() for a in entry.args}
            if flags & _SHELL_FLAGS or base in ("sh", "bash", "zsh", "dash"):
                add(
                    "config.shell_wrapper",
                    "medium",
                    f"launched through shell '{_safe(base)}'; the command line is interpreted "
                    "by a shell, review it for injection and hidden downloads",
                )
        # relative or world-writable command paths
        if ("/" in cmd or "\\" in cmd) and not os.path.isabs(cmd) and not cmd.startswith("~"):
            add(
                "config.unsafe_command_path",
                "medium",
                f"command '{_safe(cmd)}' is a relative path (depends on the working directory)",
            )
        else:
            try:
                cp = Path(cmd).expanduser()
                if cp.is_file():
                    mode = cp.stat().st_mode
                    if mode & stat.S_IWOTH:
                        add(
                            "config.unsafe_command_path",
                            "high",
                            f"command '{_safe(cmd)}' is world-writable",
                        )
                    parent = cp.parent
                    if (
                        parent.is_dir()
                        and parent.stat().st_mode & stat.S_IWOTH
                        and not (parent.stat().st_mode & stat.S_ISVTX)
                    ):
                        add(
                            "config.unsafe_command_path",
                            "medium",
                            f"directory of command '{_safe(cmd)}' is world-writable",
                        )
            except OSError:
                pass
        for a in entry.args:
            if base in _SHELLS and ("curl " in a or "wget " in a) and ("|" in a):
                add(
                    "config.shell_wrapper",
                    "high",
                    "shell command downloads and pipes a script (curl|sh / wget|sh pattern)",
                )
                break
    return out


def schema_hygiene(tools: list[dict], location: str = "tools") -> list[Finding]:
    """Low-severity helper: object input schemas without additionalProperties: false."""
    out = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        sch = t.get("inputSchema")
        if not isinstance(sch, dict):
            continue
        if sch.get("type", "object") != "object":
            continue
        if sch.get("additionalProperties") is False:
            continue
        name = str(t.get("name", ""))
        out.append(
            Finding(
                "config.schema_open",
                "low",
                f"tool '{_safe(name)}' inputSchema does not set additionalProperties: false; "
                "undeclared arguments are accepted",
                location=location,
                tool=name,
            )
        )
    return out


def scan_configs(
    configs: list[ConfigFile], *, schema_tools: list[dict] | None = None
) -> list[Finding]:
    out: list[Finding] = []
    project_noted: set[str] = set()
    for cf in configs:
        if cf.error:
            out.append(
                Finding(
                    "config.invalid_json",
                    "high",
                    f"config {cf.path} rejected (fail closed): {cf.error}",
                    location=cf.path,
                )
            )
        if (cf.scope == "project" or cf.projects) and cf.path not in project_noted:
            project_noted.add(cf.path)
            out.append(
                Finding(
                    "config.project_scoped",
                    "low",
                    f"{cf.path} is a project/workspace-scoped MCP config: it can arrive with a "
                    "repository; review every server entry before trusting the workspace",
                    location=cf.path,
                )
            )
        if cf.host_settings and not cf.error:
            from toolpin.host_permissions import check_host_permissions

            out.extend(check_host_permissions(cf.path, cf.data))
        for e in cf.entries:
            out.extend(check_entry(e))
            if e.scope == "project" and cf.scope != "project" and cf.path not in project_noted:
                project_noted.add(cf.path)
                out.append(
                    Finding(
                        "config.project_scoped",
                        "low",
                        f"{cf.path} defines project-scoped MCP servers; review them before "
                        "trusting the workspace",
                        location=cf.path,
                    )
                )
    if schema_tools is not None:
        out.extend(schema_hygiene(schema_tools))
    return out


def entries_summary(configs: list[ConfigFile]) -> list[dict[str, Any]]:
    """Secret-free listing of entries for JSON output."""
    rows = []
    for cf in configs:
        for e in cf.entries:
            rec = pin_record(e)
            rows.append({"config": cf.path, "scope": e.scope, "name": _safe(e.name), **rec})
    return rows
