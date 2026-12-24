"""Server package provenance extraction and drift detection for toolpin.lock (Stage 3).

Records best-effort, secret-free metadata about where an MCP server came from:
ecosystem (pypi, npm, local, http, unknown), runner, package name and version,
resolved local executable/script SHA-256, sanitized upstream URL, and optional
source repository / attestation references.

Never fails lock generation when provenance is unavailable, and never records environment
variables, tokens, passwords, URL userinfo, or query strings.
"""

from __future__ import annotations

import hashlib
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from toolpin.findings import Finding

MAX_HASH_BYTES = 256 * 1024 * 1024  # 256 MiB cap when hashing local binaries/scripts

COMPARED_FIELDS = (
    "ecosystem",
    "runner",
    "package",
    "version",
    "executable_sha256",
    "script_sha256",
    "upstream_url",
)

_PY_RUNNERS = {"python", "python3", "pypy", "pypy3"}
_JS_RUNNERS = {"node", "nodejs", "deno", "bun"}
_NPM_DLX_RUNNERS = {"npx", "bunx"}


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_url(url: str | None) -> str | None:
    """Strip userinfo, query string and fragment from a URL so secrets are never stored."""
    if not url:
        return None
    try:
        parts = urlsplit(url.strip())
        if not parts.scheme or not parts.hostname:
            return None
        host = parts.hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        netloc = f"{host}:{parts.port}" if parts.port is not None else host
        path = parts.path or "/"
        return urlunsplit((parts.scheme.lower(), netloc, path, "", ""))
    except ValueError:
        # urlsplit (or .hostname/.port) rejects malformed bracketed hosts, invalid IPv6
        # literals and out-of-range or non-numeric ports. Fail closed like any other URL
        # that cannot be parsed: record nothing rather than crash or keep the raw value.
        return None


def _sha256_file(path: Path) -> str | None:
    try:
        if not path.is_file():
            return None
        if path.stat().st_size > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _resolve_executable(cmd0: str) -> tuple[str | None, str | None]:
    """Resolve an executable name/path and return (resolved_path, sha256_hex)."""
    if not cmd0:
        return None, None
    p = Path(cmd0)
    if p.is_file():
        resolved = p.resolve()
        return str(resolved), _sha256_file(resolved)
    found = shutil.which(cmd0)
    if found:
        resolved = Path(found).resolve()
        return str(resolved), _sha256_file(resolved)
    return None, None


def _parse_pypi_spec(spec: str) -> tuple[str | None, str | None]:
    """Parse a PyPI package specifier like pkg==1.2.3, pkg@1.2.3, pkg[extra]==1.2."""
    s = spec.strip()
    if not s or s.startswith("-"):
        return None, None
    version: str | None = None
    name_part = s
    for sep in ("==", "@"):
        if sep in s:
            name_part, version = s.split(sep, 1)
            version = version.strip() or None
            break
    if "[" in name_part:
        name_part = name_part.split("[", 1)[0]
    for op in (">=", "<=", "~=", "!=", ">", "<"):
        if op in name_part:
            name_part = name_part.split(op, 1)[0]
    name = name_part.strip() or None
    return name, version


def _parse_npm_spec(spec: str) -> tuple[str | None, str | None]:
    """Parse an npm package specifier like pkg@1.2.3 or @scope/pkg@1.2.3."""
    s = spec.strip()
    if not s or s.startswith("-"):
        return None, None
    if s.startswith("@"):
        slash = s.find("/")
        if slash == -1:
            return s, None
        rest = s[slash + 1 :]
        if "@" in rest:
            pkg_tail, ver = rest.split("@", 1)
            return f"{s[: slash + 1]}{pkg_tail}", ver.strip() or None
        return s, None
    if "@" in s:
        name, ver = s.split("@", 1)
        return name.strip() or None, ver.strip() or None
    return s, None


def _first_positional(args: list[str], *, value_flags: set[str]) -> str | None:
    """Return the first non-flag argument, skipping known flag values safely."""
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if tok.startswith("-"):
            if "=" not in tok and tok in value_flags:
                i += 2
            else:
                i += 1
            continue
        return tok
    return None


def extract_provenance(
    command: list[str] | None = None,
    *,
    upstream_url: str | None = None,
    source_repository: str | None = None,
    attestation: str | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Extract secret-free provenance metadata from a server command or HTTP upstream URL."""
    ts = captured_at or _now_iso()
    att = attestation.strip() if isinstance(attestation, str) and attestation.strip() else None
    prov: dict[str, Any] = {
        "ecosystem": "unknown",
        "runner": None,
        "package": None,
        "version": None,
        "executable": None,
        "executable_sha256": None,
        "script": None,
        "script_sha256": None,
        "upstream_url": None,
        "source_repository": sanitize_url(source_repository),
        "attestation": att,
        "captured_at": ts,
    }

    if upstream_url:
        prov["ecosystem"] = "http"
        prov["upstream_url"] = sanitize_url(upstream_url)
        return prov

    if not command:
        return prov

    cmd0 = command[0]
    base = Path(cmd0).name.lower()
    args = command[1:]
    exe_path, exe_sha = _resolve_executable(cmd0)
    prov["executable"] = exe_path
    prov["executable_sha256"] = exe_sha

    if base == "uvx":
        prov["ecosystem"] = "pypi"
        prov["runner"] = "uvx"
        spec = _first_positional(
            args,
            value_flags={"--from", "--with", "--python", "-p", "--index-url", "--extra-index-url"},
        )
        for idx, tok in enumerate(args):
            if tok == "--from" and idx + 1 < len(args):
                spec = args[idx + 1]
                break
            if tok.startswith("--from="):
                spec = tok.split("=", 1)[1]
                break
        if spec:
            prov["package"], prov["version"] = _parse_pypi_spec(spec)
        return prov

    if base == "uv" and len(args) >= 2 and args[0] == "tool" and args[1] == "run":
        prov["ecosystem"] = "pypi"
        prov["runner"] = "uv"
        rest = args[2:]
        spec = _first_positional(
            rest, value_flags={"--from", "--with", "--python", "-p", "--index-url"}
        )
        for idx, tok in enumerate(rest):
            if tok == "--from" and idx + 1 < len(rest):
                spec = rest[idx + 1]
                break
            if tok.startswith("--from="):
                spec = tok.split("=", 1)[1]
                break
        if spec:
            prov["package"], prov["version"] = _parse_pypi_spec(spec)
        return prov

    if base == "pipx" and args and args[0] == "run":
        prov["ecosystem"] = "pypi"
        prov["runner"] = "pipx"
        rest = args[1:]
        spec = _first_positional(rest, value_flags={"--spec", "--python", "--index-url"})
        for idx, tok in enumerate(rest):
            if tok == "--spec" and idx + 1 < len(rest):
                spec = rest[idx + 1]
                break
            if tok.startswith("--spec="):
                spec = tok.split("=", 1)[1]
                break
        if spec:
            prov["package"], prov["version"] = _parse_pypi_spec(spec)
        return prov

    if base in _NPM_DLX_RUNNERS:
        prov["ecosystem"] = "npm"
        prov["runner"] = base
        spec = _first_positional(
            args, value_flags={"-p", "--package", "-c", "--call", "--registry"}
        )
        for idx, tok in enumerate(args):
            if tok in ("-p", "--package") and idx + 1 < len(args):
                spec = args[idx + 1]
                break
            if tok.startswith("--package="):
                spec = tok.split("=", 1)[1]
                break
        if spec:
            prov["package"], prov["version"] = _parse_npm_spec(spec)
        return prov

    if base == "npm" and args and args[0] in ("exec", "x"):
        prov["ecosystem"] = "npm"
        prov["runner"] = "npm"
        spec = _first_positional(args[1:], value_flags={"-p", "--package", "--registry"})
        if spec:
            prov["package"], prov["version"] = _parse_npm_spec(spec)
        return prov

    if base == "pnpm" and args and args[0] == "dlx":
        prov["ecosystem"] = "npm"
        prov["runner"] = "pnpm"
        spec = _first_positional(args[1:], value_flags={"--package"})
        if spec:
            prov["package"], prov["version"] = _parse_npm_spec(spec)
        return prov

    prov["ecosystem"] = "local"
    base_no_ver = base
    if base.startswith("python3.") or base.startswith("python2."):
        base_no_ver = "python3"
    if base_no_ver in _PY_RUNNERS:
        prov["runner"] = base
        for idx, tok in enumerate(args):
            if tok == "-m" and idx + 1 < len(args):
                prov["package"] = args[idx + 1]
                return prov
            if tok == "--":
                break
            if not tok.startswith("-"):
                sp = Path(tok)
                if sp.is_file():
                    resolved = sp.resolve()
                    prov["script"] = str(resolved)
                    prov["script_sha256"] = _sha256_file(resolved)
                else:
                    prov["script"] = tok
                return prov
        return prov

    if base_no_ver in _JS_RUNNERS:
        prov["runner"] = base
        first = _first_positional(args, value_flags={"-r", "--require", "--import", "--loader"})
        if first:
            sp = Path(first)
            if sp.is_file():
                resolved = sp.resolve()
                prov["script"] = str(resolved)
                prov["script_sha256"] = _sha256_file(resolved)
            else:
                prov["script"] = first
        return prov

    return prov


def compare_provenance(
    lock: dict[str, Any],
    live: dict[str, Any] | None,
    *,
    require_provenance: bool = False,
) -> list[Finding]:
    """Compare pinned lockfile provenance against live provenance and return findings."""
    pinned = lock.get("provenance")
    if not isinstance(pinned, dict):
        if require_provenance:
            return [
                Finding(
                    "pin.provenance_missing",
                    "high",
                    "lockfile has no provenance section (re-lock with 'toolpin lock' or omit "
                    "--require-provenance)",
                    location="lock",
                )
            ]
        return []

    if not isinstance(live, dict):
        return []

    diffs: list[str] = []
    for key in COMPARED_FIELDS:
        want = pinned.get(key)
        got = live.get(key)
        if want is None:
            continue
        if want != got:
            diffs.append(f"{key}: pinned={want!r}, live={got!r}")

    for opt in ("source_repository", "attestation"):
        want = pinned.get(opt)
        got = live.get(opt)
        if want is not None and got is not None and want != got:
            diffs.append(f"{opt}: pinned={want!r}, live={got!r}")

    if diffs:
        return [
            Finding(
                "pin.provenance_changed",
                "high",
                "server package provenance changed since pinning: " + "; ".join(diffs),
                location="lock",
            )
        ]
    return []
