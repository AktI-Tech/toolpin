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
import json
import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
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
# Compared only when both the lockfile and the live provenance have a hash, so a cache
# that is missing at verification time stays "unverified" instead of reporting drift.
OPTIONAL_HASH_FIELDS = ("package_sha256",)
_CANDIDATES_KEY = "_package_sha256_candidates"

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


def _add_package_hash(prov: dict[str, Any]) -> dict[str, Any]:
    result = package_content_hash(
        prov.get("ecosystem") or "unknown",
        prov.get("runner"),
        prov.get("package"),
        prov.get("version"),
    )
    if result is not None:
        prov["package_sha256"], prov["package_hash_status"] = result[:2]
        if len(result) > 2 and result[2]:
            # In-memory only (never written to the lockfile): lets compare_provenance tell
            # whether a pinned hash is still among several cached builds.
            prov[_CANDIDATES_KEY] = list(result[2])
    return prov


def strip_internal_provenance(prov: dict[str, Any] | None) -> dict[str, Any] | None:
    """Drop in-memory helper keys before provenance is written to a lockfile."""
    if isinstance(prov, dict):
        prov.pop(_CANDIDATES_KEY, None)
    return prov


def extract_provenance(
    command: list[str] | None = None,
    *,
    upstream_url: str | None = None,
    source_repository: str | None = None,
    attestation: str | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Extract secret-free provenance metadata from a server command or HTTP upstream URL."""
    return _add_package_hash(
        _extract_provenance(
            command,
            upstream_url=upstream_url,
            source_repository=source_repository,
            attestation=attestation,
            captured_at=captured_at,
        )
    )


def _extract_provenance(
    command: list[str] | None = None,
    *,
    upstream_url: str | None = None,
    source_repository: str | None = None,
    attestation: str | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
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

    want = pinned.get("package_sha256")
    if want is not None:
        got = live.get("package_sha256")
        candidates = live.get(_CANDIDATES_KEY)
        if got is not None and got != want:
            diffs.append(f"package_sha256: pinned={want!r}, live={got!r}")
        elif got is None and isinstance(candidates, list) and candidates and want not in candidates:
            # Several cached builds (for example per Python version) and none matches.
            diffs.append(
                f"package_sha256: pinned={want!r}, live cached copies={sorted(candidates)!r}"
            )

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


# ---------------------------------------------------------------------------
# Package-content hashes for pinned npx/npm/uvx launchers (issue #21, item 3).
#
# Offline only: looks in the local npx cache (<npm cache>/_npx) or the local uv cache
# (environments-v2) and hashes the installed files. Nothing is downloaded or executed.
# ---------------------------------------------------------------------------

PACKAGE_HASH_STATUSES = ("hashed", "unpinned", "absent", "ambiguous", "unsupported")
_EXACT_NPM_VERSION = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_EXACT_PY_VERSION = re.compile(
    r"^v?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[a-z0-9.]+)?$",
    re.IGNORECASE,
)
_MAX_TREE_ENTRIES = 200_000


def _npm_cache_dir() -> Path:
    env = os.environ.get("npm_config_cache")
    return Path(env).expanduser() if env else Path.home() / ".npm"


def _uv_cache_dir() -> Path:
    env = os.environ.get("UV_CACHE_DIR")
    return Path(env).expanduser() if env else Path.home() / ".cache" / "uv"


def _norm_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _hash_file_entry(h: hashlib._Hash, p: Path, rel: str) -> bool:
    digest = _sha256_file(p)
    if digest is None:
        return False
    try:
        mode = "x" if p.stat().st_mode & 0o111 else "-"
    except OSError:
        return False
    h.update(f"F\0{rel}\0{mode}\0{digest}\0".encode("utf-8", "surrogateescape"))
    return True


def hash_installed_tree(root: Path) -> str | None:
    """Deterministic SHA-256 over an installed package directory.

    Hashes relative POSIX paths, entry kinds, symlink targets, executable bits and file
    contents, in sorted path order. ``__pycache__`` directories and ``*.pyc`` files are
    skipped because interpreters create them on first run. Returns None when the tree
    cannot be read or exceeds the size/entry caps.
    """
    root = Path(root)
    if not root.is_dir():
        return None
    h = hashlib.sha256()
    total = 0
    count = 0
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            base = Path(dirpath)
            for name in sorted([*dirnames, *filenames]):
                p = base / name
                rel = p.relative_to(root).as_posix()
                count += 1
                if count > _MAX_TREE_ENTRIES:
                    return None
                if p.is_symlink():
                    target = os.readlink(p)
                    h.update(f"L\0{rel}\0{target}\0".encode("utf-8", "surrogateescape"))
                elif name in dirnames:
                    h.update(f"D\0{rel}\0".encode("utf-8", "surrogateescape"))
                elif p.is_file():
                    if name.endswith(".pyc"):
                        continue
                    total += p.stat().st_size
                    if total > MAX_HASH_BYTES:
                        return None
                    if not _hash_file_entry(h, p, rel):
                        return None
    except OSError:
        return None
    return h.hexdigest()


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _safe_package_parts(package: str) -> list[str] | None:
    parts = package.split("/")
    if not parts or any(p in ("", ".", "..") or "\\" in p for p in parts):
        return None
    if len(parts) > 2 or (len(parts) == 2 and not parts[0].startswith("@")):
        return None
    return parts


def _npm_cached_hashes(package: str, version: str) -> list[str] | None:
    """Hashes of node_modules/<package> in every npx cache entry with this name+version."""
    parts = _safe_package_parts(package)
    if parts is None:
        return []
    npx = _npm_cache_dir() / "_npx"
    try:
        entries = sorted(npx.iterdir()) if npx.is_dir() else []
    except OSError:
        return []
    hashes: list[str] = []
    want_version = version[1:] if version[:1] in ("v", "V") else version
    for entry in entries:
        pkg_dir = entry.joinpath("node_modules", *parts)
        meta = _read_json(pkg_dir / "package.json")
        if meta is None or pkg_dir.is_symlink():
            continue
        if meta.get("name") == package and str(meta.get("version", "")) == want_version:
            digest = hash_installed_tree(pkg_dir)
            if digest is None:
                return None
            hashes.append(digest)
    return hashes


def _dist_metadata(dist_info: Path) -> tuple[str | None, str | None]:
    name = version = None
    try:
        text = (dist_info / "METADATA").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    for line in text.splitlines():
        if not line.strip():
            break
        key, _, val = line.partition(":")
        if key.lower() == "name" and name is None:
            name = val.strip()
        elif key.lower() == "version" and version is None:
            version = val.strip()
    return name, version


def _site_packages(env: Path) -> list[Path]:
    try:
        return sorted(env.glob("lib/*/site-packages")) + sorted(env.glob("Lib/site-packages"))
    except OSError:
        return []


def _hash_distribution(site: Path, info: Path) -> str | None:
    """Deterministic SHA-256 of the files one installed distribution owns (from its RECORD).

    Covers the package modules and its dist-info inside site-packages. Files RECORD lists
    outside site-packages (generated scripts in ``bin``) are not included. ``__pycache__``
    and ``*.pyc`` are skipped. Returns None if RECORD is missing or unreadable.
    """
    try:
        lines = (info / "RECORD").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    site_r = site.resolve()
    rels: set[str] = set()
    for line in lines:
        rel = line.split(",", 1)[0].strip()
        if not rel:
            continue
        target = site / rel
        try:
            inside = target.parent.resolve().relative_to(site_r)
        except (OSError, ValueError):
            continue
        rels.add((inside / target.name).as_posix())
    # RECORD does not list itself; include every dist-info file explicitly.
    try:
        for child in info.iterdir():
            if child.is_file() and not child.is_symlink():
                rels.add(f"{info.name}/{child.name}")
    except OSError:
        return None
    h = hashlib.sha256()
    total = 0
    for rel in sorted(rels):
        parts = PurePosixPath(rel).parts
        if "__pycache__" in parts or rel.endswith(".pyc"):
            continue
        p = site / rel
        try:
            if p.is_symlink():
                target_s = os.readlink(p)
                h.update(f"L\0{rel}\0{target_s}\0".encode("utf-8", "surrogateescape"))
            elif p.is_file():
                total += p.stat().st_size
                if total > MAX_HASH_BYTES:
                    return None
                if not _hash_file_entry(h, p, rel):
                    return None
            else:
                h.update(f"M\0{rel}\0".encode("utf-8", "surrogateescape"))
        except OSError:
            return None
    return h.hexdigest()


def _uv_cached_hashes(package: str, version: str) -> list[str] | None:
    """Hashes of this package version in cached uv environments (environments-v2)."""
    envs = _uv_cache_dir() / "environments-v2"
    want = _norm_py_name(package)
    want_version = version[1:] if version[:1] in ("v", "V") else version
    try:
        groups = sorted(envs.iterdir()) if envs.is_dir() else []
    except OSError:
        return []
    hashes: list[str] = []
    for group in groups:
        try:
            members = sorted(group.iterdir())
        except OSError:
            continue
        for env in members:
            if env.name.endswith(".lock") or not env.is_dir():
                continue
            for site in _site_packages(env):
                try:
                    infos = sorted(site.glob("*.dist-info"))
                except OSError:
                    continue
                for info in infos:
                    name, ver = _dist_metadata(info)
                    if name and _norm_py_name(name) == want and ver == want_version:
                        digest = _hash_distribution(site, info)
                        if digest is None:
                            return None
                        hashes.append(digest)
    return hashes


def package_content_hash(
    ecosystem: str, runner: str | None, package: str | None, version: str | None
) -> tuple[str | None, str] | None:
    """(sha256 or None, status[, cached hashes]) for launchers; None when not applicable."""
    if runner in ("npx", "npm") and ecosystem == "npm":
        exact = _EXACT_NPM_VERSION
        finder = _npm_cached_hashes
    elif runner in ("uvx", "uv") and ecosystem == "pypi":
        exact = _EXACT_PY_VERSION
        finder = _uv_cached_hashes
    elif runner in ("bunx", "pnpm", "pipx"):
        return None, "unsupported"
    else:
        return None
    if not package or not version or not exact.match(version.strip()):
        return None, "unpinned"
    hashes = finder(package, version.strip())
    if hashes is None:
        return None, "unsupported"  # unreadable or over the hashing caps
    unique = sorted(set(hashes))
    if not unique:
        return None, "absent"
    if len(unique) > 1:
        return None, "ambiguous", unique
    return unique[0], "hashed", unique
