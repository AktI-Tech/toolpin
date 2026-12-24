"""Offline advisory & MAL-* lockfile scanner with positive-control canary (Stage 4).

Zero live network calls: reads a local JSON advisory bundle (toolpin-advisory-bundle/1 or
OSV-style advisory list) and matches package names/versions/ecosystems or MCP server
identifiers extracted from lockfiles and client configs. Includes a built-in positive-control
canary (MAL-0000-CANARY) so CI and operators can verify the scanner actually fires.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from toolpin.findings import Finding

BUNDLE_SCHEMA = "toolpin-advisory-bundle/1"

CANARY_ADVISORY_ID = "MAL-0000-CANARY"
CANARY_ECOSYSTEM = "npm"
CANARY_PACKAGE_NAME = "@toolpin-canary/malicious-mcp-test"
CANARY_PACKAGE_VERSION = "0.0.1-canary"

CANARY_ADVISORY: dict[str, Any] = {
    "id": CANARY_ADVISORY_ID,
    "summary": "Synthetic positive-control canary advisory for toolpin offline advisory scanner",
    "severity": "high",
    "malicious": True,
    "affected": [
        {
            "package": {"ecosystem": CANARY_ECOSYSTEM, "name": CANARY_PACKAGE_NAME},
            "versions": [CANARY_PACKAGE_VERSION],
        }
    ],
}

_NPM_SPEC_RE = re.compile(
    r"^(@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9][a-z0-9._-]*)(?:@([^\s]+))?$", re.IGNORECASE
)
_PY_SPEC_RE = re.compile(r"^([a-z0-9][a-z0-9._-]*)(?:==([^\s]+))?$", re.IGNORECASE)


@dataclass(frozen=True)
class PackageRef:
    name: str
    version: str | None = None
    ecosystem: str | None = None
    source: str = ""


def parse_advisory_bundle(data: Any) -> tuple[list[dict[str, Any]], list[Finding]]:
    """Parse a local advisory bundle (toolpin-advisory-bundle/1 or OSV advisory list)."""
    if isinstance(data, list):
        raw_items = data
    elif isinstance(data, dict):
        schema = data.get("schema")
        if schema is not None and schema != BUNDLE_SCHEMA:
            return [], [
                Finding(
                    "advisory.invalid_bundle",
                    "high",
                    f"unsupported advisory bundle schema {schema!r} (expected {BUNDLE_SCHEMA!r})",
                    location="lock",
                )
            ]
        raw_items = data.get("advisories")
        if not isinstance(raw_items, list):
            return [], [
                Finding(
                    "advisory.invalid_bundle",
                    "high",
                    "advisory bundle must contain an 'advisories' array",
                    location="lock",
                )
            ]
    else:
        return [], [
            Finding(
                "advisory.invalid_bundle",
                "high",
                "advisory bundle must be a JSON object or array",
                location="lock",
            )
        ]

    valid: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for idx, item in enumerate(raw_items):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("id"), str)
            or not item["id"].strip()
        ):
            findings.append(
                Finding(
                    "advisory.invalid_bundle",
                    "high",
                    f"advisory entry [{idx}] missing required string 'id'",
                    location="lock",
                )
            )
            continue
        affected = item.get("affected")
        if not isinstance(affected, list):
            findings.append(
                Finding(
                    "advisory.invalid_bundle",
                    "high",
                    f"advisory '{item['id']}' missing required 'affected' list",
                    location="lock",
                )
            )
            continue
        valid.append(item)
    return valid, findings


def load_advisory_bundle(path: str | Path) -> tuple[list[dict[str, Any]], list[Finding]]:
    try:
        raw = Path(path).read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        return [], [
            Finding(
                "advisory.invalid_bundle",
                "high",
                f"cannot load advisory bundle: {exc}",
                location="lock",
            )
        ]
    return parse_advisory_bundle(data)


def extract_packages_from_command(
    command: list[str] | tuple[str, ...], source: str = ""
) -> list[PackageRef]:
    """Extract package name/version/ecosystem hints from common MCP launcher commands."""
    if not command:
        return []
    launcher = Path(command[0]).name.lower()
    args = [a for a in command[1:] if not a.startswith("-")]
    refs: list[PackageRef] = []
    if launcher in ("npx", "npm", "pnpx", "bunx"):
        for a in args:
            m = _NPM_SPEC_RE.match(a)
            if m:
                refs.append(
                    PackageRef(name=m.group(1), version=m.group(2), ecosystem="npm", source=source)
                )
                break
    elif launcher in ("uvx", "pipx"):
        for a in args:
            m = _PY_SPEC_RE.match(a)
            if m:
                refs.append(
                    PackageRef(name=m.group(1), version=m.group(2), ecosystem="pypi", source=source)
                )
                break
    elif launcher == "pnpm" and len(args) >= 2 and args[0] == "dlx":
        for a in args[1:]:
            m = _NPM_SPEC_RE.match(a)
            if m:
                refs.append(
                    PackageRef(name=m.group(1), version=m.group(2), ecosystem="npm", source=source)
                )
                break
    elif launcher == "docker" and len(args) >= 2 and args[0] == "run":
        img = args[-1]
        if ":" in img:
            name, ver = img.rsplit(":", 1)
        else:
            name, ver = img, None
        refs.append(PackageRef(name=name, version=ver, ecosystem="docker", source=source))
    return refs


def extract_packages_from_lock(lock: dict[str, Any], source: str = "lockfile") -> list[PackageRef]:
    """Extract server/package references from a toolpin lockfile."""
    refs: list[PackageRef] = []
    srv = lock.get("server") or {}
    if isinstance(srv, dict) and isinstance(srv.get("name"), str) and srv["name"].strip():
        ver = srv.get("version") if isinstance(srv.get("version"), str) else None
        refs.append(
            PackageRef(name=srv["name"].strip(), version=ver, ecosystem=None, source=source)
        )
    prov = lock.get("provenance") or {}
    if isinstance(prov, dict):
        pkg = prov.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            refs.append(
                PackageRef(
                    name=pkg["name"],
                    version=pkg.get("version") if isinstance(pkg.get("version"), str) else None,
                    ecosystem=pkg.get("ecosystem")
                    if isinstance(pkg.get("ecosystem"), str)
                    else None,
                    source=source,
                )
            )
        cmd = prov.get("command")
        if isinstance(cmd, list) and all(isinstance(x, str) for x in cmd):
            refs.extend(extract_packages_from_command(cmd, source=source))
    return refs


def _version_matches(pkg_version: str | None, affected_versions: Any) -> bool:
    if not affected_versions:
        return True  # advisory applies to all versions when versions list is omitted/empty
    if not isinstance(affected_versions, list):
        return False
    if "*" in affected_versions:
        return True
    if pkg_version is None:
        return True  # unpinned/floating version cannot be ruled out
    return pkg_version in affected_versions


def match_packages(
    packages: list[PackageRef],
    advisories: list[dict[str, Any]],
) -> list[Finding]:
    """Match extracted packages against parsed advisory records."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, str | None]] = set()
    for pkg in packages:
        pname = pkg.name.lower()
        peco = pkg.ecosystem.lower() if pkg.ecosystem else None
        for adv in advisories:
            adv_id = str(adv["id"])
            is_mal = adv_id.upper().startswith("MAL-") or bool(adv.get("malicious", False))
            for aff in adv.get("affected") or []:
                if not isinstance(aff, dict):
                    continue
                pobj = aff.get("package") or {}
                if not isinstance(pobj, dict):
                    continue
                aname = str(pobj.get("name") or "").lower()
                aeco = str(pobj.get("ecosystem") or "").lower() or None
                if not aname or aname != pname:
                    continue
                if peco and aeco and peco != aeco:
                    continue
                if not _version_matches(pkg.version, aff.get("versions")):
                    continue
                dedup = (adv_id, pkg.name, pkg.version)
                if dedup in seen:
                    continue
                seen.add(dedup)
                rule = "advisory.malicious_package" if is_mal else "advisory.vulnerable_package"
                sev = "high" if is_mal else str(adv.get("severity", "medium")).lower()
                if sev not in ("high", "medium", "low"):
                    sev = "medium"
                ver_label = f"@{pkg.version}" if pkg.version else " (unpinned)"
                summary = str(adv.get("summary") or "matched offline advisory")
                findings.append(
                    Finding(
                        rule,
                        sev,
                        f"{adv_id}: {pkg.name}{ver_label} — {summary}",
                        location="lock",
                        tool=pkg.source or pkg.name,
                        evidence=adv_id,
                    )
                )
    return findings


def verify_canary(
    extra_advisories: list[dict[str, Any]] | None = None,
) -> tuple[bool, list[Finding]]:
    """Run the built-in positive-control canary to prove the advisory matcher actually fires."""
    bundle = [CANARY_ADVISORY, *(extra_advisories or [])]
    canary_pkg = PackageRef(
        name=CANARY_PACKAGE_NAME,
        version=CANARY_PACKAGE_VERSION,
        ecosystem=CANARY_ECOSYSTEM,
        source="canary",
    )
    hits = match_packages([canary_pkg], bundle)
    if any(
        f.rule == "advisory.malicious_package" and f.evidence == CANARY_ADVISORY_ID for f in hits
    ):
        return True, hits
    return False, [
        Finding(
            "advisory.canary_failed",
            "high",
            f"positive-control canary {CANARY_ADVISORY_ID} failed to trigger",
            location="lock",
            evidence=CANARY_ADVISORY_ID,
        )
    ]
