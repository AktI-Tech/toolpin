"""Tool pinning: lockfile creation and drift detection."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from toolpin import __version__
from toolpin.canonical import CATALOG_ID, catalog_fingerprint, sha256_hex, tool_fingerprint
from toolpin.findings import Finding

LOCK_VERSION = 1
CATALOG_KINDS = ("prompts", "resources", "resourceTemplates")
# Singular names used in rule ids: pin.new_prompt, pin.changed_resource_template, ...
KIND_LABEL = {
    "prompts": "prompt",
    "resources": "resource",
    "resourceTemplates": "resource_template",
}


def _redact_description(desc: Any) -> Any:
    """Secret-redacted copy of a stored description (the hash is computed separately)."""
    if not isinstance(desc, str):
        return desc
    from toolpin.snapshot import _redact_str

    return _redact_str(desc)


def catalog_entries(kind: str, items: list[dict]) -> dict:
    key = CATALOG_ID[kind]
    out = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get(key), str):
            continue
        out[item[key]] = {
            "hash": catalog_fingerprint(kind, item),
            "name": str(item.get("name") or ""),
            "description": str(item.get("description") or ""),
        }
    return dict(sorted(out.items()))


def build_lock(
    server_info: dict | None,
    instructions: str | None,
    tools: list[dict],
    catalog: dict[str, list[dict]] | None = None,
    provenance: dict[str, Any] | None = None,
    snapshots: bool = True,
) -> dict:
    """A lockfile (format v1). catalog may hold "prompts", "resources" and
    "resourceTemplates" lists; each one given is pinned, absent ones are not.
    provenance, when given, records server package provenance (optional, v1-compatible).
    snapshots (default on) stores a redacted "definition" copy per tool; it is not part of
    any hash, and snapshots=False reproduces pre-Stage 4 lockfiles exactly."""
    from toolpin.snapshot import definition_snapshot

    entries = {}
    for t in sorted(tools, key=lambda t: t.get("name", "")):
        entries[t["name"]] = {
            "hash": tool_fingerprint(t),
            "description": _redact_description(t.get("description", "")),
            "inputSchema_sha256": sha256_hex(t.get("inputSchema", {})),
        }
        if snapshots:
            entries[t["name"]]["definition"] = definition_snapshot(t)
    out: dict[str, Any] = {
        "version": LOCK_VERSION,
        "generator": f"toolpin {__version__}",
        "server": {
            "name": (server_info or {}).get("name"),
            "version": (server_info or {}).get("version"),
            "instructions_sha256": sha256_hex(instructions) if instructions else None,
        },
        "tools": entries,
        **{k: catalog_entries(k, v) for k, v in (catalog or {}).items() if k in CATALOG_KINDS},
    }
    if provenance is not None:
        out["provenance"] = {k: v for k, v in provenance.items() if not str(k).startswith("_")}
    return out


def write_lock(path: str | Path, lock: dict) -> None:
    Path(path).write_text(
        json.dumps(lock, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )


def read_lock(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("version") != LOCK_VERSION:
        raise ValueError(f"unsupported lockfile version {data.get('version')!r}")
    return data


@dataclass
class Drift:
    new: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    instructions_changed: bool = False
    # (kind, status, id) for prompts/resources/resourceTemplates; status new|changed|removed
    catalog: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def has_drift(self) -> bool:
        return bool(
            self.new
            or self.changed
            or self.removed
            or self.instructions_changed
            or any(not _dynamic(k, st) for k, st, _ in self.catalog)
        )

    def findings(self) -> list[Finding]:
        out = []
        for n in self.new:
            out.append(
                Finding(
                    "pin.new_tool",
                    "high",
                    f"new tool '{n}' is not in the lockfile",
                    location="lock",
                    tool=n,
                )
            )
        for n in self.changed:
            out.append(
                Finding(
                    "pin.changed_tool",
                    "high",
                    f"tool '{n}' changed since it was pinned (possible rug pull)",
                    location="lock",
                    tool=n,
                )
            )
        for n in self.removed:
            out.append(
                Finding(
                    "pin.removed_tool",
                    "medium",
                    f"pinned tool '{n}' disappeared",
                    location="lock",
                    tool=n,
                )
            )
        for kind, status, ident in self.catalog:
            label = KIND_LABEL[kind]
            sev = "low" if _dynamic(kind, status) else "medium" if status == "removed" else "high"
            what = {
                "new": f"new {label} '{ident}' is not in the lockfile",
                "changed": f"{label} '{ident}' changed since it was pinned (possible rug pull)",
                "removed": f"pinned {label} '{ident}' disappeared",
            }[status]
            out.append(Finding(f"pin.{status}_{label}", sev, what, location="lock"))
        if self.instructions_changed:
            out.append(
                Finding(
                    "pin.instructions_changed",
                    "medium",
                    "server instructions changed since pinning",
                    location="lock",
                )
            )
        return out


def _dynamic(kind: str, status: str) -> bool:
    """New and removed resources are expected (file lists change); they are reported as low."""
    return kind == "resources" and status in ("new", "removed")


def compare_catalog(lock: dict, kind: str, items: list[dict]) -> list[tuple[str, str, str]] | None:
    """Drift of one catalog kind against the lock; None if the lock does not pin that kind."""
    pinned = lock.get(kind)
    if not isinstance(pinned, dict):
        return None
    live = catalog_entries(kind, items)
    out: list[tuple[str, str, str]] = []
    for ident, entry in live.items():
        if ident not in pinned:
            out.append((kind, "new", ident))
        elif pinned[ident].get("hash") != entry["hash"]:
            out.append((kind, "changed", ident))
    out.extend((kind, "removed", i) for i in sorted(set(pinned) - set(live)))
    return out


def compare(
    lock: dict,
    tools: list[dict],
    instructions: str | None = None,
    catalog: dict[str, list[dict]] | None = None,
) -> Drift:
    pinned: dict[str, Any] = lock.get("tools", {})
    live = {t["name"]: tool_fingerprint(t) for t in tools}
    d = Drift()
    for name, h in sorted(live.items()):
        if name not in pinned:
            d.new.append(name)
        elif pinned[name]["hash"] != h:
            d.changed.append(name)
    d.removed = sorted(set(pinned) - set(live))
    want = (lock.get("server") or {}).get("instructions_sha256")
    got = sha256_hex(instructions) if instructions else None
    d.instructions_changed = want != got
    for kind, items in (catalog or {}).items():
        d.catalog.extend(compare_catalog(lock, kind, items) or [])
    return d


def approve(
    lock: dict,
    tools: list[dict],
    names: list[str] | None,
    catalog: dict[str, list[dict]] | None = None,
    snapshots: bool = True,
) -> dict:
    """Return a new lock with the named tools, prompts or resources (or all if names is None)
    re-pinned. With names=None, catalog kinds given are pinned from scratch."""
    fresh = build_lock(None, None, tools, snapshots=snapshots)["tools"]
    out = json.loads(json.dumps(lock))
    for name, entry in fresh.items():
        if names is None or name in names:
            out["tools"][name] = entry
    if names is None:
        out["tools"] = {k: v for k, v in out["tools"].items() if k in fresh}
    for kind, items in (catalog or {}).items():
        if kind not in CATALOG_KINDS:
            continue
        entries = catalog_entries(kind, items)
        if names is None:
            out[kind] = entries
        elif isinstance(out.get(kind), dict):
            for ident, entry in entries.items():
                if ident in names:
                    out[kind][ident] = entry
    if not snapshots:
        for entry in out.get("tools", {}).values():
            if isinstance(entry, dict):
                entry.pop("definition", None)
    return out
