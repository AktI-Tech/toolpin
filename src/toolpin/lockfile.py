"""Tool pinning: lockfile creation and drift detection."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from toolpin import __version__
from toolpin.canonical import sha256_hex, tool_fingerprint
from toolpin.findings import Finding

LOCK_VERSION = 1


def build_lock(server_info: dict | None, instructions: str | None, tools: list[dict]) -> dict:
    entries = {}
    for t in sorted(tools, key=lambda t: t.get("name", "")):
        entries[t["name"]] = {
            "hash": tool_fingerprint(t),
            "description": t.get("description", ""),
            "inputSchema_sha256": sha256_hex(t.get("inputSchema", {})),
        }
    return {
        "version": LOCK_VERSION,
        "generator": f"toolpin {__version__}",
        "server": {
            "name": (server_info or {}).get("name"),
            "version": (server_info or {}).get("version"),
            "instructions_sha256": sha256_hex(instructions) if instructions else None,
        },
        "tools": entries,
    }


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

    @property
    def has_drift(self) -> bool:
        return bool(self.new or self.changed or self.removed or self.instructions_changed)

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


def compare(lock: dict, tools: list[dict], instructions: str | None = None) -> Drift:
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
    return d


def approve(lock: dict, tools: list[dict], names: list[str] | None) -> dict:
    """Return a new lock with the named tools (or all if names is None) re-pinned."""
    fresh = build_lock(None, None, tools)["tools"]
    out = json.loads(json.dumps(lock))
    for name, entry in fresh.items():
        if names is None or name in names:
            out["tools"][name] = entry
    if names is None:
        out["tools"] = {k: v for k, v in out["tools"].items() if k in fresh}
    return out
