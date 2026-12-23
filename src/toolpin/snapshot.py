"""Redacted approved-definition snapshots and field-level definition diffs (Stage 4).

A lockfile may store, next to each tool's hash, a redacted copy of the approved definition
(`definition`): name, title, description, inputSchema, outputSchema and annotations. The
snapshot is optional and not part of any hash, so lockfiles written before Stage 4 keep
their tool fingerprints and signed digests. When a pinned tool changes, the snapshot lets
toolpin show which fields changed (old vs new), including annotation flips such as
`readOnlyHint` becoming true, which can relax annotation-based policy.
"""

from __future__ import annotations

import json
import re
from typing import Any

from toolpin.canonical import PINNED_TOOL_FIELDS
from toolpin.findings import Finding
from toolpin.redact import Redactor

REDACTED = "[REDACTED]"
MAX_CHANGES = 40
MAX_VALUE_CHARS = 160
MAX_DEPTH = 12

_SENSITIVE_KEY = re.compile(
    r"(?i)(token|secret|passw|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"auth|credential|cookie|bearer)"
)
_REDACTOR = Redactor(secrets=True, pii=False)
_SCHEMA_MAPS = frozenset(
    {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
)


def _redact_str(s: str) -> str:
    return _REDACTOR.redact_text(s, location="lock")[0]


def redact_definition(value: Any, depth: int = 0, in_schema_names: bool = False) -> Any:
    """Deep-copy a JSON value with secrets redacted.

    Strings go through the secret redactor. Under a schema's property-name maps
    (`properties` etc.), a property with a sensitive name has its default/const/examples
    replaced entirely; elsewhere a sensitive key with a string value is replaced entirely.
    """
    if depth > 32:
        return REDACTED
    if isinstance(value, str):
        return _redact_str(value)
    if isinstance(value, list):
        return [redact_definition(v, depth + 1) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = str(k)
            if in_schema_names and _SENSITIVE_KEY.search(key) and isinstance(v, dict):
                sub = dict(v)
                for fname in ("default", "const", "examples", "example"):
                    if fname in sub:
                        sub[fname] = REDACTED
                out[key] = redact_definition(sub, depth + 1)
                continue
            if not in_schema_names and _SENSITIVE_KEY.search(key) and isinstance(v, str) and v:
                out[key] = REDACTED
                continue
            out[key] = redact_definition(v, depth + 1, in_schema_names=key in _SCHEMA_MAPS)
        return out
    return value


def definition_snapshot(tool: dict) -> dict[str, Any]:
    """Redacted snapshot of the pinned fields of a tool definition."""
    subset = {k: tool[k] for k in PINNED_TOOL_FIELDS if k in tool}
    snap = redact_definition(subset)
    return snap if isinstance(snap, dict) else {}


def _short(v: Any) -> str:
    if v is _MISSING:
        return "<absent>"
    s = json.dumps(v, sort_keys=True, ensure_ascii=False)
    s = _redact_str(s)
    if len(s) > MAX_VALUE_CHARS:
        s = s[: MAX_VALUE_CHARS - 3] + "..."
    return s


class _Missing:
    pass


_MISSING = _Missing()


def _diff(old: Any, new: Any, path: str, out: list[dict[str, Any]], depth: int = 0) -> None:
    if len(out) >= MAX_CHANGES:
        return
    if (
        old is not _MISSING
        and new is not _MISSING
        and json.dumps(old, sort_keys=True) == json.dumps(new, sort_keys=True)
    ):
        return
    if isinstance(old, dict) and isinstance(new, dict) and depth < MAX_DEPTH:
        for k in sorted(set(old) | set(new), key=str):
            child = f"{path}.{k}" if path else str(k)
            _diff(old.get(k, _MISSING), new.get(k, _MISSING), child, out, depth + 1)
        return
    kind = "added" if old is _MISSING else "removed" if new is _MISSING else "changed"
    out.append({"path": path, "change": kind, "old": _short(old), "new": _short(new)})


def definition_diff(old: dict | None, new_tool: dict) -> list[dict[str, Any]]:
    """Bounded, redacted field-level diff between an approved snapshot and a live tool."""
    out: list[dict[str, Any]] = []
    if not isinstance(old, dict):
        return out
    _diff(old, definition_snapshot(new_tool), "", out)
    return out


def _ann(d: Any, key: str) -> Any:
    ann = d.get("annotations") if isinstance(d, dict) else None
    return ann.get(key) if isinstance(ann, dict) else None


def annotation_weakened(old: dict | None, new_tool: dict) -> list[str]:
    """Ways the new definition looks less dangerous than the approved snapshot.

    Flags readOnlyHint becoming true, destructiveHint becoming false, and openWorldHint
    becoming false when the approved snapshot said otherwise.
    """
    if not isinstance(old, dict):
        return []
    new = definition_snapshot(new_tool)
    reasons = []
    if _ann(new, "readOnlyHint") is True and _ann(old, "readOnlyHint") is not True:
        reasons.append("annotations.readOnlyHint changed to true")
    if _ann(new, "destructiveHint") is False and _ann(old, "destructiveHint") is not False:
        reasons.append("annotations.destructiveHint changed to false")
    if _ann(new, "openWorldHint") is False and _ann(old, "openWorldHint") is not False:
        reasons.append("annotations.openWorldHint changed to false")
    return reasons


def drift_details(lock: dict, tools: list[dict], changed: list[str]) -> dict[str, dict[str, Any]]:
    """Per changed tool: field diff (snapshot if stored) and annotation weakening."""
    pinned = lock.get("tools") or {}
    live = {t.get("name"): t for t in tools if isinstance(t, dict)}
    out: dict[str, dict[str, Any]] = {}
    for name in changed:
        entry = pinned.get(name) or {}
        snap = entry.get("definition")
        tool = live.get(name) or {}
        detail: dict[str, Any] = {"snapshot": isinstance(snap, dict)}
        if isinstance(snap, dict):
            detail["changes"] = definition_diff(snap, tool)
            detail["annotation_weakened"] = annotation_weakened(snap, tool)
        else:
            changes = []
            old_desc = entry.get("description")
            new_desc = tool.get("description", "")
            if isinstance(old_desc, str) and old_desc != _redact_str(str(new_desc)):
                changes.append(
                    {
                        "path": "description",
                        "change": "changed",
                        "old": _short(old_desc),
                        "new": _short(_redact_str(str(new_desc))),
                    }
                )
            detail["changes"] = changes
            detail["annotation_weakened"] = []
        out[name] = detail
    return out


def detail_findings(details: dict[str, dict[str, Any]]) -> list[Finding]:
    out = []
    for name, d in sorted(details.items()):
        for reason in d.get("annotation_weakened") or []:
            out.append(
                Finding(
                    "pin.annotation_weakened",
                    "high",
                    f"tool '{name}' changed and {reason}; it may now skip confirmation or "
                    "annotation-based limits, review before approving",
                    location="lock",
                    tool=name,
                )
            )
    return out


def format_details(details: dict[str, dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for name, d in sorted(details.items()):
        if not d.get("snapshot"):
            lines.append(f"  {name}: no approved snapshot stored (lockfile has no snapshots)")
        for c in d.get("changes") or []:
            lines.append(f"  {name}: {c['path']} {c['change']}: {c['old']} -> {c['new']}")
        for reason in d.get("annotation_weakened") or []:
            lines.append(f"  {name}: WARNING {reason}")
    return lines
