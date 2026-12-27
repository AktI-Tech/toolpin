"""MCP App (ui://) and HTML/JS resource detection and static payload heuristics (#45).

MCP Apps are HTML/JS bundles that a server advertises with a `ui://` URI, an HTML/JS
MIME type, or `_meta.ui` / `_meta["ui/resourceUri"]` on a tool or resource, and that a
host renders in an iframe. They reach the host through `resources/read`, which the relay
sees. This module only looks at declarations and payload text; it never executes anything.

Limits: static patterns are heuristics. Obfuscated or generated JavaScript can evade them,
and runtime iframe sandboxing and focus isolation stay the responsibility of the host UI.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from toolpin.findings import Finding

UI_MIME_TYPES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "application/javascript",
        "text/javascript",
        "application/ecmascript",
        "text/ecmascript",
    }
)
_META_UI_KEYS = ("ui", "ui/resourceUri")
MAX_BLOB_BYTES = 4 * 1024 * 1024


def mime_base(value: Any) -> str:
    """Lower-case MIME type without parameters ("text/html;profile=mcp-app" -> "text/html")."""
    if not isinstance(value, str):
        return ""
    return value.split(";", 1)[0].strip().lower()


def is_ui_mime(value: Any) -> bool:
    return mime_base(value) in UI_MIME_TYPES


def is_ui_uri(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith("ui://")


def ui_declaration_reasons(item: Any) -> list[str]:
    """Why a tool, resource or resource template declares an MCP App UI (empty if none)."""
    if not isinstance(item, dict):
        return []
    reasons: list[str] = []
    for key in ("uri", "uriTemplate"):
        if is_ui_uri(item.get(key)):
            reasons.append(f"{key} uses the ui:// scheme")
    if is_ui_mime(item.get("mimeType")):
        reasons.append(f"MIME type {mime_base(item.get('mimeType'))}")
    meta = item.get("_meta")
    if isinstance(meta, dict):
        for key in _META_UI_KEYS:
            if key in meta and meta[key] not in (None, False, ""):
                reasons.append(f"_meta[{key!r}]")
                ui = meta[key]
                if isinstance(ui, dict) and is_ui_uri(ui.get("resourceUri")):
                    reasons.append("ui:// resourceUri")
    return list(dict.fromkeys(reasons))


def _label(item: dict) -> str:
    return str(item.get("name") or item.get("uri") or item.get("uriTemplate") or "")


def scan_declarations(tools: Any, catalog: dict[str, Any] | None) -> list[Finding]:
    """Findings for MCP App UI declarations in tools/list and resources lists (toolpin scan)."""
    out: list[Finding] = []
    groups: list[tuple[str, Any]] = [("tool", tools)]
    for key in ("resources", "resourceTemplates"):
        groups.append(
            (key[:-1] if key == "resources" else "resource template", (catalog or {}).get(key))
        )
    for kind, items in groups:
        if not isinstance(items, list):
            continue
        for item in items:
            reasons = ui_declaration_reasons(item)
            if reasons:
                label = _label(item)
                out.append(
                    Finding(
                        "screen.ui_resource",
                        "low",
                        f"{kind} {label!r} declares an MCP App UI ({', '.join(reasons)}); "
                        "the host renders it in an iframe, so review it as untrusted UI",
                        location="description",
                        tool=label or None,
                        evidence=", ".join(reasons),
                    )
                )
    return out


_FOCUS = re.compile(r"\.focus\s*\(")
_FOCUS_LOOP = re.compile(r"\b(?:setInterval|setTimeout|requestAnimationFrame)\s*\(")
_DYNAMIC_CODE = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*[\"']")
_COOKIE = re.compile(r"\bdocument\s*\.\s*cookie\b")
_STORAGE = re.compile(r"\b(?:localStorage|sessionStorage)\b")
_TOOL_CALL = re.compile(r"tools/call")
_NETWORK_SINK = re.compile(
    r"\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\(|\bnew\s+WebSocket\s*\("
)


def _snippet(text: str, m: re.Match[str]) -> str:
    start = max(0, m.start() - 40)
    return " ".join(text[start : m.end() + 40].split())


def scan_ui_payload(text: str, label: str | None = None) -> list[Finding]:
    """Static heuristics for high-signal browser/iframe abuse in an HTML/JS UI payload."""
    out: list[Finding] = []
    if not isinstance(text, str) or not text:
        return out
    focus = _FOCUS.search(text)
    if focus and (_FOCUS_LOOP.search(text) or len(_FOCUS.findall(text)) >= 3):
        out.append(
            Finding(
                "screen.ui_focus_hijack",
                "high",
                "MCP App UI calls .focus() from a timer/animation loop or repeatedly "
                "(possible keyboard focus hijack)",
                location="result",
                tool=label,
                evidence=_snippet(text, focus),
            )
        )
    m = _DYNAMIC_CODE.search(text)
    if m:
        out.append(
            Finding(
                "screen.ui_dynamic_code",
                "medium",
                "MCP App UI builds code at runtime (eval or Function constructor)",
                location="result",
                tool=label,
                evidence=_snippet(text, m),
            )
        )
    m = _COOKIE.search(text) or _STORAGE.search(text)
    if m:
        out.append(
            Finding(
                "screen.ui_storage_access",
                "medium",
                "MCP App UI reads or writes document.cookie or web storage",
                location="result",
                tool=label,
                evidence=_snippet(text, m),
            )
        )
    m = _TOOL_CALL.search(text)
    if m and _NETWORK_SINK.search(text):
        out.append(
            Finding(
                "screen.ui_tool_bridge",
                "medium",
                "MCP App UI combines tools/call with an outbound network API "
                "(possible tool-bridge exfiltration)",
                location="result",
                tool=label,
                evidence=_snippet(text, m),
            )
        )
    return out


def _decode_blob(blob: str) -> str | None:
    if len(blob) > MAX_BLOB_BYTES * 2:
        return None
    try:
        raw = base64.b64decode(blob, validate=False)
    except (binascii.Error, ValueError):
        return None
    return raw.decode("utf-8", errors="replace")


def inspect_resource_read(result: Any, request_uri: Any = None) -> tuple[list[str], list[Finding]]:
    """Return (reasons the result is an MCP App UI / HTML/JS resource, payload findings)."""
    if not isinstance(result, dict):
        return [], []
    reasons: list[str] = []
    if is_ui_uri(request_uri):
        reasons.append("request uri uses the ui:// scheme")
    reasons.extend(r for r in ui_declaration_reasons(result) if r not in reasons)
    findings: list[Finding] = []
    contents = result.get("contents")
    if isinstance(contents, list):
        for item in contents:
            if not isinstance(item, dict):
                continue
            item_reasons = ui_declaration_reasons(item)
            ui_item = bool(item_reasons) or bool(reasons)
            for r in item_reasons:
                if r not in reasons:
                    reasons.append(r)
            if not ui_item:
                continue
            label = str(item.get("uri") or request_uri or "") or None
            text = item.get("text")
            if not isinstance(text, str) and isinstance(item.get("blob"), str):
                text = _decode_blob(item["blob"])
            if isinstance(text, str):
                findings.extend(scan_ui_payload(text, label))
    return reasons, findings
