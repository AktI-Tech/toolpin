"""Canonical JSON and hashing.

We use a deterministic serialisation close to RFC 8785 (JCS) for the JSON that MCP tool
definitions use in practice: sorted keys, no insignificant whitespace, UTF-8, no ASCII
escaping. Floats are rare in tool schemas; we serialise them with Python's repr, which
matches JCS for common values. Full JCS number formatting is on the roadmap.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(value: Any) -> str:
    data = value if isinstance(value, str | bytes) else canonical_json(value)
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


PINNED_TOOL_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def tool_fingerprint(tool: dict) -> str:
    """Hash of the security-relevant parts of a tool definition."""
    subset = {k: tool[k] for k in PINNED_TOOL_FIELDS if k in tool}
    return "sha256:" + sha256_hex(subset)
