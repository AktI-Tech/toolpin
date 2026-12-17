"""Hash-chained JSONL audit log.

Each record contains "prev" (hash of the previous record) and "hash" (SHA-256 of the
record's canonical JSON without the "hash" field). Editing, deleting or reordering any
record breaks the chain. Truncating the *tail* is only detectable if you keep the last
hash elsewhere (see "toolpin audit head").
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from toolpin.canonical import sha256_hex
from toolpin.redact import Redactor

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path | None, redactor: Redactor | None = None) -> None:
        self.path = Path(path) if path else None
        self.redactor = redactor or Redactor()
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0
        if self.path and self.path.exists():
            last = None
            with self.path.open(encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        last = line
            if last:
                rec = json.loads(last)
                self._prev = rec["hash"]
                self._seq = rec["seq"] + 1

    def log(self, event: str, owasp: list[str] | None = None, **fields: Any) -> dict | None:
        if not self.path:
            return None
        clean, _ = self.redactor.redact_obj(fields, location="log")
        with self._lock:
            rec = {
                "seq": self._seq,
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "event": event,
                "owasp": sorted(set(owasp or [])),
                **clean,
                "prev": self._prev,
            }
            rec["hash"] = sha256_hex(rec)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
            self._prev = rec["hash"]
            self._seq += 1
            return rec


def verify(path: str | Path) -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    prev = GENESIS
    n = 0
    with Path(path).open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, n, f"line {lineno}: not valid JSON"
            claimed = rec.pop("hash", None)
            if rec.get("prev") != prev:
                return False, n, f"line {lineno}: chain broken (prev hash mismatch)"
            if rec.get("seq") != n:
                return False, n, f"line {lineno}: sequence gap (expected {n}, got {rec.get('seq')})"
            if sha256_hex(rec) != claimed:
                return False, n, f"line {lineno}: record hash mismatch (record was modified)"
            prev = claimed
            n += 1
    return True, n, f"OK: {n} records, head {prev}"
