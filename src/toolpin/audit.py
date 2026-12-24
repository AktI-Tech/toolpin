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


HEAD_SCHEMA = "toolpin-audit-head/1"


class AuditHeadError(ValueError):
    """Raised when an audit head receipt cannot be created or parsed."""


def _unsigned_head_body(receipt: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in receipt.items() if k not in ("receipt_sha256", "signature")}


def _last_policy_sha256(path: str | Path) -> str | None:
    last_pol: str | None = None
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            pol = rec.get("policy_sha256")
            if isinstance(pol, str) and pol:
                last_pol = pol
    return last_pol


def build_head_receipt(
    path: str | Path,
    *,
    policy_sha256: str | None = None,
    server_id: str | None = None,
    agent_id: str | None = None,
    hmac_key: bytes | str | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Create a verifiable (optionally HMAC-SHA256 signed) audit head receipt."""
    import hashlib
    import hmac

    from toolpin.canonical import canonical_json

    ok, n, msg = verify(path)
    if not ok:
        raise AuditHeadError(f"cannot build head receipt for invalid audit log: {msg}")
    head_hash = msg.rsplit(" ", 1)[-1]
    eff_policy = policy_sha256 if policy_sha256 is not None else _last_policy_sha256(path)
    body: dict[str, Any] = {
        "schema": HEAD_SCHEMA,
        "head_hash": head_hash,
        "records": n,
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
    }
    if eff_policy is not None:
        body["policy_sha256"] = eff_policy
    if server_id:
        body["server_id"] = server_id
    if agent_id:
        body["agent_id"] = agent_id

    receipt = dict(body)
    receipt["receipt_sha256"] = sha256_hex(body)
    if hmac_key is not None:
        key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
        if not key_bytes:
            raise AuditHeadError("hmac_key must not be empty")
        mac = hmac.new(key_bytes, canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()
        receipt["signature"] = {
            "alg": "hmac-sha256",
            "key_id": key_id or "default",
            "mac": mac,
        }
    return receipt


def verify_head_receipt(
    path: str | Path,
    receipt: Any,
    *,
    expected_policy_sha256: str | None = None,
    hmac_key: bytes | str | None = None,
    require_signature: bool = False,
) -> tuple[bool, list[Any]]:
    """Verify an audit log against a head receipt (and optional HMAC signature / policy_sha256)."""
    import hashlib
    import hmac

    from toolpin.canonical import canonical_json
    from toolpin.findings import Finding

    findings: list[Finding] = []
    if not isinstance(receipt, dict) or receipt.get("schema") != HEAD_SCHEMA:
        findings.append(
            Finding(
                "audit.head_invalid",
                "high",
                f"audit head receipt must be an object with schema {HEAD_SCHEMA!r}",
                location="audit",
            )
        )
        return False, findings

    body = _unsigned_head_body(receipt)
    claimed_digest = receipt.get("receipt_sha256")
    if not isinstance(claimed_digest, str) or sha256_hex(body) != claimed_digest:
        findings.append(
            Finding(
                "audit.head_invalid",
                "high",
                "audit head receipt digest mismatch (receipt was modified)",
                location="audit",
            )
        )

    ok, n, msg = verify(path)
    if not ok:
        findings.append(
            Finding(
                "audit.head_invalid",
                "high",
                f"audit log chain verification failed: {msg}",
                location="audit",
            )
        )
    else:
        live_head = msg.rsplit(" ", 1)[-1]
        if receipt.get("head_hash") != live_head or receipt.get("records") != n:
            findings.append(
                Finding(
                    "audit.head_invalid",
                    "high",
                    f"audit log head mismatch (log has {n} records ending at {live_head[:12]}, "
                    f"receipt expects {receipt.get('records')} "
                    f"ending at {str(receipt.get('head_hash'))[:12]})",
                    location="audit",
                )
            )

    if expected_policy_sha256 is not None:
        if receipt.get("policy_sha256") != expected_policy_sha256:
            findings.append(
                Finding(
                    "audit.head_policy_mismatch",
                    "high",
                    f"audit head policy_sha256 mismatch (receipt {receipt.get('policy_sha256')!r} "
                    f"!= expected {expected_policy_sha256!r})",
                    location="audit",
                )
            )

    sig = receipt.get("signature")
    if sig is None:
        if require_signature or hmac_key is not None:
            findings.append(
                Finding(
                    "audit.head_unsigned",
                    "high",
                    "audit head receipt is unsigned",
                    location="audit",
                )
            )
    else:
        if (
            not isinstance(sig, dict)
            or sig.get("alg") != "hmac-sha256"
            or not isinstance(sig.get("mac"), str)
        ):
            findings.append(
                Finding(
                    "audit.head_invalid",
                    "high",
                    "audit head signature object is malformed or uses an unsupported algorithm",
                    location="audit",
                )
            )
        elif hmac_key is not None:
            key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
            expected_mac = hmac.new(
                key_bytes, canonical_json(body).encode("utf-8"), hashlib.sha256
            ).hexdigest()
            # Compare UTF-8 bytes: hmac.compare_digest raises TypeError on str values
            # with non-ASCII characters, and a non-ASCII mac can never match the hex digest.
            claimed_mac = sig["mac"].encode("utf-8", "surrogatepass")
            if not hmac.compare_digest(expected_mac.encode("ascii"), claimed_mac):
                findings.append(
                    Finding(
                        "audit.head_invalid",
                        "high",
                        "audit head HMAC-SHA256 signature verification failed",
                        location="audit",
                    )
                )

    return len(findings) == 0, findings
