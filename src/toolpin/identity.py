"""Hash-only cross-agent identity correlation for audit records (Stage 4).

Agent handoffs (A2A / PAARA style) can pass one MCP credential from one agent to the next,
so the server cannot tell which agent acted. toolpin can label each audit record with
optional identity fields:

* agent_id: the agent that made the call (configured by the operator);
* principal_sub: RFC 8693 "sub" (the subject the credential represents);
* actor_act: RFC 8693 "act" chain (the actors acting on behalf of the subject);
* credential_digest: SHA-256 hex of the credential the client presented. The raw
  credential (Authorization header, bearer token, cookie, API key) is hashed immediately
  and never stored, logged or echoed.

"toolpin audit verify" reports identity.shared_credential_across_agents when one
credential_digest appears on calls attributed to different agent_id values.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from toolpin.findings import Finding

RULE = "identity.shared_credential_across_agents"
DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAX_ID = 256
MAX_ACT_DEPTH = 8
FIELDS = ("agent_id", "principal_sub", "actor_act", "credential_digest")


class IdentityError(ValueError):
    pass


def credential_digest(raw: str | bytes) -> str:
    """SHA-256 hex of a credential. Callers must drop the raw value afterwards."""
    data = raw.encode("utf-8", "surrogatepass") if isinstance(raw, str) else bytes(raw)
    return hashlib.sha256(data).hexdigest()


def _ident(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise IdentityError(f"{what} must be a string")
    v = value.strip()
    if not v or len(v) > MAX_ID or any(ord(c) < 0x20 or ord(c) == 0x7F for c in v):
        raise IdentityError(f"{what} must be 1-{MAX_ID} characters without control characters")
    return v


def parse_actor_act(value: Any) -> Any:
    """An RFC 8693 'act' claim: an object with 'sub' (optionally nested 'act'), or a list."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise IdentityError("actor_act must be a JSON object or list") from exc
    return _check_act(value, 0)


def _check_act(value: Any, depth: int) -> Any:
    if depth > MAX_ACT_DEPTH:
        raise IdentityError(f"actor_act nested deeper than {MAX_ACT_DEPTH}")
    if isinstance(value, list):
        if not value or len(value) > 16:
            raise IdentityError("actor_act list must hold 1-16 actors")
        return [_check_act(v, depth + 1) for v in value]
    if isinstance(value, str):
        return _ident(value, "actor_act")
    if not isinstance(value, dict):
        raise IdentityError("actor_act must be an object, list or string")
    out: dict[str, Any] = {}
    for k, v in value.items():
        if not isinstance(k, str) or len(k) > 64:
            raise IdentityError("actor_act keys must be short strings")
        if k == "act":
            out[k] = _check_act(v, depth + 1)
        elif isinstance(v, str):
            out[k] = _ident(v, f"actor_act.{k}")
        elif isinstance(v, bool | int | float) or v is None:
            out[k] = v
        else:
            raise IdentityError(f"actor_act.{k} must be a scalar")
    if not out:
        raise IdentityError("actor_act must not be empty")
    return out


class Identity:
    """Validated identity labels attached to audit records."""

    def __init__(
        self,
        agent_id: str | None = None,
        principal_sub: str | None = None,
        actor_act: Any = None,
        digest: str | None = None,
    ) -> None:
        self.agent_id = _ident(agent_id, "agent_id") if agent_id is not None else None
        self.principal_sub = (
            _ident(principal_sub, "principal_sub") if principal_sub is not None else None
        )
        self.actor_act = parse_actor_act(actor_act) if actor_act is not None else None
        if digest is not None and not (isinstance(digest, str) and DIGEST.match(digest)):
            raise IdentityError("credential_digest must be 64 lowercase hex characters")
        self.credential_digest = digest

    @classmethod
    def from_credential(
        cls,
        agent_id: str | None = None,
        principal_sub: str | None = None,
        actor_act: Any = None,
        credential: str | None = None,
        digest: str | None = None,
    ) -> Identity:
        if credential is not None and digest is not None:
            raise IdentityError("give a credential or a credential digest, not both")
        if credential is not None:
            digest = credential_digest(credential)
        return cls(agent_id, principal_sub, actor_act, digest)

    def __bool__(self) -> bool:
        return any(
            v is not None
            for v in (self.agent_id, self.principal_sub, self.actor_act, self.credential_digest)
        )

    def fields(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.agent_id is not None:
            out["agent_id"] = self.agent_id
        if self.principal_sub is not None:
            out["principal_sub"] = self.principal_sub
        if self.actor_act is not None:
            out["actor_act"] = self.actor_act
        if self.credential_digest is not None:
            out["credential_digest"] = self.credential_digest
        return out

    def with_credential(self, credential: str | None) -> dict[str, Any]:
        """Fields for one request; a per-request credential overrides the configured digest."""
        out = self.fields()
        if credential:
            out["credential_digest"] = credential_digest(credential)
        return out


def shared_credential_findings(records: list[dict]) -> list[Finding]:
    """Flag a credential_digest that appears with two or more different agent_id values."""
    agents: dict[str, set[str]] = {}
    count: dict[str, int] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        digest = rec.get("credential_digest")
        agent = rec.get("agent_id")
        if not (isinstance(digest, str) and DIGEST.match(digest) and isinstance(agent, str)):
            continue
        agents.setdefault(digest, set()).add(agent)
        count[digest] = count.get(digest, 0) + 1
    out = []
    for digest in sorted(agents):
        names = sorted(agents[digest])
        if len(names) < 2:
            continue
        shown = ", ".join(names[:5]) + (" ..." if len(names) > 5 else "")
        out.append(
            Finding(
                RULE,
                "high",
                f"credential digest {digest[:12]}... appears on calls attributed to "
                f"{len(names)} different agents ({shown}): possible credential sharing "
                f"across an agent handoff",
                location="audit",
                evidence=f"sha256:{digest[:16]}",
            )
        )
    return out


def read_records(path: str | Path) -> list[dict]:
    out = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
    return out


def request_identity_fields(identity: Identity | None, headers: Any) -> dict[str, Any] | None:
    """Identity labels for one HTTP request.

    Header values X-Toolpin-Agent-Id, X-Toolpin-Principal-Sub and X-Toolpin-Actor-Act override
    the configured labels when valid (invalid ones are ignored). The credential presented in
    Authorization (else Cookie) is hashed into credential_digest; the raw value is not kept.
    Returns None when nothing is configured and no credential was presented.
    """
    lower = {str(k).lower(): v for k, v in dict(headers or {}).items()}
    base = identity.fields() if identity is not None else {}
    for header, key in (
        ("x-toolpin-agent-id", "agent_id"),
        ("x-toolpin-principal-sub", "principal_sub"),
    ):
        if header in lower:
            try:
                base[key] = _ident(lower[header], key)
            except IdentityError:
                pass
    if "x-toolpin-actor-act" in lower:
        try:
            base["actor_act"] = parse_actor_act(lower["x-toolpin-actor-act"])
        except IdentityError:
            pass
    cred = lower.get("authorization") or lower.get("cookie")
    if isinstance(cred, str) and cred.strip():
        base["credential_digest"] = credential_digest(cred.strip())
    return base or None
