"""A2A Agent Card validation, injection screening and canonical SHA-256 pinning (Stage 4).

Supports validating a local Agent Card JSON file or fetching one over HTTP(S) (opt-in,
guarded by http_proxy's explicit SSRF CIDR tables, no credentials sent, bounded size),
screening card & skill descriptions with toolpin's injection/collector screeners, and
pinning the canonical JSON SHA-256 digest in a language-neutral JSON pin file.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from toolpin.canonical import sha256_hex
from toolpin.collector import collector_instructions
from toolpin.findings import Finding
from toolpin.http_proxy import (
    OversizedError,
    SSRFBlockedError,
    UpstreamClient,
    _read_bounded_response,
    validate_upstream_url,
)
from toolpin.redact import Redactor
from toolpin.screen import Screener
from toolpin.session import DEFAULT_TRUST, check_server_id, check_trust

PIN_SCHEMA = "toolpin-a2a-pin/1"
MAX_CARD_BYTES = 1024 * 1024  # 1 MiB

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(api[_-]?key|token|secret|password|passwd|authorization|bearer|credential|private[_-]?key)$",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"^(?:${[^}]+}|$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGE_ME|REPLACE_ME|ENV:[A-Z0-9_]+|)$",
    re.IGNORECASE,
)
_AUTH_HEADER_PREFIX_RE = re.compile(r"^(?:bearer|basic|token|apikey)s+S{8,}$", re.IGNORECASE)


class A2AError(ValueError):
    """Raised when an A2A Agent Card or pin file cannot be read or fetched."""


def card_digest(card: dict[str, Any]) -> str:
    """Canonical SHA-256 hex digest of an A2A Agent Card."""
    return sha256_hex(card)


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip("[]").lower().rstrip(".")
    return h in _LOOPBACK_HOSTS or h.startswith("127.")


def _safe_urlsplit(url: str):
    """urlsplit() that returns None for URLs it rejects (e.g. an unclosed IPv6 bracket)."""
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _malformed_url_finding(u: str, *, allow_private: bool) -> list[Finding]:
    _parsed, err = validate_upstream_url(u, allow_private=allow_private)
    return [
        Finding(
            "a2a.insecure_url",
            "high",
            f"Agent Card URL blocked by SSRF guard: {err or 'malformed upstream URL'}",
            location="description",
        )
    ]


def _check_card_url(url: Any, *, allow_private: bool = False) -> list[Finding]:
    if not isinstance(url, str) or not url.strip():
        return [
            Finding(
                "a2a.invalid_card",
                "high",
                "Agent Card 'url' must be a non-empty string",
                location="description",
            )
        ]
    u = url.strip()
    parts = _safe_urlsplit(u)
    if parts is None:
        # urlsplit rejects malformed bracketed hosts (unclosed/reversed brackets, bad IPv6).
        # Fail closed with the same finding the SSRF guard reports for a malformed URL.
        return _malformed_url_finding(u, allow_private=allow_private)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return [
            Finding(
                "a2a.insecure_url",
                "high",
                f"Agent Card URL uses unsupported scheme '{scheme or '<none>'}'",
                location="description",
            )
        ]
    if scheme == "http" and not _is_loopback_host(parts.hostname):
        return [
            Finding(
                "a2a.insecure_url",
                "high",
                "Agent Card URL uses cleartext http:// for a non-loopback host",
                location="description",
            )
        ]
    # Enforce SSRF CIDR guard unless loopback or explicitly allow_private
    eff_allow_private = allow_private or _is_loopback_host(parts.hostname)
    parsed, err = validate_upstream_url(u, allow_private=eff_allow_private)
    if parsed is None:
        return [
            Finding(
                "a2a.insecure_url",
                "high",
                f"Agent Card URL blocked by SSRF guard: {err}",
                location="description",
            )
        ]
    return []


def _scan_secrets(obj: Any, redactor: Redactor, path: str = "") -> list[Finding]:
    findings: list[Finding] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            sub = f"{path}.{ks}" if path else ks
            if isinstance(v, str):
                _, rfs = redactor.redact_text(v, location="description")
                if rfs:
                    findings.append(
                        Finding(
                            "a2a.plaintext_secret",
                            "high",
                            f"plaintext secret detected in Agent Card field '{sub}'",
                            location="description",
                        )
                    )
                    continue
                if _SECRET_KEY_RE.search(ks):
                    sv = v.strip()
                    if len(sv) >= 8 and not _PLACEHOLDER_RE.match(sv):
                        findings.append(
                            Finding(
                                "a2a.plaintext_secret",
                                "high",
                                f"hardcoded credential value in Agent Card field '{sub}'",
                                location="description",
                            )
                        )
                        continue
                if _AUTH_HEADER_PREFIX_RE.match(v.strip()):
                    findings.append(
                        Finding(
                            "a2a.plaintext_secret",
                            "high",
                            f"plaintext authorization header value in Agent Card field '{sub}'",
                            location="description",
                        )
                    )
            else:
                findings.extend(_scan_secrets(v, redactor, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_secrets(item, redactor, f"{path}[{idx}]"))
    return findings


def validate_agent_card(card: Any, *, allow_private: bool = False) -> list[Finding]:
    """Validate structure, URL safety, secrets, and prompt-injection in an A2A Agent Card."""
    if not isinstance(card, dict):
        return [
            Finding(
                "a2a.invalid_card",
                "high",
                "Agent Card must be a JSON object",
                location="description",
            )
        ]

    findings: list[Finding] = []
    for req in ("name", "url", "version"):
        val = card.get(req)
        if not isinstance(val, str) or not val.strip():
            findings.append(
                Finding(
                    "a2a.invalid_card",
                    "high",
                    f"Agent Card missing required non-empty string field '{req}'",
                    location="description",
                )
            )
    if not isinstance(card.get("capabilities"), dict):
        findings.append(
            Finding(
                "a2a.invalid_card",
                "high",
                "Agent Card missing required object field 'capabilities'",
                location="description",
            )
        )
    skills = card.get("skills")
    if not isinstance(skills, list):
        findings.append(
            Finding(
                "a2a.invalid_card",
                "high",
                "Agent Card missing required array field 'skills'",
                location="description",
            )
        )
        skills = []

    if isinstance(card.get("url"), str) and card.get("url", "").strip():
        findings.extend(_check_card_url(card["url"], allow_private=allow_private))

    # Optional securitySchemes structural sanity check
    sec = card.get("securitySchemes")
    if sec is not None and not isinstance(sec, dict):
        findings.append(
            Finding(
                "a2a.invalid_card",
                "medium",
                "Agent Card 'securitySchemes' must be an object when present",
                location="description",
            )
        )

    # Plaintext secret check across the whole card (never echo raw secret values)
    redactor = Redactor()
    screener = Screener()
    findings.extend(_scan_secrets(card, redactor))

    # Screen card and skill descriptions/examples for injection & collector patterns
    card_desc = card.get("description")
    if isinstance(card_desc, str) and card_desc:
        findings.extend(screener.screen(card_desc, "description", card.get("name")))
        findings.extend(collector_instructions(card_desc, tool=card.get("name")))

    for idx, sk in enumerate(skills):
        if not isinstance(sk, dict):
            findings.append(
                Finding(
                    "a2a.invalid_card",
                    "high",
                    f"Agent Card skills[{idx}] must be an object",
                    location="description",
                )
            )
            continue
        sk_id = sk.get("id") or sk.get("name") or f"skill[{idx}]"
        if not isinstance(sk.get("id"), str) or not sk["id"].strip():
            findings.append(
                Finding(
                    "a2a.invalid_card",
                    "medium",
                    f"Agent Card skills[{idx}] missing non-empty 'id'",
                    location="description",
                )
            )
        if not isinstance(sk.get("name"), str) or not sk["name"].strip():
            findings.append(
                Finding(
                    "a2a.invalid_card",
                    "medium",
                    f"Agent Card skills[{idx}] missing non-empty 'name'",
                    location="description",
                )
            )
        sk_desc = sk.get("description")
        if isinstance(sk_desc, str) and sk_desc:
            findings.extend(screener.screen(sk_desc, "description", str(sk_id)))
            findings.extend(collector_instructions(sk_desc, tool=str(sk_id)))
        examples = sk.get("examples")
        if isinstance(examples, list):
            for ex in examples:
                if isinstance(ex, str) and ex:
                    findings.extend(screener.screen(ex, "description", str(sk_id)))
                    findings.extend(collector_instructions(ex, tool=str(sk_id)))

    return findings


def fetch_agent_card(
    url: str,
    *,
    allow_private: bool = False,
    timeout: float = 5.0,
    max_bytes: int = MAX_CARD_BYTES,
) -> dict[str, Any]:
    """Fetch an A2A Agent Card JSON from a URL with SSRF guards and no credentials."""
    parts = _safe_urlsplit(url)
    if parts is None:
        # Never crash on a malformed URL; reject it like any other blocked upstream.
        _parsed, err = validate_upstream_url(url, allow_private=allow_private)
        raise A2AError(f"failed to fetch Agent Card: {err or 'malformed upstream URL'}")
    eff_allow_private = allow_private or _is_loopback_host(parts.hostname)
    try:
        client = UpstreamClient(
            url,
            allow_private=eff_allow_private,
            timeout=timeout,
            max_redirects=0,
            upstream_auth=None,
        )
        up = client.open("GET", {"Accept": "application/json"}, None)
    except (SSRFBlockedError, ValueError, OSError) as exc:
        raise A2AError(f"failed to fetch Agent Card: {exc}") from exc
    try:
        if up.status != 200:
            raise A2AError(f"Agent Card fetch returned HTTP {up.status}")
        raw = _read_bounded_response(up.response, max_bytes)
    except OversizedError as exc:
        raise A2AError(f"Agent Card exceeds size limit ({max_bytes} bytes): {exc}") from exc
    finally:
        up.close()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise A2AError(f"Agent Card is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise A2AError("Agent Card JSON root must be an object")
    return doc


def load_card_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise A2AError(f"cannot read Agent Card file: {exc}") from exc
    if len(raw) > MAX_CARD_BYTES:
        raise A2AError(f"Agent Card file exceeds {MAX_CARD_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise A2AError(f"Agent Card file is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise A2AError("Agent Card JSON root must be an object")
    return doc


def default_agent_id(card: dict[str, Any]) -> str:
    raw = str(card.get("name") or "agent").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._:@/-]+", "-", raw).strip("-")
    return check_server_id(cleaned[:128] or "agent", "agent id")


def build_pin_entry(
    card: dict[str, Any],
    *,
    trust: str = DEFAULT_TRUST,
    actor_act: dict[str, Any] | None = None,
) -> dict[str, Any]:
    trust_tier = check_trust(trust)
    skills_summary = []
    for sk in card.get("skills") or []:
        if isinstance(sk, dict):
            skills_summary.append(
                {
                    "id": str(sk.get("id") or ""),
                    "name": str(sk.get("name") or ""),
                    "sha256": sha256_hex(sk),
                }
            )
    entry: dict[str, Any] = {
        "name": str(card.get("name") or ""),
        "url": str(card.get("url") or ""),
        "version": str(card.get("version") or ""),
        "sha256": card_digest(card),
        "trust": trust_tier,
        "pinned_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "skills": skills_summary,
    }
    if actor_act is not None:
        entry["actor_act"] = actor_act
    return entry


def load_pin_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {"schema": PIN_SCHEMA, "cards": {}}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise A2AError(f"cannot read A2A pin file: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != PIN_SCHEMA:
        raise A2AError(f"A2A pin file must have schema {PIN_SCHEMA!r}")
    if not isinstance(doc.get("cards"), dict):
        raise A2AError("A2A pin file 'cards' must be an object")
    return doc


def save_pin_file(path: str | Path, doc: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def pin_card(
    pin_doc: dict[str, Any],
    card: dict[str, Any],
    *,
    agent_id: str | None = None,
    trust: str = DEFAULT_TRUST,
    actor_act: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    aid = check_server_id(agent_id, "agent id") if agent_id else default_agent_id(card)
    entry = build_pin_entry(card, trust=trust, actor_act=actor_act)
    cards = dict(pin_doc.get("cards") or {})
    cards[aid] = entry
    updated = {"schema": PIN_SCHEMA, "cards": cards}
    return aid, updated


def diff_card_pin(
    card: dict[str, Any],
    pin_doc: dict[str, Any],
    *,
    agent_id: str | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Compare an A2A Agent Card against a pin document."""
    aid = check_server_id(agent_id, "agent id") if agent_id else default_agent_id(card)
    cards = pin_doc.get("cards") or {}
    pinned = cards.get(aid)
    live_sha = card_digest(card)
    if not isinstance(pinned, dict):
        f = Finding(
            "a2a.pin_missing",
            "medium",
            f"Agent Card '{aid}' is not pinned",
            location="lock",
            tool=aid,
        )
        return [f], {"agent_id": aid, "status": "missing", "live_sha256": live_sha}

    pinned_sha = pinned.get("sha256")
    if pinned_sha == live_sha:
        return [], {
            "agent_id": aid,
            "status": "unchanged",
            "sha256": live_sha,
            "trust": pinned.get("trust", DEFAULT_TRUST),
        }

    old_skills = {
        s.get("id"): s.get("sha256") for s in pinned.get("skills") or [] if isinstance(s, dict)
    }
    new_skills = {
        str(s.get("id") or ""): sha256_hex(s)
        for s in (card.get("skills") or [])
        if isinstance(s, dict)
    }
    added = sorted(set(new_skills) - set(old_skills))
    removed = sorted(set(old_skills) - set(new_skills))
    changed = sorted(k for k in set(new_skills) & set(old_skills) if new_skills[k] != old_skills[k])
    f = Finding(
        "a2a.pin_changed",
        "high",
        (
            f"Agent Card '{aid}' digest changed "
            f"(pinned {str(pinned_sha)[:12]} != live {live_sha[:12]})"
        ),
        location="lock",
        tool=aid,
    )
    return [f], {
        "agent_id": aid,
        "status": "changed",
        "pinned_sha256": pinned_sha,
        "live_sha256": live_sha,
        "skills_added": added,
        "skills_removed": removed,
        "skills_changed": changed,
    }
