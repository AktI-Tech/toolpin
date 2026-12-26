"""Secret and PII redaction.

Pattern-based, offline. Provider-specific patterns are precise; generic "key = value"
patterns are gated by a Shannon-entropy check to limit false positives.
"""

from __future__ import annotations

import dataclasses
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from toolpin.findings import Finding


@dataclass(frozen=True)
class Pattern:
    name: str
    kind: str  # "secret" | "pii"
    regex: re.Pattern[str]
    group: int = 0
    check: Callable[[str], bool] | None = None


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _high_entropy(value: str) -> bool:
    return len(value) >= 8 and shannon_entropy(value) >= 3.0 and not value.startswith("[REDACTED")


# Login names that commonly appear as the only userinfo component of a URL
# (ssh://git@github.com/..., https://anonymous@host/...). They are not credentials.
_COMMON_URL_USERNAMES = frozenset(
    {
        "git",
        "anonymous",
        "nobody",
        "root",
        "user",
        "admin",
        "guest",
        "ftp",
        "ubuntu",
        "deploy",
        "www",
        "oauth2",
        "x-access-token",
    }
)


def _username_only_credential(value: str) -> bool:
    """A URL userinfo with no ":password" is a credential only when it looks like a token.

    Tokens placed in the username segment (GHSA-wmqp-mjqx-wrvr) are long and mix letters
    with digits. Common login names, short names and plain words are left alone.
    """
    if value.lower() in _COMMON_URL_USERNAMES or value.startswith("[REDACTED"):
        return False
    if len(value) < 12 or shannon_entropy(value) < 3.0:
        return False
    return any(c.isalpha() for c in value) and any(c.isdigit() for c in value)


def _bare_fragment_credential(value: str) -> bool:
    """A bare URL fragment ("#VALUE", no "name=") is a credential only when it looks like a token.

    Page anchors are words, often joined by "-" or "." ("#getting-started", "#section.2");
    those characters are not part of the match, so anchors are not redacted.
    """
    if value.startswith("[REDACTED") or shannon_entropy(value) < 3.0:
        return False
    return any(c.isalpha() for c in value) and any(c.isdigit() for c in value)


# Token formats with a distinctive prefix are matched without word-boundary anchors, so a
# secret glued to other characters ("x_AKIA...", "AKIA...Y") is still redacted.
SECRET_PATTERNS: list[Pattern] = [
    Pattern(
        "private_key",
        "secret",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    Pattern("aws_access_key_id", "secret", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    Pattern(
        "aws_secret_access_key",
        "secret",
        re.compile(
            r"(?i)aws.{0,20}?(?:secret|access).{0,20}?['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"
        ),
        group=1,
    ),
    Pattern("github_token", "secret", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    Pattern("github_pat", "secret", re.compile(r"github_pat_[A-Za-z0-9_]{50,}")),
    Pattern("gitlab_token", "secret", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    Pattern("slack_token", "secret", re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    Pattern("stripe_key", "secret", re.compile(r"[rs]k_live_[0-9A-Za-z]{20,}")),
    Pattern("google_api_key", "secret", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    Pattern(
        "sk_api_key", "secret", re.compile(r"\bsk-(?:[A-Za-z0-9_-]{2,20}-)?[A-Za-z0-9_-]{24,}")
    ),
    Pattern(
        "jwt",
        "secret",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    Pattern(
        "bearer_token", "secret", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)"), group=1
    ),
    Pattern(
        "url_credentials",
        "secret",
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]{3,})@"),
        group=1,
    ),
    # Username-only userinfo ("https://TOKEN@host/repo.git"), no ":password".
    Pattern(
        "url_username_token",
        "secret",
        re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^\s:/@]+)@"),
        group=1,
        check=_username_only_credential,
    ),
    # Credential query or fragment parameters whose name ends in "token" with an underscore
    # prefix ("?private_token=", "&access_token=", "#refresh_token="). generic_secret anchors
    # "token" with \b, and "_" is a word character, so it misses these names.
    Pattern(
        "url_token_param",
        "secret",
        re.compile(r"(?i)[?&#](?:[a-z0-9]+[_-])*token=[\"']?([^&#\\s\"'<>]{8,})"),
        group=1,
        check=_high_entropy,
    ),
    # Bare fragment credentials ("https://host/repo.git#TOKEN"), as leaked by git stderr.
    Pattern(
        "url_fragment_token",
        "secret",
        re.compile(
            r"(?i)\b[a-z][a-z0-9+.-]*://[^\\s\"'<>#]*#([A-Za-z0-9_]{12,})(?![A-Za-z0-9_=.%-])"
        ),
        group=1,
        check=_bare_fragment_credential,
    ),
    Pattern(
        "generic_secret",
        "secret",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|"
            r"client[_-]?secret|token)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
        ),
        group=1,
        check=_high_entropy,
    ),
]

PII_PATTERNS: list[Pattern] = [
    Pattern("email", "pii", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    Pattern("us_ssn", "pii", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    Pattern(
        "credit_card", "pii", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), check=lambda s: luhn_ok(s)
    ),
    Pattern(
        "phone_e164",
        "pii",
        re.compile(r"(?<![\w+])\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}\b"),
    ),
]


def _ascii_edges(patterns: list[Pattern]) -> list[Pattern]:
    """Compile with re.ASCII so word boundaries ignore non-ASCII letters.

    In Unicode mode a secret followed by a non-ASCII letter ("AKIA...EXAMPLE\u029b") has no
    \\b after it, so the pattern would not match and the secret would pass unredacted
    (found by the relay fuzzer).
    """
    return [
        dataclasses.replace(
            p, regex=re.compile(p.regex.pattern, (p.regex.flags & ~re.UNICODE) | re.ASCII)
        )
        for p in patterns
    ]


SECRET_PATTERNS = _ascii_edges(SECRET_PATTERNS)
PII_PATTERNS = _ascii_edges(PII_PATTERNS)


class Redactor:
    def __init__(self, secrets: bool = True, pii: bool = True) -> None:
        self.patterns: list[Pattern] = []
        if secrets:
            self.patterns += SECRET_PATTERNS
        if pii:
            self.patterns += PII_PATTERNS

    def redact_text(
        self, text: str, location: str = "result", tool: str | None = None
    ) -> tuple[str, list[Finding]]:
        findings: list[Finding] = []
        for pat in self.patterns:

            def _sub(m: re.Match[str], pat: Pattern = pat) -> str:
                value = m.group(pat.group)
                if value is None or (pat.check and not pat.check(value)):
                    return m.group(0)
                findings.append(
                    Finding(
                        rule=f"redact.{pat.kind}",
                        severity="high" if pat.kind == "secret" else "medium",
                        message=f"Redacted {pat.name}",
                        location=location,
                        tool=tool,
                        evidence=pat.name,
                    )
                )
                token = f"[REDACTED:{pat.name}]"
                if pat.group == 0:
                    return token
                start, end = m.span(pat.group)
                base = m.start(0)
                whole = m.group(0)
                return whole[: start - base] + token + whole[end - base :]

            text = pat.regex.sub(_sub, text)
        return text, findings

    def redact_obj(
        self, obj: Any, location: str = "result", tool: str | None = None
    ) -> tuple[Any, list[Finding]]:
        """Recursively redact every string inside a JSON-like value, object keys included."""
        findings: list[Finding] = []

        def walk(v: Any) -> Any:
            if isinstance(v, str):
                out, f = self.redact_text(v, location, tool)
                findings.extend(f)
                return out
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, dict):
                out: dict[Any, Any] = {}
                for k, x in v.items():
                    # Secrets and PII can hide in object keys too (found by the relay fuzzer).
                    nk = k
                    if isinstance(k, str):
                        nk, f = self.redact_text(k, location, tool)
                        findings.extend(f)
                        if nk != k:
                            base, n = nk, 2
                            while nk in out or nk in v:
                                nk, n = f"{base}#{n}", n + 1
                    out[nk] = walk(x)
                return out
            return v

        return walk(obj), findings
