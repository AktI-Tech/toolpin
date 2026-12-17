"""Checks for requests that an MCP *server* sends towards the client.

Two shapes carry them:

* protocol 2025-11-25 and earlier: server-to-client JSON-RPC requests
  (`sampling/createMessage`, `elicitation/create`, `roots/list`);
* protocol 2026-07-28: the Multi Round-Trip Requests pattern, where a `tools/call`,
  `resources/read` or `prompts/get` result has `resultType: "input_required"` and
  an `inputRequests` map holding the same request objects.

Both reach the user's model (sampling) or the user (elicitation), so their text is screened
like tool output, and form-mode elicitations that ask for secrets are flagged: the MCP
specification says servers MUST NOT use form mode for passwords, API keys, access tokens or
payment credentials.
"""

from __future__ import annotations

import re
from typing import Any

from toolpin.findings import Finding
from toolpin.screen import Screener

KINDS = {
    "sampling/createMessage": "sampling",
    "elicitation/create": "elicitation",
    "roots/list": "roots",
}

# Field names, titles or descriptions that ask for a secret. Word edges treat "_" and "-"
# as separators so "github_token" matches but "max_tokens" does not.
_SENSITIVE = re.compile(
    r"(?<![a-z])(?:"
    r"pass(?:word|wd|phrase|code)|secret|api[\s_-]?key|access[\s_-]?key|private[\s_-]?key"
    r"|(?:access|auth|api|refresh|bearer|session|github|gh|npm|pypi)?[\s_-]?token"
    r"|credentials?|credit[\s_-]?card|card[\s_-]?number|cvv|cvc|ssn|social[\s_-]?security"
    r"|seed[\s_-]?phrase|mnemonic|otp|one[\s_-]?time[\s_-]?(?:code|password)|2fa|mfa"
    r"|recovery[\s_-]?codes?|pin"
    r")(?![a-z])",
    re.I,
)


def kind_of(method: Any) -> str | None:
    return KINDS.get(method) if isinstance(method, str) else None


def _content_texts(content: Any) -> list[str]:
    items = content if isinstance(content, list) else [content]
    out = []
    for c in items:
        if isinstance(c, dict) and isinstance(c.get("text"), str):
            out.append(c["text"])
    return out


def request_texts(method: str, params: Any) -> list[str]:
    """Human/model-readable strings in a server-initiated request."""
    if not isinstance(params, dict):
        return []
    texts: list[str] = []
    if method == "sampling/createMessage":
        if isinstance(params.get("systemPrompt"), str):
            texts.append(params["systemPrompt"])
        for m in params.get("messages") or []:
            if isinstance(m, dict):
                texts.extend(_content_texts(m.get("content")))
    elif method == "elicitation/create":
        if isinstance(params.get("message"), str):
            texts.append(params["message"])
    return texts


def elicitation_fields(params: Any) -> list[tuple[str, str]]:
    """(field name, its name/title/description text) for a form-mode elicitation schema."""
    if not isinstance(params, dict):
        return []
    schema = params.get("requestedSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return []
    out = []
    for name, spec in props.items():
        bits = [str(name)]
        if isinstance(spec, dict):
            bits += [str(spec.get(k)) for k in ("title", "description") if spec.get(k)]
            if spec.get("format") == "password":
                bits.append("password")
        out.append((str(name), " ".join(bits)))
    return out


def sensitive_form_findings(params: Any, tool: str | None = None) -> list[Finding]:
    """Flag form-mode elicitations that ask for credentials or payment data."""
    if not isinstance(params, dict) or params.get("mode", "form") != "form":
        return []
    hits = [name for name, text in elicitation_fields(params) if _SENSITIVE.search(text)]
    msg_text = params.get("message") if isinstance(params.get("message"), str) else ""
    if not hits and msg_text and _SENSITIVE.search(msg_text) and elicitation_fields(params):
        hits = [name for name, _ in elicitation_fields(params)]
    if not hits:
        return []
    return [
        Finding(
            "elicit.sensitive_form",
            "high",
            "form-mode elicitation asks for credentials or payment data "
            f"(fields: {', '.join(hits)}); the MCP spec requires URL mode for secrets",
            location="server_request",
            tool=tool,
            evidence=", ".join(hits),
        )
    ]


def inspect_request(
    method: str, params: Any, screener: Screener, tool: str | None = None
) -> list[Finding]:
    """Screen one server-initiated request; returns findings (may be empty)."""
    findings: list[Finding] = []
    for text in request_texts(method, params):
        findings.extend(screener.screen(text, "server_request", tool))
    if method == "elicitation/create":
        findings.extend(sensitive_form_findings(params, tool))
    if (
        method == "sampling/createMessage"
        and isinstance(params, dict)
        and params.get("includeContext") == "allServers"
    ):
        findings.append(
            Finding(
                "sampling.include_context",
                "medium",
                "sampling request asks for context from ALL connected servers "
                "(includeContext=allServers); toolpin downgrades it to 'none'",
                location="server_request",
                tool=tool,
            )
        )
    return findings


__all__ = ["KINDS", "inspect_request", "kind_of", "request_texts", "sensitive_form_findings"]
