"""Interactive confirmation: the yes/no elicitation form and the MRTR requestState token.

When a call needs a person's OK (a "confirm" tool, an annotation rule, or the session-taint
rules), toolpin asks through the client:

* 2025 clients that declared the elicitation capability get an `elicitation/create`
  request from toolpin itself; the call waits until they answer.
* 2026-07-28 clients get an `input_required` result (Multi Round-Trip Requests) whose
  `requestState` is a token minted here. The client retries the call with the person's
  answer and the token; toolpin verifies the token before it forwards anything.

The spec says servers must treat requestState as attacker-controlled. The token is
therefore authenticated with HMAC-SHA256 under a per-process random key and binds the
session (principal), the tool, a digest of the arguments, an expiry and a single-use nonce.

Token format (language-neutral, documented in docs/formats.md):

    toolpin.v1.<base64url(canonical JSON payload)>.<base64url(HMAC-SHA256)>

where the MAC covers the ASCII text "toolpin.v1.<payload part>".
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any

from toolpin.canonical import canonical_json, sha256_hex

TOKEN_PREFIX = "toolpin.v1."  # noqa: S105 (a format prefix, not a secret)
INPUT_KEY = "toolpin_confirm"  # the inputRequests key toolpin owns
TOKEN_TTL = 600.0


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def call_digest(name: str, arguments: Any) -> str:
    """Digest of a tool call (name and arguments) in canonical JSON."""
    return sha256_hex({"name": name, "arguments": arguments if arguments is not None else {}})


def owns(token: Any) -> bool:
    return isinstance(token, str) and token.startswith(TOKEN_PREFIX)


class ConfirmTokens:
    def __init__(self, key: bytes | None = None, ttl: float = TOKEN_TTL) -> None:
        self.key = key or secrets.token_bytes(32)
        self.ttl = ttl
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def _mac(self, body: str) -> str:
        return _b64(hmac.new(self.key, (TOKEN_PREFIX + body).encode(), hashlib.sha256).digest())

    def mint(self, principal: str, tool: str, digest: str, now: float | None = None) -> str:
        now = time.time() if now is None else now
        payload = {
            "v": 1,
            "p": principal,
            "t": tool,
            "d": digest,
            "exp": int(now + self.ttl),
            "n": secrets.token_hex(12),
        }
        body = _b64(canonical_json(payload).encode("utf-8"))
        return f"{TOKEN_PREFIX}{body}.{self._mac(body)}"

    def verify(
        self, token: Any, principal: str, tool: str, digest: str, now: float | None = None
    ) -> str | None:
        """None if the token is valid for this call (and consume it), else the reason."""
        now = time.time() if now is None else now
        if not owns(token):
            return "not a toolpin confirmation token"
        rest = token[len(TOKEN_PREFIX) :]
        if rest.count(".") != 1:
            return "malformed confirmation token"
        body, mac = rest.split(".")
        # Compare bytes: hmac.compare_digest raises TypeError on str values with non-ASCII
        # characters, and requestState is attacker-controlled. A non-ASCII mac can never
        # match the base64url signature toolpin mints.
        try:
            expected = self._mac(body).encode("ascii")
            claimed = mac.encode("utf-8", "surrogatepass")
        except UnicodeEncodeError:
            # A lone surrogate in the payload part cannot come from a minted token.
            return "confirmation token signature is invalid"
        if not hmac.compare_digest(expected, claimed):
            return "confirmation token signature is invalid"
        try:
            payload = json.loads(_unb64(body))
        except ValueError:
            return "malformed confirmation token"
        if not isinstance(payload, dict) or payload.get("v") != 1:
            return "unsupported confirmation token"
        if payload.get("p") != principal:
            return "confirmation token belongs to another session"
        if payload.get("t") != tool or payload.get("d") != digest:
            return "confirmation token was issued for a different call"
        exp = payload.get("exp")
        if not isinstance(exp, int) or exp < now:
            return "confirmation token expired"
        nonce = str(payload.get("n"))
        with self._lock:
            for n, e in list(self._used.items()):
                if e < now:
                    del self._used[n]
            if nonce in self._used:
                return "confirmation token was already used"
            self._used[nonce] = float(exp)
        return None


def preview(arguments: Any, limit: int = 600) -> str:
    text = json.dumps(arguments if arguments is not None else {}, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def confirm_form(tool: str, arguments: Any, reasons: list[str], modern: bool) -> dict:
    """Params of an elicitation/create form that asks one yes/no question."""
    why = "; ".join(reasons)
    params: dict[str, Any] = {
        "message": (
            f"[toolpin] Allow the call to '{tool}'? Reason: {why}. Arguments: "
            f"{preview(arguments)}. Only approve if you asked for this."
        ),
        "requestedSchema": {
            "type": "object",
            "properties": {
                "approve": {
                    "type": "boolean",
                    "title": f"Allow {tool}",
                    "description": "Yes runs the call once. No refuses it.",
                    "default": False,
                }
            },
            "required": ["approve"],
        },
    }
    if modern:
        params = {"mode": "form", **params}
    return params


def approved(result: Any) -> bool:
    """True only for an explicit accept with approve: true."""
    if not isinstance(result, dict) or result.get("action") != "accept":
        return False
    content = result.get("content")
    return isinstance(content, dict) and content.get("approve") is True


def supports_form_elicitation(capabilities: Any) -> bool:
    if not isinstance(capabilities, dict) or "elicitation" not in capabilities:
        return False
    el = capabilities.get("elicitation")
    # An empty object means form support (backwards compatible with 2025-06-18).
    return not el or (isinstance(el, dict) and "form" in el)
