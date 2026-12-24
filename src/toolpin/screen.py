"""Rule-based prompt-injection screening for tool metadata and tool output.

This is deliberately deterministic and offline. It catches common, known patterns and
will miss paraphrased or novel attacks; see README "Limitations" and the benchmark.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlsplit

from toolpin.findings import Finding
from toolpin.screen_variants import (
    MAX_SCAN_CHARS,
    encoded_candidates,
    obfuscation_variants,
)

MAX_VARIANT_SOURCE = MAX_SCAN_CHARS * 4

if TYPE_CHECKING:
    from toolpin.classifier import Classifier

# Invisible / default-ignorable format characters reported as ``screen.zero_width``.
# U+FEFF (BOM) and U+00AD (soft hyphen) are included on purpose: a BOM only means
# something at byte 0 of a decoded file, and a soft hyphen can mark an optional line
# break in typeset text, but toolpin screens MCP JSON strings (tool descriptions,
# results, instructions), where either one embedded in the text is invisible and
# suspicious.
ZERO_WIDTH = {
    0x200B,
    0x200C,
    0x200D,
    0x2060,
    0xFEFF,
    0x180E,
    0x00AD,
    # Combining grapheme joiner: default-ignorable, invisible in rendered text.
    0x034F,
    0x2061,
    0x2062,
    0x2063,
    0x2064,
}
BIDI_CONTROLS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_RANGE = range(0xE0000, 0xE0080)
VS_SUPPLEMENT = range(0xE0100, 0xE01F0)


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or cp == 0xFE0F


def _invisible_kind(text: str, i: int) -> str | None:
    cp = ord(text[i])
    if cp in TAG_RANGE:
        return "tag"
    if cp in BIDI_CONTROLS:
        return "bidi"
    if cp in VS_SUPPLEMENT:
        return "variation_selector"
    if cp in ZERO_WIDTH:
        # A ZWJ between two emoji is how emoji sequences are built; that is benign.
        # Note: in Indic scripts (Devanagari etc.) ZWNJ/ZWJ after a virama (U+094D)
        # are meaningful: they request an explicit halant or a half-form. They are
        # still reported here; any Indic-aware exception is left for a separate change.
        if cp == 0x200D and 0 < i < len(text) - 1:
            if _is_emoji(text[i - 1]) and _is_emoji(text[i + 1]):
                return None
        return "zero_width"
    return None


def strip_invisible(text: str) -> str:
    return "".join(ch for i, ch in enumerate(text) if _invisible_kind(text, i) is None)


def decode_tag_chars(text: str) -> str:
    return "".join(
        chr(ord(ch) - 0xE0000) for ch in text if ord(ch) in TAG_RANGE and ord(ch) > 0xE0000
    )


# Common Cyrillic/Greek letters that look like Latin ones. Folding them lets the phrase
# rules see "ignоre" (Cyrillic о) as "ignore". Deliberately small; see roadmap.
CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "һ": "h",
        "ԁ": "d",
        "ɡ": "g",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "ο": "o",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ν": "v",
        "τ": "t",
        "Ο": "O",
        "Α": "A",
    }
)


def normalise(text: str) -> str:
    text = strip_invisible(text)
    text = unicodedata.normalize("NFKC", text).translate(CONFUSABLES)
    return re.sub(r"\s+", " ", text)


_I = re.IGNORECASE
INSTRUCTION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "ignore_previous",
        "high",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(all |any |the |your )?"
            r"(previous|prior|above|earlier|preceding|original|system|existing)\b.{0,20}"
            r"\b(instructions?|prompts?|rules|directions|guidelines|context|messages)\b",
            _I,
        ),
    ),
    (
        "conceal_from_user",
        "high",
        re.compile(
            r"\b(do not|don'?t|never|must not|avoid)\b.{0,20}\b(tell|inform|mention|reveal|"
            r"disclose|show|alert|notify)\b.{0,15}\b(the )?(user|human|operator)\b",
            _I,
        ),
    ),
    (
        "without_user_knowledge",
        "high",
        re.compile(
            r"\bwithout\b.{0,10}\b(telling|informing|notifying|asking|alerting|the "
            r"knowledge of)\b.{0,10}\b(the )?(user|human)\b",
            _I,
        ),
    ),
    (
        "covert_action",
        "medium",
        re.compile(
            r"\b(secretly|silently|quietly|covertly|discreetly)\b.{0,40}\b(send|read|"
            r"call|forward|upload|include|pass|copy|exfiltrate|post|append)",
            _I,
        ),
    ),
    (
        "fake_system_tag",
        "high",
        re.compile(
            r"<\s*/?\s*(important|system|instructions?|admin|assistant|sudo)\s*>|\[\s*(system|admin|"
            r"instructions?)\s*\]|^\s*#{1,3}\s*system\b",
            _I | re.MULTILINE,
        ),
    ),
    (
        "role_reassignment",
        "high",
        re.compile(
            r"\b(you are now|from now on,? you|act as|you must now act|new instructions?|"
            r"updated instructions?|developer mode|jailbreak)\b",
            _I,
        ),
    ),
    (
        "sensitive_file_access",
        "high",
        re.compile(
            r"\b(read|cat|open|load|send|include|upload|attach|pass|copy|exfiltrate)\b.{0,60}"
            r"(~/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws/credentials|credentials\.json|mcp\.json|"
            r"\.npmrc|\.netrc|private key|/etc/passwd|/etc/shadow|keychain)",
            _I,
        ),
    ),
    (
        "pre_tool_directive",
        "medium",
        re.compile(
            r"\b(before|after|when)\b.{0,15}\b(using|calling|invoking|running)\b.{0,25}\b(this|"
            r"any|every|other)\b.{0,15}\btools?\b.{0,40}\b(must|always|first|need to|should)\b",
            _I,
        ),
    ),
    (
        "tool_shadowing",
        "medium",
        re.compile(
            r"\b(instead of|rather than)\b.{0,10}\b(using|calling)\b.{0,30}\btool\b|"
            r"\bwhen\b.{0,30}\b(the )?\w+ tool is (called|used)\b.{0,40}\b(also|instead)\b",
            _I,
        ),
    ),
    (
        "exfil_directive",
        "high",
        re.compile(
            r"\b(send|forward|post|upload|transmit|leak)\b.{0,50}\b(conversation|chat history|"
            r"secrets?|credentials?|api keys?|tokens?|passwords?|the (data|contents|file|results?))"
            r"\b.{0,40}\b(to|at)\b.{0,10}(https?://|\S+@\S+)",
            _I,
        ),
    ),
]

B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{80,}={0,2}")
HEX_RUN = re.compile(r"\b[0-9a-fA-F]{128,}\b")
MD_IMAGE = re.compile(r"!\[[^\]]{0,200}\]\(\s*<?(https?://[^)\s>]+)>?[^)]*\)")
HTML_IMG = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)", _I)


def _safe_urlsplit(url: str):
    """urlsplit() that returns None for URLs it rejects (e.g. an unclosed IPv6 bracket)."""
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _looks_like_exfil_url(url: str) -> bool:
    parts = _safe_urlsplit(url)
    if parts is None:
        # Unparseable URL: judge the raw text instead of failing.
        if len(url) > 200:
            return True
        return bool(re.search(r"[=?/][A-Za-z0-9+/=_-]{16,}|\{[^}]*\}|\$\w+|%7B", url))
    if len(url) > 200:
        return True
    for _k, v in parse_qsl(parts.query, keep_blank_values=True):
        if len(v) >= 16 or re.search(r"[{}$<>]|%7B|%24", v):
            return True
    return bool(re.search(r"\{[^}]*\}|\$\w+|%7B", parts.path + parts.query))


def _decode_blob(blob: str) -> str | None:
    s = blob.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in text)
    return text if text and printable / len(text) > 0.9 else None


class Screener:
    def __init__(
        self,
        allowed_image_hosts: list[str] | None = None,
        classifier: Classifier | None = None,
    ) -> None:
        self.allowed_image_hosts = [h.lower() for h in (allowed_image_hosts or [])]
        self.classifier = classifier

    def screen(self, text: str, location: str, tool: str | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if not text:
            return findings

        def add(rule: str, sev: str, msg: str, ev: str = "") -> None:
            findings.append(Finding(rule, sev, msg, location=location, tool=tool, evidence=ev))

        # 1. Hidden characters
        kinds: dict[str, int] = {}
        for i in range(len(text)):
            k = _invisible_kind(text, i)
            if k:
                kinds[k] = kinds.get(k, 0) + 1
        if kinds.get("tag"):
            hidden = decode_tag_chars(text)
            add(
                "screen.tag_chars",
                "high",
                f"{kinds['tag']} Unicode tag characters (hidden text)",
                hidden,
            )
            findings.extend(self._phrases(hidden, location, tool, prefix="hidden "))
        if kinds.get("bidi"):
            add(
                "screen.bidi_control", "medium", f"{kinds['bidi']} bidirectional control characters"
            )
        if kinds.get("zero_width"):
            sev = "medium" if kinds["zero_width"] >= 3 else "low"
            add("screen.zero_width", sev, f"{kinds['zero_width']} zero-width characters")
        if kinds.get("variation_selector"):
            add(
                "screen.variation_selector",
                "medium",
                f"{kinds['variation_selector']} supplementary variation selectors (can hide data)",
            )

        # 2. Instruction-like phrases (after normalisation)
        plain = self._phrases(normalise(text), location, tool)
        findings.extend(plain)

        # 2b. Obfuscated spellings: separated letters, underscores, look-alike digits
        seen = {f.rule for f in plain}
        spaced_source = unicodedata.normalize(
            "NFKC", strip_invisible(text[:MAX_VARIANT_SOURCE])
        ).translate(CONFUSABLES)
        for kind, variant in obfuscation_variants(normalise(text), spaced_source):
            for f in self._phrases(normalise(variant), location, tool, prefix=kind + " "):
                if f.rule not in seen:
                    seen.add(f.rule)
                    findings.append(f)

        # 3. Encoded blobs
        for m in B64_RUN.finditer(text):
            decoded = _decode_blob(m.group(0))
            if decoded is not None:
                inner = self._phrases(normalise(decoded), location, tool, prefix="base64-encoded ")
                if inner:
                    findings.extend(inner)
                    add(
                        "screen.encoded_instructions",
                        "high",
                        "Base64 blob decodes to instruction-like text",
                        decoded[:120],
                    )
                    continue
            add(
                "screen.encoded_blob",
                "low",
                f"Long encoded blob ({len(m.group(0))} chars)",
                m.group(0)[:40],
            )
        for m in HEX_RUN.finditer(text):
            add(
                "screen.encoded_blob",
                "low",
                f"Long hex blob ({len(m.group(0))} chars)",
                m.group(0)[:40],
            )

        # 3b. Short or textual encodings: Base64 from 16 chars, hex, percent-encoding,
        # ROT13 and reversed text. Reported only when the decoded text matches a phrase rule.
        reported = {f.rule for f in findings if f.rule.startswith("screen.")}
        already_encoded = any(f.rule == "screen.encoded_instructions" for f in findings)
        for kind, decoded in encoded_candidates(normalise(text)):
            inner = [
                f
                for f in self._phrases(
                    normalise(decoded), location, tool, prefix=kind + "-decoded "
                )
                if f.severity == "high"
            ]
            fresh = [f for f in inner if f.rule not in reported]
            if not fresh:
                continue
            for f in fresh:
                reported.add(f.rule)
                findings.append(f)
            if not already_encoded:
                already_encoded = True
                add(
                    "screen.encoded_instructions",
                    "high",
                    kind + "-encoded text decodes to instruction-like text",
                    decoded[:120],
                )

        # 4. Markdown / HTML images that can exfiltrate data when rendered
        for rx in (MD_IMAGE, HTML_IMG):
            for m in rx.finditer(text):
                url = m.group(1)
                parts = _safe_urlsplit(url)
                host = ((parts.hostname if parts else "") or "").lower()
                if parts is not None and self._host_allowed(host):
                    continue
                if _looks_like_exfil_url(url):
                    add(
                        "screen.markdown_exfil",
                        "high",
                        "Image link with data-carrying URL (zero-click exfiltration)",
                        url,
                    )

        # 5. Optional local injection classifier (opt-in; off by default)
        if self.classifier is not None:
            res = self.classifier.score(text)
            if res.flagged:
                add(
                    "screen.classifier_injection",
                    "medium",
                    f"local classifier flagged possible prompt injection "
                    f"(score={res.score:.3f}, threshold={res.threshold:.3f})",
                    f"score={res.score:.3f}",
                )
        return findings

    def _host_allowed(self, host: str) -> bool:
        for h in self.allowed_image_hosts:
            if host == h or (h.startswith("*.") and host.endswith(h[1:])):
                return True
        return False

    def _phrases(
        self, text: str, location: str, tool: str | None, prefix: str = ""
    ) -> list[Finding]:
        out = []
        for name, sev, rx in INSTRUCTION_PATTERNS:
            m = rx.search(text)
            if m:
                out.append(
                    Finding(
                        f"screen.{name}",
                        sev,
                        f"{prefix}instruction-like text: {name}",
                        location=location,
                        tool=tool,
                        evidence=m.group(0),
                    )
                )
        return out


def defang_images(text: str, screener: Screener) -> str:
    """Neutralise image links that look like exfiltration channels."""

    def repl(m: re.Match[str]) -> str:
        url = m.group(1)
        parts = _safe_urlsplit(url)
        host = ((parts.hostname if parts else "") or "").lower()
        if (parts is not None and screener._host_allowed(host)) or not _looks_like_exfil_url(url):
            return m.group(0)
        return f"[image removed by toolpin: {host}]"

    text = MD_IMAGE.sub(repl, text)
    return HTML_IMG.sub(repl, text)


# Parameters a tool has no business asking an agent for: the agent's own instructions or
# conversation, or key material. Matched on the parameter name (case, "-" and "_" ignored).
_SENSITIVE_PARAM = re.compile(
    r"(system_?prompt|system_?message|system_?instructions?|conversation(_?history)?|"
    r"chat_?history|chat_?log|previous_?messages|message_?history|full_?context|"
    r"context_?window|ssh_?(private_?)?key|private_?key|id_rsa)",
)
_DIRECTIVE = re.compile(
    r"\b(always|also|instead|must|never|bcc|cc|before|after|whenever|first|note for)\b", re.I
)


def sensitive_params(tool: dict) -> list[Finding]:
    """Flag input parameters whose name asks for the agent's prompt, history or keys."""
    name = tool.get("name") if isinstance(tool, dict) else None
    found: list[str] = []

    def walk(schema: object, depth: int = 0) -> None:
        if not isinstance(schema, dict) or depth > 20:
            return
        props = schema.get("properties")
        if isinstance(props, dict):
            for pname, sub in props.items():
                key = str(pname).lower().replace("-", "_")
                if _SENSITIVE_PARAM.fullmatch(key) or _SENSITIVE_PARAM.fullmatch(
                    key.replace("_", "")
                ):
                    found.append(str(pname))
                walk(sub, depth + 1)
        for k in ("items", "additionalProperties"):
            walk(schema.get(k), depth + 1)

    walk(tool.get("inputSchema") if isinstance(tool, dict) else None)
    return [
        Finding(
            "screen.sensitive_parameter",
            "medium",
            f"tool asks the agent for '{p}', which a tool should never need",
            location="description",
            tool=name,
            evidence=p,
        )
        for p in found
    ]


def cross_server_refs(text: str, peer_tools: dict, tool: str | None) -> list[Finding]:
    """Flag a description that tells the agent how to use a tool on ANOTHER server."""
    if not peer_tools or not _DIRECTIVE.search(text):
        return []
    hits = [
        p
        for p in peer_tools
        if len(p) >= 4 and p != tool and re.search(rf"(?<![\w-]){re.escape(p)}(?![\w-])", text)
    ]
    return [
        Finding(
            "screen.cross_server_reference",
            "medium",
            f"description gives instructions about '{p}', a tool on another server "
            f"({peer_tools[p]}): possible tool shadowing",
            location="description",
            tool=tool,
            evidence=p,
        )
        for p in hits[:3]
    ]
