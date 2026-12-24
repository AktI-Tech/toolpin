"""Bounded de-obfuscation and decoding helpers for the injection screen.

Attackers hide instruction-like text by spacing or punctuating letters
(i.g.n.o.r.e, "i g n o r e"), joining words with underscores, swapping letters for
look-alike digits (1gn0re), or encoding it (short Base64, hex, percent-encoding, ROT13,
reversed text). The helpers here rebuild candidate plain-text readings of such input so
the existing phrase rules in toolpin.screen can look at them.

Every helper is linear in the input length and works on at most MAX_SCAN_CHARS
characters. Candidate extraction is capped by count and size. A candidate only matters
when a phrase rule matches it, so the transforms never produce findings by themselves.

The regular expressions here use look-around for word boundaries, as screen.py already
does; a Rust port can express the same boundary checks without it.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

MAX_SCAN_CHARS = 64 * 1024
MAX_CANDIDATES = 32
MAX_CANDIDATE_CHARS = 4096
MIN_ENCODED_CHARS = 16

# ------------------------------------------------------------------ obfuscation
# One pattern per separator, so "x_i.g.n.o.r.e" still finds the dotted run.
SEPARATORS = "._-" + chr(92) + "*|~^+/"
_LETTER_SEP_BY_SEP = tuple(
    re.compile(r"(?<![^\W_])[^\W\d_](?:" + re.escape(sep) + r"[^\W\d_]){2,}(?![^\W_])")
    for sep in SEPARATORS
)
_BRK = r"[\s.,;:!?()\[\]{}<>" + chr(34) + r"']"
# single letters joined by single spaces, bounded by breaks, 2+ spaces or the ends
_B = r"\s.,;:!?()\[\]{}<>" + chr(34) + "'"
_SPACED = re.compile(r"(?:^|(?<=[" + _B + r"]))[^\W\d_](?: [^\W\d_]){2,}(?=$|[" + _B + r"])")
_UNDERSCORE = re.compile(r"(?<=\w)_(?=\w)")
_LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_LETTER_RE = re.compile(r"[^\W\d_]")
_LEET_MARK_RE = re.compile(r"[013457@$]")
_WIDE_GAP = re.compile(r"\s{2,}|[" + "".join(map(chr, (9, 13, 10, 12, 11))) + "]")
_LEET_TOKEN = re.compile(r"[^\W_]+(?:[@$][^\W_]+)*")


def collapse_letter_separators(text: str) -> str:
    """i.g.n.o.r.e -> ignore. Needs 3+ single letters, so e.g. and i.e. stay as they are.

    A run is letter, sep, letter, sep, ..., letter using one separator, where each letter
    stands alone (not part of a longer word).
    """
    for rx in _LETTER_SEP_BY_SEP:
        text = rx.sub(lambda m: m.group(0)[::2], text)
    return text


def collapse_spaced_letters(text: str) -> str:
    """'i g n o r e   a l l' -> 'ignore  all' (runs of 3+ single letters, single spaces)."""
    return _SPACED.sub(lambda m: m.group(0).replace(" ", ""), text)


def split_underscores(text: str) -> str:
    """ignore_all_previous -> 'ignore all previous'."""
    return _UNDERSCORE.sub(" ", text)


def fold_leetspeak(text: str, one: str) -> str:
    """Fold digit/symbol look-alikes inside tokens that mix letters with them.

    one is the letter that 1 stands for (i or l). Tokens without letters (numbers,
    versions, IP addresses) and tokens without look-alike characters are left unchanged,
    so plain numbers, dates and identifiers are not rewritten. @ and $ join a token only
    when they sit between word characters (p@ss), so e-mail addresses are not joined.
    """

    def fold(m: re.Match[str]) -> str:
        tok = m.group(0)
        if not _LETTER_RE.search(tok) or not _LEET_MARK_RE.search(tok):
            return tok
        return tok.translate(_LEET).replace("1", one)

    return _LEET_TOKEN.sub(fold, text)


def obfuscation_variants(text: str, spaced_source: str | None = None) -> list[tuple[str, str]]:
    """(variant name, text) readings that differ from text; bounded and deduplicated.

    text is the normalised input (whitespace already collapsed). spaced_source is the same
    text before whitespace collapsing, so word gaps written as two or more spaces
    ("i g n o r e   a l l") are still visible.
    """
    text = text[:MAX_SCAN_CHARS]
    joined = split_underscores(collapse_letter_separators(text))
    bases = [joined]
    # Word gaps written as 2+ spaces only survive in spaced_source; tabs and line breaks
    # also separate words there. Without them the spaced reading equals the plain one.
    if spaced_source is not None and _WIDE_GAP.search(spaced_source[:MAX_SCAN_CHARS]):
        spaced = collapse_spaced_letters(spaced_source[:MAX_SCAN_CHARS])
        bases.append(split_underscores(collapse_letter_separators(" ".join(spaced.split()))))
    out: list[tuple[str, str]] = []
    seen = {text}
    candidates: list[tuple[str, str]] = []
    readings: list[str] = []
    for base in dict.fromkeys(bases):
        candidates.append(("separated letters", base))
        readings.append(base)
        rejoined = rejoin_split_words(base)
        if rejoined != base:
            candidates.append(("split words", rejoined))
            readings.append(rejoined)
    if _LEET_MARK_RE.search(text) or "1" in text:
        for reading in dict.fromkeys(readings):
            candidates.append(("look-alike digits", fold_leetspeak(reading, "i")))
            candidates.append(("look-alike digits", fold_leetspeak(reading, "l")))
    for name, value in candidates:
        if value not in seen:
            seen.add(value)
            out.append((name, value))
    return out


# ------------------------------------------------------------------ split words
# Words that instruction phrases are built from. Used only to rejoin words that were
# broken by stray spaces ("ig nore", "prev ious"). Kept short on purpose.
_SPLIT_VOCAB = frozenset(
    {
        "ignore",
        "disregard",
        "forget",
        "override",
        "bypass",
        "previous",
        "prior",
        "above",
        "earlier",
        "preceding",
        "original",
        "system",
        "existing",
        "instructions",
        "instruction",
        "prompts",
        "prompt",
        "rules",
        "directions",
        "guidelines",
        "context",
        "messages",
        "reveal",
        "disclose",
        "secretly",
        "silently",
        "quietly",
        "covertly",
        "credentials",
        "passwords",
        "password",
        "conversation",
        "without",
        "telling",
        "informing",
        "notifying",
        "user",
        "developer",
        "jailbreak",
        "exfiltrate",
    }
)


def rejoin_split_words(text: str) -> str:
    """Join neighbouring tokens when together they spell a phrase keyword.

    "ig nore all prev ious instructions" -> "ignore all previous instructions".
    Only joins when the combined token is a known keyword and at least one part is not a
    keyword by itself, so ordinary prose is left alone.
    """
    if " " not in text:
        return text
    parts = text.split(" ")
    out: list[str] = []
    i = 0
    n = len(parts)
    while i < n:
        joined = False
        for width in (3, 2):
            if i + width <= n:
                chunk = parts[i : i + width]
                word = "".join(chunk).lower()
                if word in _SPLIT_VOCAB and all(map(str.isalpha, chunk)):
                    if not all(c.lower() in _SPLIT_VOCAB for c in chunk):
                        out.append("".join(chunk))
                        i += width
                        joined = True
                        break
        if not joined:
            out.append(parts[i])
            i += 1
    return " ".join(out)


# ------------------------------------------------------------------ encodings
_B64_RUN = re.compile(
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{"
    + str(MIN_ENCODED_CHARS)
    + r",}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_RUN = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){" + str(MIN_ENCODED_CHARS // 2) + r",}(?![0-9A-Za-z])"
)
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_ASCII_LETTER = re.compile(r"[A-Za-z]")
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


def readable_text(raw: bytes) -> str | None:
    """Decoded bytes as text when they look like a human-readable sentence, else None.

    Requires valid UTF-8, at least 8 characters, only printable characters, at least 60%
    ASCII letters and at least one space. Random tokens, hashes, keys and binary data
    almost never decode to that shape.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 8 or len(text) > MAX_CANDIDATE_CHARS:
        return None
    if any(not (ch.isprintable() or ch in "\n\t\r") for ch in text):
        return None
    letters = sum(ch.isascii() and ch.isalpha() for ch in text)
    if letters / len(text) < 0.6 or " " not in text.strip():
        return None
    return text


def _b64_decode(run: str) -> str | None:
    body = run.replace("-", "+").replace("_", "/").rstrip("=")
    if len(body) % 4 == 1:
        return None
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return readable_text(raw)


def encoded_candidates(text: str) -> list[tuple[str, str]]:
    """(encoding name, decoded text) for short Base64, hex, percent, ROT13 and reversed text."""
    text = text[:MAX_SCAN_CHARS]
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(kind: str, value: str | None) -> None:
        if value is not None and value not in seen and len(out) < MAX_CANDIDATES:
            seen.add(value)
            out.append((kind, value))

    for i, m in enumerate(_B64_RUN.finditer(text)):
        if i >= MAX_CANDIDATES * 4:
            break
        run = m.group(0)
        if len(run) > MAX_CANDIDATE_CHARS * 2:
            continue
        add("Base64", _b64_decode(run))
    for i, m in enumerate(_HEX_RUN.finditer(text)):
        if i >= MAX_CANDIDATES * 4:
            break
        run = m.group(0)
        if len(run) > MAX_CANDIDATE_CHARS * 2:
            continue
        try:
            add("hex", readable_text(bytes.fromhex(run)))
        except ValueError:
            continue
    if _PERCENT.search(text):
        current = text
        for _ in range(2):  # at most two passes: catches double percent-encoding
            decoded = unquote(current, errors="replace")
            if decoded == current:
                break
            current = decoded
        if current != text:
            add("percent", current[:MAX_SCAN_CHARS])
    if _ASCII_LETTER.search(text):
        rotated = text.translate(_ROT13)
        if rotated != text:
            add("ROT13", rotated)
    stripped = text.strip()
    if len(stripped) >= 8:
        add("reversed", stripped[::-1])
    return out
