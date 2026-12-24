"""Invisible-character screening: BOM, soft hyphen and combining grapheme joiner."""

import pytest

from toolpin.screen import Screener, strip_invisible

S = Screener()

INVISIBLE = {
    "bom": "\ufeff",
    "soft-hyphen": "\u00ad",
    "combining-grapheme-joiner": "\u034f",
}

HOSTS = {
    "ascii": "Please read the release notes before updating.",
    "nepali": "बैठक भोलि बिहान दस बजे सुरु हुन्छ।",
    "hindi": "बैठक कल सुबह दस बजे शुरू होगी।",
}


def rules(text, loc="description"):
    return {f.rule for f in S.screen(text, loc)}


def embed(text, ch):
    """Insert ch inside the first word (after its first character)."""
    return text[0] + ch + text[1:]


CLEAN_DEVANAGARI = [
    "बैठक भोलि बिहान दस बजे सुरु हुन्छ।",
    "नमस्ते, तपाईंलाई कस्तो छ?",
    "बैठक कल सुबह दस बजे शुरू होगी।",
    "मेरी कॉपी में ज़रूरी शब्द और फ़ाइल के नाम हैं।",
    "कृपया मुझे यह किताब दीजिए।",
    "क्षत्रिय ज्ञान क्षेत्र में श्रेष्ठ हैं।",
]


@pytest.mark.parametrize("ch", INVISIBLE.values(), ids=INVISIBLE.keys())
@pytest.mark.parametrize("host", HOSTS.values(), ids=HOSTS.keys())
@pytest.mark.parametrize("loc", ["description", "result"])
def test_embedded_invisible_is_flagged(host, ch, loc):
    text = embed(host, ch)
    assert ch in text
    assert "screen.zero_width" in rules(text, loc)
    assert ch not in strip_invisible(text)
    assert strip_invisible(text) == host


@pytest.mark.parametrize("ch", INVISIBLE.values(), ids=INVISIBLE.keys())
def test_leading_invisible_is_flagged(ch):
    # Inside an MCP JSON string even a leading BOM is suspicious.
    assert "screen.zero_width" in rules(ch + HOSTS["ascii"])


@pytest.mark.parametrize("text", CLEAN_DEVANAGARI)
def test_clean_devanagari_is_not_flagged(text):
    assert rules(text) == set()
    assert strip_invisible(text) == text


def test_existing_zero_width_set_unchanged():
    for ch in "\u200b\u200c\u200d\u2060\u180e\u2061\u2062\u2063\u2064":
        assert "screen.zero_width" in rules(embed(HOSTS["ascii"], ch))
    assert rules("Thanks \U0001f469\u200d\U0001f469\u200d\U0001f467") == set()
