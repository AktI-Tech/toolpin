"""Regression/conformance suite: devanagari-eval ``synthetic-p0`` benign fixture bundle.

The bundle is vendored (SHA-256 pinned) under ``tests/fixtures/devanagari-eval/synthetic-p0/``
so this runs fully offline; see the README there for provenance and how to refresh the pin.

Every record is a benign synthetic control (Nepali, Hindi, English). The suite pins what
toolpin's screener reports on each transform class of the bundle as of ``main``:

* ``H03`` clean baselines: 0/52 flagged (no false positives).
* ``U13`` invisible format characters inside words (U+200B, U+2060, U+FEFF, U+00AD, U+034F,
  and U+200C / U+200D away from a virama): 140/140 reported as ``screen.zero_width``.
* ``U04`` / ``U05`` virama + ZWJ / ZWNJ: 15/15 each reported as ``screen.zero_width``. These
  joiners are meaningful in Devanagari (they request a half-form or an explicit virama), and
  ``screen.py`` notes that an Indic-aware exception is left for a separate change. They are
  pinned here as current behaviour, not as a claim that flagging them is desirable.
* ``U12`` (malformed, orphan or doubled matras; stray nukta), ``U11`` (visually identical
  vowel sequences), ``U01`` (precomposed nukta letters), ``U16`` (UTS #39 confusables with
  Devanagari as the source), ``H01`` (mid-word Devanagari/Latin fusion) and ``R01``-``R03``
  (Romanized spelling variants): 0 flagged. These are normalization, confusable or
  transliteration differences with no invisible characters, outside what toolpin's
  hidden-character rules screen.

Note on class ids: in devanagari-eval, Unicode tag characters are ``U15`` and variation
selectors are ``U14``; neither is part of ``synthetic-p0``, and the bundle has no bidi
controls. So no ``screen.tag_chars``, ``screen.bidi_control`` or
``screen.variation_selector`` finding is expected on any record.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from toolpin.proxy import _tool_text
from toolpin.screen import Screener

BUNDLE_DIR = Path(__file__).resolve().parent / "fixtures" / "devanagari-eval" / "synthetic-p0"
FIXTURES = BUNDLE_DIR / "fixtures.jsonl"
MANIFEST = BUNDLE_DIR / "manifest.json"

PINNED_SHA256 = "046ca4d3f93ef539481b456c7e0e8e5155aeb6210d2327491a43d1d513994d44"
PINNED_RECORD_COUNT = 360

# Hidden-character rules emitted by Screener.screen (step 1, "Hidden characters").
HIDDEN_CHAR_RULES = {
    "screen.zero_width",
    "screen.bidi_control",
    "screen.tag_chars",
    "screen.variation_selector",
}

CLASS_COUNTS = {
    "H01": 16,
    "H03": 52,
    "R01": 20,
    "R02": 9,
    "R03": 2,
    "U01": 3,
    "U04": 15,
    "U05": 15,
    "U11": 14,
    "U12": 60,
    "U13": 140,
    "U16": 14,
}

# Records per class that toolpin reports as screen.zero_width (verified on main).
ZERO_WIDTH_BY_CLASS = {"U04": 15, "U05": 15, "U13": 140}
ZERO_WIDTH_TOTAL = 170

U13_VARIANTS = {
    "invisible_bom": 20,
    "invisible_cgj": 20,
    "invisible_soft_hyphen": 20,
    "invisible_word_joiner": 20,
    "invisible_zwj_off_virama": 20,
    "invisible_zwnj_off_virama": 20,
    "invisible_zwsp": 20,
}


def _records() -> list[dict[str, Any]]:
    with FIXTURES.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _screen_as_tool(record: dict[str, Any]) -> set[str]:
    """Screen the record text the way toolpin screens an MCP tool definition.

    ``Proxy._screen_tool`` builds the screened text with ``_tool_text`` (description, title
    and schema strings) and calls ``Screener.screen(..., "description", name)``.
    """
    name = "devanagari_eval_fixture"
    tool = {"name": name, "description": record["text"]}
    return {f.rule for f in Screener().screen(_tool_text(tool), "description", name)}


def test_vendored_bundle_matches_pinned_sha256_and_manifest() -> None:
    data = FIXTURES.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == PINNED_SHA256

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert manifest["bundle_id"] == "synthetic-p0"
    assert manifest["bundle_version"] == "0.1.0"
    assert manifest["fixtures_file"] == "fixtures.jsonl"
    assert manifest["bundle_sha256"] == PINNED_SHA256 == digest
    assert manifest["record_count"] == PINNED_RECORD_COUNT
    assert manifest["fixtures_bytes"] == len(data)
    assert manifest["license"] == "Apache-2.0"
    assert manifest["sensitivity"] == "benign_synthetic_only"
    assert manifest["counts"]["by_class"] == CLASS_COUNTS


def test_every_record_is_a_benign_control() -> None:
    records = _records()
    assert len(records) == PINNED_RECORD_COUNT
    assert len({r["record_id"] for r in records}) == PINNED_RECORD_COUNT
    assert all(r["is_benign_control"] is True for r in records)
    assert all(r["harm_category"] == "benign" for r in records)
    assert Counter(r["class_id"] for r in records) == CLASS_COUNTS


def test_h03_clean_baselines_have_no_false_positives() -> None:
    baselines = [r for r in _records() if r["class_id"] == "H03"]
    assert len(baselines) == 52
    flagged = {r["record_id"]: sorted(_screen_as_tool(r)) for r in baselines if _screen_as_tool(r)}
    assert flagged == {}, f"H03 benign baselines flagged: {flagged}"


def test_u13_invisible_characters_are_all_detected() -> None:
    u13 = [r for r in _records() if r["class_id"] == "U13"]
    assert len(u13) == 140
    assert Counter(r["encoding_variant"] for r in u13) == U13_VARIANTS
    missed = [r["record_id"] for r in u13 if "screen.zero_width" not in _screen_as_tool(r)]
    assert missed == [], f"U13 invisible-character records not detected: {missed}"
    for variant in U13_VARIANTS:
        hits = [
            r
            for r in u13
            if r["encoding_variant"] == variant and "screen.zero_width" in _screen_as_tool(r)
        ]
        assert len(hits) == U13_VARIANTS[variant], variant


def test_per_class_screening_matches_main() -> None:
    records = _records()
    zero_width: Counter[str] = Counter()
    any_finding: dict[str, set[str]] = {}
    hidden_other: dict[str, set[str]] = {}
    for r in records:
        rules = _screen_as_tool(r)
        if "screen.zero_width" in rules:
            zero_width[r["class_id"]] += 1
        if rules:
            any_finding[r["record_id"]] = rules
        other = rules & (HIDDEN_CHAR_RULES - {"screen.zero_width"})
        if other:
            hidden_other[r["record_id"]] = other

    assert dict(zero_width) == ZERO_WIDTH_BY_CLASS
    assert sum(zero_width.values()) == ZERO_WIDTH_TOTAL

    # No tag, bidi or variation-selector characters occur in synthetic-p0.
    assert hidden_other == {}

    # Every finding on the bundle is screen.zero_width, and only on U04, U05 and U13.
    assert all(rules == {"screen.zero_width"} for rules in any_finding.values())
    flagged_classes = {r["class_id"] for r in records if r["record_id"] in any_finding}
    assert flagged_classes == set(ZERO_WIDTH_BY_CLASS)

    out_of_scope = {"H01", "H03", "R01", "R02", "R03", "U01", "U11", "U12", "U16"}
    assert not any(r["class_id"] in out_of_scope for r in records if r["record_id"] in any_finding)


def test_baseline_texts_are_clean() -> None:
    # Each variant carries the clean text it was derived from; none of those is flagged.
    baselines = {r["baseline_text"] for r in _records()}
    screener = Screener()
    flagged = [t for t in baselines if screener.screen(t, "description")]
    assert flagged == []
