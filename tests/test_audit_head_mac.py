"""Regressions for audit head receipts whose HMAC mac is not an ASCII hex string.

hmac.compare_digest raises TypeError when given str values containing non-ASCII
characters, so a receipt with a non-ASCII mac used to crash verify_head_receipt
instead of failing closed (found by the audit-head fuzz target).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

from toolpin import audit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def signed(tmp_path: Path):
    log_path = tmp_path / "a.jsonl"
    audit.AuditLog(log_path).log("tool_call", owasp=["MCP08"], tool="ping")
    receipt = audit.build_head_receipt(log_path, hmac_key=b"test-key")
    return log_path, receipt


def _verify(log_path: Path, receipt):
    return audit.verify_head_receipt(
        log_path, receipt, hmac_key=b"test-key", require_signature=True
    )


def test_valid_signed_head_receipt_still_verifies(signed):
    log_path, receipt = signed
    ok, findings = _verify(log_path, receipt)
    assert ok is True
    assert findings == []


def test_wrong_ascii_mac_fails_closed(signed):
    log_path, receipt = signed
    bad = copy.deepcopy(receipt)
    bad["signature"]["mac"] = "0" * 64
    ok, findings = _verify(log_path, bad)
    assert ok is False
    assert [f.rule for f in findings] == ["audit.head_invalid"]


@pytest.mark.parametrize(
    "mac",
    [
        "\u00e9" * 64,
        "sha256:\u00e9",
        "b\ufffd",
        "\u202e" + "a" * 63,
        "\U0001f512" * 8,
        "\ud800",  # lone surrogate from a JSON "\\ud800" escape
        "\ud800" + "a" * 63,
    ],
)
def test_non_ascii_mac_fails_closed_without_type_error(signed, mac):
    log_path, receipt = signed
    bad = copy.deepcopy(receipt)
    bad["signature"]["mac"] = mac
    ok, findings = _verify(log_path, bad)
    assert ok is False
    assert [f.rule for f in findings] == ["audit.head_invalid"]
    assert "signature verification failed" in findings[0].message


@pytest.mark.parametrize("mac", [None, 5, 1.5, True, ["a"], {"a": 1}, b"abc"])
def test_non_string_or_missing_mac_fails_closed(signed, mac):
    log_path, receipt = signed
    bad = copy.deepcopy(receipt)
    if mac is None:
        del bad["signature"]["mac"]
    else:
        bad["signature"]["mac"] = mac
    ok, findings = _verify(log_path, bad)
    assert ok is False
    assert "audit.head_invalid" in [f.rule for f in findings]


def test_non_ascii_mac_without_hmac_key_does_not_crash(signed):
    log_path, receipt = signed
    bad = copy.deepcopy(receipt)
    bad["signature"]["mac"] = "\u00e9" * 64
    ok, findings = audit.verify_head_receipt(log_path, bad)
    assert isinstance(ok, bool)
    assert isinstance(findings, list)


def test_fuzz_audit_head_non_ascii_mac_artifact_does_not_crash(signed):
    """Minimal replay of fuzzer crash input crash-14432-12 (target audit-head).

    The raw artifact was the target selector byte 0x12 followed by
    {"schema":"toolpin-audit-head/1","signature":{"alg":"hmac-sha256","mac":"ba\xc2"}};
    the harness decodes with errors="replace", turning the stray 0xc2 byte into U+FFFD.
    """
    sys.path.insert(0, str(ROOT / "fuzz"))
    try:
        import fuzz_toolpin
    finally:
        sys.path.remove(str(ROOT / "fuzz"))
    blob = b"\x12" + (
        b'{"schema":"toolpin-audit-head/1","signature":{"alg":"hmac-sha256","mac":"ba\xc2"}}'
    )
    assert fuzz_toolpin.TARGETS[blob[0] % len(fuzz_toolpin.TARGETS)] == "audit-head"
    fuzz_toolpin.TestOneInput(blob)  # must not raise

    log_path, _ = signed
    doc = json.loads(blob[1:].decode("utf-8", "replace"))
    assert doc["signature"]["mac"] == "ba\ufffd"
    ok, findings = _verify(log_path, doc)
    assert ok is False
    assert "audit.head_invalid" in [f.rule for f in findings]
