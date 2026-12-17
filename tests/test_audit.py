import json

from toolpin.audit import AuditLog, verify


def _write(path, n=4):
    log = AuditLog(path)
    for i in range(n):
        log.log("evt", owasp=["MCP08"], i=i)
    return path


def test_chain_verifies(tmp_path):
    p = _write(tmp_path / "a.jsonl")
    ok, n, msg = verify(p)
    assert ok and n == 4 and msg.startswith("OK")


def test_continues_chain_across_restarts(tmp_path):
    p = _write(tmp_path / "a.jsonl", 2)
    AuditLog(p).log("again")
    ok, n, _ = verify(p)
    assert ok and n == 3


def _lines(p):
    return p.read_text().splitlines()


def test_detects_modification(tmp_path):
    p = _write(tmp_path / "a.jsonl")
    lines = _lines(p)
    rec = json.loads(lines[1])
    rec["i"] = 99
    lines[1] = json.dumps(rec, sort_keys=True)
    p.write_text("\n".join(lines) + "\n")
    ok, _, msg = verify(p)
    assert not ok and "line 2" in msg


def test_detects_deletion_and_reorder(tmp_path):
    p = _write(tmp_path / "a.jsonl")
    lines = _lines(p)
    p.write_text("\n".join([lines[0], *lines[2:]]) + "\n")
    assert not verify(p)[0]
    p.write_text("\n".join([lines[1], lines[0], *lines[2:]]) + "\n")
    assert not verify(p)[0]


def test_secrets_are_redacted_in_log(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLog(p).log("call", arguments={"token": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"})
    text = p.read_text()
    assert "ghp_a1B2" not in text and "REDACTED:github_token" in text
    assert verify(p)[0]


def test_disabled_log_is_noop():
    assert AuditLog(None).log("x") is None
