from toolpin.redact import Redactor, luhn_ok, shannon_entropy

R = Redactor()


# Pattern and no-false-redaction cases live in conformance/redact.json.


def test_group_redaction_keeps_context():
    out, _ = R.redact_text("postgres://admin:s3cretPass@db.local/app")
    assert out.startswith("postgres://admin:") and "db.local" in out and "s3cretPass" not in out


def test_redact_obj_and_toggles():
    obj = {"a": ["x AKIAIOSFODNN7EXAMPLE"], "b": {"c": "bob@example.com"}, "n": 3}
    out, fs = R.redact_obj(obj)
    assert "AKIA" not in str(out) and "bob@" not in str(out) and out["n"] == 3
    assert len(fs) == 2
    out2, _ = Redactor(pii=False).redact_obj(obj)
    assert "bob@example.com" in str(out2)


def test_helpers():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert shannon_entropy("aaaa") == 0
