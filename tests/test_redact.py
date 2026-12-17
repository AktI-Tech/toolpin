import pytest

from toolpin.redact import Redactor, luhn_ok, shannon_entropy

R = Redactor()


@pytest.mark.parametrize(
    "text,name",
    [
        ("key AKIAIOSFODNN7EXAMPLE end", "aws_access_key_id"),
        ("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_access_key"),
        ("token ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "github_token"),
        ("glpat-" + "abcdefghij1234567890", "gitlab_token"),
        ("xoxb-" + "1234567890-abcdefghij", "slack_token"),
        ("sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", "stripe_key"),
        ("AIza" + "SyA1234567890abcdefghijklmnopqrstuv", "google_api_key"),
        ("sk-proj-abcdefghijklmnopqrstuvwxyz123456", "sk_api_key"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJlLWV4YW1wbGU", "jwt"),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123", "bearer_token"),
        ("postgres://admin:s3cretPass@db.local/app", "url_credentials"),
        ("password = Xk9#mP2$vL7qR4", "generic_secret"),
        (
            "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
            "private_key",
        ),
        ("mail me: a.b@example.com", "email"),
        ("ssn 123-45-6789", "us_ssn"),
        ("card 4111 1111 1111 1111", "credit_card"),
        ("call +1 415 555 0134", "phone_e164"),
    ],
)
def test_patterns(text, name):
    out, fs = R.redact_text(text)
    assert f"[REDACTED:{name}]" in out, out
    assert fs and all(f.owasp for f in fs)


@pytest.mark.parametrize(
    "text",
    [
        "password = changeme",  # low entropy, below threshold
        "commit 3f9c2a7d1e4b5a6c7d8e9f0a1b2c3d4e5f6a7b8c",
        "uuid 123e4567-e89b-12d3-a456-426614174000",
        "order 1234 5678 9012 3456",  # fails Luhn
        "version 1.2.3, port 8080",
    ],
)
def test_no_false_redaction(text):
    out, fs = R.redact_text(text)
    assert out == text and not fs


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
