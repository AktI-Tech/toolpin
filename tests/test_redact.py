import pytest

from toolpin.redact import Redactor, luhn_ok, shannon_entropy

R = Redactor()
S = Redactor(pii=False)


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


# GHSA-wmqp-mjqx-wrvr: mcp-server-git echoed remote URLs whose credential sat in the
# username segment, the query or the fragment. Issue #37.


@pytest.mark.parametrize(
    ("text", "secret", "pattern"),
    [
        (
            "http://PROBETOKEN123456@127.0.0.1:9/repo.git",
            "PROBETOKEN123456",
            "url_username_token",
        ),
        (
            "fatal: could not read Password for "
            "'http://PROBETOKEN123@127.0.0.1:401/repo.git': terminal prompts disabled",
            "PROBETOKEN123",
            "url_username_token",
        ),
        (
            "ssh://PROBETOKEN123456@git.example.com/org/repo.git",
            "PROBETOKEN123456",
            "url_username_token",
        ),
        (
            "fatal: unable to access 'https://127.0.0.1:9/repo.git?private_token=PROBETOKEN123': "
            "Failed to connect",
            "PROBETOKEN123",
            "url_token_param",
        ),
        (
            "https://example.com/r.git?access_token=abcDEF123456xyz",
            "abcDEF123456xyz",
            "url_token_param",
        ),
        (
            "https://example.com/r.git?page=2&access_token=abcDEF123456xyz&sort=asc",
            "abcDEF123456xyz",
            "url_token_param",
        ),
        (
            "https://example.com/r.git?refresh_token=abcDEF123456xyz",
            "abcDEF123456xyz",
            "url_token_param",
        ),
        (
            "https://example.com/r.git#token=abcDEF123456xyz",
            "abcDEF123456xyz",
            "url_token_param",
        ),
        (
            "https://127.0.0.1:9/repo.git#PROBETOKEN123",
            "PROBETOKEN123",
            "url_fragment_token",
        ),
        (
            "fatal: unable to access 'https://127.0.0.1:9/repo.git#PROBETOKEN123': "
            "Failed to connect",
            "PROBETOKEN123",
            "url_fragment_token",
        ),
    ],
)
def test_url_credential_shapes_are_redacted(text: str, secret: str, pattern: str):
    for redactor in (R, S):
        out, fs = redactor.redact_text(text)
        assert secret not in out, out
        assert f"[REDACTED:{pattern}]" in out, out
        assert any(f.evidence == pattern and f.rule == "redact.secret" for f in fs)


def test_existing_url_password_and_prefixed_token_still_redacted():
    out, _ = S.redact_text("http://user:PW12345678@host/x")
    assert out == "http://user:[REDACTED:url_credentials]@host/x"
    out, fs = S.redact_text("token ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    assert "ghp_" not in out and any(f.evidence == "github_token" for f in fs)
    out, _ = S.redact_text("https://example.com/?api_key=abcDEF123456xyz")
    assert "abcDEF123456xyz" not in out


@pytest.mark.parametrize(
    "text",
    [
        "https://git@github.com/org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "mailto:alice@example.com",
        "contact alice@example.com",
        "https://anonymous@ftp.example.com/pub/file.txt",
        "https://user@example.com/home",
        "https://example.com/?page=2",
        "https://example.com/?sort=name&order=asc",
        "https://example.com/docs#getting-started",
        "https://example.com/docs#installation",
        "https://example.com/docs#user-content-abc123def456",
        "https://example.com/docs#section.2.overview",
        "https://example.com/?private_token=changeme",
    ],
)
def test_non_secret_urls_are_not_secret_redacted(text: str):
    out, fs = S.redact_text(text)
    assert out == text
    assert not fs


def test_pii_email_redaction_of_git_urls_is_unchanged():
    # With PII redaction on (the default), git@host is still treated as an email, as before.
    out, fs = R.redact_text("git@github.com:org/repo.git")
    assert out == "[REDACTED:email]:org/repo.git"
    assert [f.evidence for f in fs] == ["email"]
