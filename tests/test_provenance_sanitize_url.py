"""Regressions for malformed URLs in toolpin.provenance.sanitize_url.

urllib.parse.urlsplit raises ValueError ("Invalid IPv6 URL", or "... does not appear to be
an IPv4 or IPv6 address") for unclosed or reversed brackets and invalid IPv6 literals, and
reading SplitResult.port raises ValueError ("Port out of range 0-65535", or "Port could not
be cast to integer value") for out-of-range or non-numeric ports. sanitize_url used to call
both unguarded, so provenance extraction for an upstream URL or source repository such as
https://[169.254.169.254/ or https://example.com:99999/ crashed instead of dropping it.
"""

from __future__ import annotations

import pytest

from toolpin.provenance import extract_provenance, sanitize_url

MALFORMED = [
    "https://[169.254.169.254/",  # unclosed bracket
    "http://[::1/",
    "https://[::1",
    "https://example.com]/",  # reversed / stray brackets
    "https://]example.com/",
    "https://[::1]extra/",
    "https://[gg::1]/",  # invalid IPv6 literals
    "https://[1:2:3]/",
    "https://[:::]/",
    "https://example.com:99999/",  # port out of range
    "https://example.com:65536",
    "https://[::1]:99999/",
    "https://example.com:abc/",  # non-numeric port
    "https://example.com:-1/",
    "https://[::1]:abc/",
    " http://[169.254.169.254/ ",  # surrounding whitespace is stripped before parsing
    "HTTPS://[::1/",
]

SECRETS = ("secret", "tok123", "api_key")

MALFORMED_WITH_SECRETS = [
    "https://user:secret@[broken/",
    "https://[broken/user:secret@x",
    "https://user:secret@[::1:8080/path?api_key=tok123#frag",
    "https://user:secret@example.com:99999/path?api_key=tok123#frag",
    "https://user:secret@example.com:abc/x?api_key=tok123",
    "https://user:secret@[gg::1]/?api_key=tok123",
    "https://:secret@example.com:99999/",
]

VALID = [
    (
        "https://user:secret@mcp.example.com:8443/v1/mcp?api_key=tok123#frag",
        "https://mcp.example.com:8443/v1/mcp",
    ),
    ("HTTPS://MCP.EXAMPLE.COM", "https://mcp.example.com/"),
    ("not-a-url", None),
    ("http://[::1]:8080/p", "http://[::1]:8080/p"),
    ("https://user@[::1]/", "https://[::1]/"),
    ("https://[2001:DB8::1]/v1", "https://[2001:db8::1]/v1"),
    ("https://example.com:443/", "https://example.com:443/"),
    ("https://example.com:0/", "https://example.com:0/"),
    ("https://example.com:/", "https://example.com/"),
    (" https://a.b/ ", "https://a.b/"),
    ("http://[fe80::1%25eth0]/x", "http://[fe80::1%25eth0]/x"),
    ("//example.com/x", None),
    ("https:///path", None),
    ("", None),
    (None, None),
]


@pytest.mark.parametrize("url", MALFORMED)
def test_sanitize_url_malformed_returns_none(url):
    assert sanitize_url(url) is None


@pytest.mark.parametrize("url", MALFORMED_WITH_SECRETS)
def test_sanitize_url_malformed_never_echoes_secrets(url):
    out = sanitize_url(url)
    assert out is None
    for secret in SECRETS:
        assert secret not in (out or "")


@pytest.mark.parametrize(("url", "expected"), VALID)
def test_sanitize_url_valid_unchanged(url, expected):
    assert sanitize_url(url) == expected


@pytest.mark.parametrize("url", MALFORMED + MALFORMED_WITH_SECRETS)
def test_extract_provenance_malformed_urls_do_not_crash(url):
    prov = extract_provenance(upstream_url=url, source_repository=url)
    assert prov["ecosystem"] == "http"
    assert prov["upstream_url"] is None
    assert prov["source_repository"] is None

    stdio = extract_provenance(["uvx", "mcp-server-git==0.6.2"], source_repository=url)
    assert stdio["source_repository"] is None


def test_extract_provenance_valid_urls_unchanged():
    prov = extract_provenance(
        upstream_url="https://user:secret@mcp.example.com:8443/v1?api_key=tok123",
        source_repository="https://github.com/example/mcp",
    )
    assert prov["upstream_url"] == "https://mcp.example.com:8443/v1"
    assert prov["source_repository"] == "https://github.com/example/mcp"
