import socket

import pytest

import toolpin.policy as policy_module
from toolpin.policy import Policy, PolicyError, parse_rate, path_allowed, url_host_allowed


def pol(**tools):
    return Policy.from_dict({"tools": tools})


def test_deny_and_default_deny():
    p = pol(run_shell={"allow": False})
    assert not p.check_call("run_shell", {}).allowed
    assert p.check_call("other", {}).allowed
    p2 = Policy.from_dict({"default": "deny", "tools": {"ok": {"allow": True}}})
    assert p2.check_call("ok", {}).allowed
    d = p2.check_call("nope", {})
    assert not d.allowed and d.findings[0].rule == "policy.tool_denied"
    assert "MCP02" in d.findings[0].owasp


@pytest.mark.parametrize(
    "path,ok",
    [
        ("/workspace/project/a.txt", True),
        ("/workspace/project", True),
        ("/workspace/project/../../etc/passwd", False),
        ("/workspace/projectX/a", False),
        ("relative/a.txt", False),
        ("/etc/shadow", False),
        ("/workspace/project/a\x00b", False),
    ],
)
def test_path_prefixes(path, ok):
    assert path_allowed(path, ["/workspace/project"]) is ok


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://docs.example.com/x", True),
        ("https://api.example.org/x", True),
        ("https://example.org/x", False),  # apex not covered by *.example.org
        ("https://docs.example.com.evil.net/", False),
        ("http://169.254.169.254/latest", False),
        ("file:///etc/passwd", False),
        ("https://user:pw@docs.example.com/", False),
        ("not a url", False),
    ],
)
def test_host_allowlist(url, ok):
    assert url_host_allowed(url, ["docs.example.com", "*.example.org"]) is ok


def test_regex_length_unknown_args():
    p = pol(
        send={
            "args": {"to": {"regex": r"[a-z]+@example\.com", "max_length": 30}},
            "deny_unknown_args": True,
        }
    )
    assert p.check_call("send", {"to": "bob@example.com"}).allowed
    assert p.check_call("send", {"to": "bob@evil.com"}).findings[0].rule == "policy.arg_regex"
    assert not p.check_call("send", {"to": "a" * 40 + "@example.com"}).allowed
    assert (
        p.check_call("send", {"to": "bob@example.com", "bcc": "x"}).findings[0].rule
        == "policy.arg_unknown"
    )
    assert not p.check_call("send", {"to": 5}).allowed


def test_confirm_flag():
    p = pol(send_email={"confirm": True})
    d = p.check_call("send_email", {})
    assert not d.allowed and d.findings[0].rule == "policy.confirm_required"
    assert "ASI09" in d.findings[0].owasp
    p.confirmed_tools = {"send_email"}
    assert p.check_call("send_email", {}).allowed


def test_rate_limit():
    p = pol(fetch={"rate_limit": "3/60s"})
    assert [p.check_call("fetch", {}).allowed for _ in range(4)] == [True, True, True, False]
    assert parse_rate("10/m") == (10, 60.0)
    assert parse_rate("100/h") == (100, 3600.0)
    with pytest.raises(PolicyError):
        parse_rate("lots")


def test_invalid_policy():
    with pytest.raises(PolicyError):
        Policy.from_dict({"default": "maybe"})
    with pytest.raises(PolicyError):
        Policy.from_dict({"screening": {"results": "nuke"}})
    with pytest.raises(PolicyError):
        Policy.from_dict({"tools": {"x": {"args": {"a": {"hostz": []}}}}})


def test_demo_policy_loads():
    from conftest import POLICY

    p = Policy.load(POLICY)
    assert not p.is_tool_allowed("run_shell")
    assert p.screen_results == "flag"


def _fake_resolver(mapping, calls):
    def resolve(host, port, *args, **kwargs):
        calls.append(host)
        if host not in mapping:
            raise socket.gaierror(-2, "Name or service not known")
        out = []
        for addr in mapping[host]:
            if ":" in addr:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, 0, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 0)))
        return out

    return resolve


def _dns_policy(resolve_dns=True):
    rule = {"hosts": ["docs.example.com", "*.example.org", "internal.example.com"]}
    if resolve_dns is not None:
        rule["resolve_dns"] = resolve_dns
    return pol(http_get={"args": {"url": rule}})


def test_resolve_dns_public_allowed_and_private_rejected(monkeypatch):
    calls = []
    monkeypatch.setattr(
        policy_module.socket,
        "getaddrinfo",
        _fake_resolver(
            {
                "docs.example.com": ["93.184.216.34"],
                "a.example.org": ["2606:2800:220:1:248:1893:25c8:1946"],
                "loop.example.org": ["127.0.0.1"],
                "meta.example.org": ["169.254.169.254"],
                "ten.example.org": ["10.0.0.1"],
                "six.example.org": ["::1"],
                "mapped.example.org": ["::ffff:127.0.0.1"],
                "mixed.example.org": ["93.184.216.34", "192.168.1.10"],
                "empty.example.org": [],
            },
            calls,
        ),
    )
    p = _dns_policy()
    assert p.check_call("http_get", {"url": "https://docs.example.com/x"}).allowed
    assert p.check_call("http_get", {"url": "https://a.example.org/x"}).allowed
    for host in (
        "loop.example.org",
        "meta.example.org",
        "ten.example.org",
        "six.example.org",
        "mapped.example.org",
        "mixed.example.org",  # any non-public answer denies
        "empty.example.org",
        "missing.example.org",  # DNS failure fails closed
    ):
        d = p.check_call("http_get", {"url": f"https://{host}/"})
        assert not d.allowed and d.findings[0].rule == "policy.arg_host", host
    # Allowlist still applies first: a host outside it is denied.
    assert not p.check_call("http_get", {"url": "https://evil.net/"}).allowed


def test_resolve_dns_default_false_performs_no_lookup(monkeypatch):
    calls = []
    monkeypatch.setattr(
        policy_module.socket,
        "getaddrinfo",
        _fake_resolver({"loop.example.org": ["127.0.0.1"]}, calls),
    )
    for setting in (None, False):
        p = _dns_policy(setting)
        assert p.check_call("http_get", {"url": "https://loop.example.org/"}).allowed
    assert calls == []
    assert url_host_allowed("https://loop.example.org/", ["*.example.org"])


def test_resolve_dns_literal_and_invalid_setting(monkeypatch):
    calls = []
    monkeypatch.setattr(policy_module.socket, "getaddrinfo", _fake_resolver({}, calls))
    p = pol(http_get={"args": {"url": {"hosts": ["127.0.0.1"], "resolve_dns": True}}})
    # Real resolver: an IP literal needs no DNS and is rejected as loopback.
    monkeypatch.undo()
    assert not p.check_call("http_get", {"url": "http://127.0.0.1/"}).allowed
    with pytest.raises(PolicyError):
        pol(http_get={"args": {"url": {"hosts": ["a.example"], "resolve_dns": "yes"}}})


def test_resolve_dns_changes_policy_digest_only_when_enabled():
    from toolpin.policydiff import policy_sha256

    assert policy_sha256(_dns_policy(None)) == policy_sha256(_dns_policy(False))
    assert policy_sha256(_dns_policy(None)) != policy_sha256(_dns_policy(True))
