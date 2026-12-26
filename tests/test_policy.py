import socket

import pytest

import toolpin.policy as policy_module
from toolpin.policy import (
    Policy,
    PolicyError,
    parse_rate,
    path_allowed,
    url_host_allowed,
    url_host_resolves_public,
)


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


def _symlink_tree(tmp_path):
    allowed = tmp_path / "project"
    (allowed / "sub").mkdir(parents=True)
    (allowed / "a.txt").write_text("ok", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("s", encoding="utf-8")
    (allowed / "escape").symlink_to("/etc")
    (allowed / "escape_file").symlink_to(outside / "secret.txt")
    (allowed / "inside_link").symlink_to(allowed / "sub")
    alias = tmp_path / "alias"
    alias.symlink_to(allowed)
    (tmp_path / "projectX").mkdir()
    return allowed, alias


def test_path_symlink_escape_denied(tmp_path):
    allowed, _ = _symlink_tree(tmp_path)
    prefixes = [str(allowed)]
    assert not path_allowed(str(allowed / "escape" / "passwd"), prefixes)
    assert not path_allowed(str(allowed / "escape_file"), prefixes)
    # Non-existent file below a symlinked directory that leaves the prefix.
    assert not path_allowed(str(allowed / "escape" / "new" / "file.txt"), prefixes)
    p = pol(read_file={"args": {"path": {"path_prefixes": prefixes}}})
    d = p.check_call("read_file", {"path": str(allowed / "escape" / "shadow")})
    assert not d.allowed and d.findings[0].rule == "policy.arg_path"


def test_path_symlink_to_allowed_dir(tmp_path):
    allowed, alias = _symlink_tree(tmp_path)
    prefixes = [str(allowed)]
    # Symlink inside the prefix that points to another directory inside it.
    assert path_allowed(str(allowed / "inside_link" / "b.txt"), prefixes)
    # The allowed prefix itself reached through a symlink.
    assert path_allowed(str(alias / "a.txt"), prefixes)
    assert path_allowed(str(allowed / "a.txt"), [str(alias)])
    # Plain paths and not-yet-existing files inside the prefix stay allowed.
    assert path_allowed(str(allowed / "a.txt"), prefixes)
    assert path_allowed(str(allowed / "new" / "deep" / "f.txt"), prefixes)


def test_path_prefix_collision_after_resolution(tmp_path):
    allowed, _ = _symlink_tree(tmp_path)
    sibling = tmp_path / "projectX"
    (sibling / "link").symlink_to(allowed)
    assert not path_allowed(str(sibling / "a"), [str(allowed)])
    # A colliding sibling is denied even when its own name starts with the prefix.
    assert not path_allowed(str(sibling), [str(allowed)])
    # A symlink in the sibling that points into the allowed prefix is judged by its target.
    assert path_allowed(str(sibling / "link" / "a.txt"), [str(allowed)])
    (sibling / "out").symlink_to(tmp_path / "outside")
    assert not path_allowed(str(sibling / "out" / "secret.txt"), [str(allowed)])
    # A prefix that is itself a symlink to /etc allows what really lives in /etc.
    etc_alias = tmp_path / "etc_alias"
    etc_alias.symlink_to("/etc")
    assert path_allowed(str(etc_alias / "passwd"), [str(etc_alias)])
    assert not path_allowed(str(allowed / "escape" / "passwd"), [str(allowed)])


def test_path_symlink_loop_fails_closed_or_lexical(tmp_path):
    allowed = tmp_path / "project"
    allowed.mkdir()
    (allowed / "loop").symlink_to(allowed / "loop")
    path_allowed(str(allowed / "loop" / "x"), [str(allowed)])  # must not raise
    assert not path_allowed(str(allowed / "a\x00b"), [str(allowed)])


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


def test_resolve_dns_rejects_ipv6_forms_embedding_non_public_ipv4(monkeypatch):
    """Issue #38: opt-in resolve_dns uses validate_ip, so embedded forms are covered."""
    calls = []
    resolver = _fake_resolver(
        {
            "nat64.example.org": ["64:ff9b::169.254.169.254"],
            "siit.example.org": ["::ffff:0:127.0.0.1"],
            "compat.example.org": ["::10.0.0.1"],
            "nat64pub.example.org": ["64:ff9b::8.8.8.8"],
        },
        calls,
    )
    monkeypatch.setattr(policy_module.socket, "getaddrinfo", resolver)
    p = _dns_policy()
    for host in ("nat64.example.org", "siit.example.org", "compat.example.org"):
        d = p.check_call("http_get", {"url": f"https://{host}/"})
        assert not d.allowed and d.findings[0].rule == "policy.arg_host", host
    assert p.check_call("http_get", {"url": "https://nat64pub.example.org/"}).allowed
    assert url_host_resolves_public("https://nat64.example.org/", resolver) is False
    assert url_host_resolves_public("https://nat64pub.example.org/", resolver) is True
