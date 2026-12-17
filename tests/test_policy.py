import pytest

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
