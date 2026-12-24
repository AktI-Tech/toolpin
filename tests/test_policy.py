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
