"""Host permission checks for .claude/settings.json in the client-config scanner."""

import json
from pathlib import Path

import pytest

from toolpin.cli import main
from toolpin.host_permissions import check_host_permissions, is_host_settings_path
from toolpin.scanner import configs_in_dir, discover, load_config, scan_configs

HARDENED = {
    "permissions": {
        "allow": ["Bash(npm run test:*)", "Bash(git status)", "Read(./src/**)"],
        "deny": ["Read(./.env)", "Read(./.env.*)"],
    }
}


def write(tmp_path: Path, data, name="settings.json") -> Path:
    d = tmp_path / ".claude"
    d.mkdir(exist_ok=True)
    p = d / name
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def rules_for(path: Path) -> list[str]:
    return sorted(f.rule for f in scan_configs([load_config(path)]))


def test_recognises_settings_paths():
    assert is_host_settings_path("proj/.claude/settings.json")
    assert is_host_settings_path("/home/u/.claude/settings.local.json")
    assert not is_host_settings_path("proj/settings.json")
    assert not is_host_settings_path("proj/.claude/other.json")


@pytest.mark.parametrize(
    ("allow", "rule", "severity"),
    [
        (["mcp__*"], "config.host_allow_wildcard_mcp", "high"),
        (["*"], "config.host_allow_wildcard_mcp", "high"),
        (["mcp__github__*"], "config.host_allow_wildcard_mcp", "medium"),
        (["Bash(*)"], "config.host_allow_shell_wildcard", "high"),
        (["Bash"], "config.host_allow_shell_wildcard", "high"),
        (["Bash(:*)"], "config.host_allow_shell_wildcard", "high"),
        (["Bash(curl:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(curl -X POST https://x.example)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(wget:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(nc:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(/usr/bin/curl:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(bash:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(sh:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(python3:*)"], "config.host_allow_risky_shell", "medium"),
        (["Bash(node *)"], "config.host_allow_risky_shell", "medium"),
    ],
)
def test_risky_allows(tmp_path, allow, rule, severity):
    p = write(tmp_path, {"permissions": {"allow": allow, "deny": ["Read(./.env.*)"]}})
    fs = [f for f in scan_configs([load_config(p)]) if f.rule == rule]
    assert len(fs) == 1
    assert fs[0].severity == severity
    assert allow[0] in fs[0].evidence


def test_specific_mcp_tool_is_not_a_wildcard(tmp_path):
    p = write(
        tmp_path,
        {"permissions": {"allow": ["mcp__github__get_issue"], "deny": ["Read(./.env.*)"]}},
    )
    assert "config.host_allow_wildcard_mcp" not in rules_for(p)


def test_hardened_settings_have_no_permission_findings(tmp_path):
    for name in ("settings.json", "settings.local.json"):
        p = write(tmp_path, HARDENED, name)
        assert not [r for r in rules_for(p) if r.startswith("config.host_")]


@pytest.mark.parametrize(
    "deny",
    [
        ["Read(./.env*)"],
        ["Read(.env)"],
        ["Read(**/.env*)"],
        ["Read(~/.env.*)"],
        ["Read(./**/.env)"],
    ],
)
def test_env_deny_variants_count(tmp_path, deny):
    p = write(tmp_path, {"permissions": {"allow": ["Bash(ls:*)"], "deny": deny}})
    assert "config.host_missing_env_deny" not in rules_for(p)


def test_missing_env_deny_is_low(tmp_path):
    p = write(tmp_path, {"permissions": {"allow": ["Bash(ls:*)"], "deny": ["Read(./secrets/**)"]}})
    fs = [f for f in scan_configs([load_config(p)]) if f.rule == "config.host_missing_env_deny"]
    assert len(fs) == 1 and fs[0].severity == "low"
    p2 = write(tmp_path, {"model": "x"}, "settings.local.json")
    assert "config.host_missing_env_deny" in rules_for(p2)


@pytest.mark.parametrize(
    "data",
    [
        {"permissions": []},
        {"permissions": "Bash(*)"},
        {"permissions": {"allow": "Bash(*)"}},
        {"permissions": {"allow": [1, None, {"a": 1}], "deny": {"x": 1}}},
        {"permissions": {"deny": "Read(.env)"}},
        {},
    ],
)
def test_malformed_permissions_do_not_crash(tmp_path, data):
    p = write(tmp_path, data)
    fs = scan_configs([load_config(p)])
    if "permissions" in data and not isinstance(data["permissions"], dict):
        assert "config.host_permissions_invalid" in {f.rule for f in fs}
    if isinstance(data.get("permissions"), dict) and not all(
        isinstance(v, list) for v in data["permissions"].values()
    ):
        assert "config.host_permissions_invalid" in {f.rule for f in fs}


def test_malformed_json_fails_closed(tmp_path, capsys):
    p = write(tmp_path, '{"permissions": {')
    rc = main(["scan", "--config", str(p)])
    out = capsys.readouterr().out
    assert rc == 2
    assert "config.invalid_json" in out
    assert "config.host_" not in out


def test_rule_text_is_redacted(tmp_path):
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    p = write(
        tmp_path,
        {"permissions": {"allow": ["Bash(curl -H Authorization:" + secret + ":*)"]}},
    )
    blob = json.dumps([f.to_dict() for f in scan_configs([load_config(p)])])
    assert secret not in blob


def test_non_claude_settings_file_is_not_checked(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"permissions": {"allow": ["Bash(*)"]}}), encoding="utf-8")
    assert not [r for r in rules_for(p) if r.startswith("config.host_")]


def test_dir_and_discover_include_settings(tmp_path, monkeypatch):
    write(tmp_path, HARDENED)
    write(tmp_path, HARDENED, "settings.local.json")
    names = sorted(p.name for p in configs_in_dir(tmp_path))
    assert names == ["settings.json", "settings.local.json"]
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    (home / ".claude" / "settings.json").write_text(json.dumps(HARDENED), encoding="utf-8")
    proj = tmp_path / "proj"
    proj.mkdir()
    found = discover(proj, home)
    assert home / ".claude" / "settings.json" in found
    assert load_config(home / ".claude" / "settings.json", False).scope == "user"
    assert load_config(tmp_path / ".claude" / "settings.json", False).scope == "project"


def test_cli_json_output_and_exit_code(tmp_path, capsys):
    p = write(tmp_path, {"permissions": {"allow": ["Bash(*)"], "deny": ["Read(./.env)"]}})
    rc = main(["scan", "--config", str(p), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["configs"][0]["format"] == "claude-settings"
    assert "config.host_allow_shell_wildcard" in {f["rule"] for f in out["findings"]}
    assert all(f["references"]["cwe"] for f in out["findings"])


def test_direct_api_ignores_non_dict():
    assert check_host_permissions("x/.claude/settings.json", ["not", "a", "dict"]) == []


def test_client_config_vectors_include_host_cases():
    root = Path(__file__).resolve().parent.parent
    vec = json.loads((root / "conformance" / "client-config.json").read_text(encoding="utf-8"))
    assert vec.get("host_permission_cases")


@pytest.mark.parametrize(
    "case",
    json.loads(
        (Path(__file__).resolve().parent.parent / "conformance" / "client-config.json").read_text(
            encoding="utf-8"
        )
    )["host_permission_cases"],
    ids=lambda c: c["id"],
)
def test_host_permission_vector(case, tmp_path):
    p = tmp_path / case["path"]
    p.parent.mkdir(parents=True, exist_ok=True)
    text = case["text"] if "text" in case else json.dumps(case["config"])
    p.write_text(text, encoding="utf-8")
    fs = scan_configs([load_config(p)])
    assert sorted({f.rule for f in fs}) == sorted(case["rules"]), case["id"]
    for rule, sev in case.get("severities", {}).items():
        assert {f.severity for f in fs if f.rule == rule} == {sev}, (case["id"], rule)
