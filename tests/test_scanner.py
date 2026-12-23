"""Stage 4: static MCP client-config scanner, entry pinning and live Host/Origin probes."""

from __future__ import annotations

import json
import os
import socket
import threading
from pathlib import Path

import pytest

from toolpin.cli import main
from toolpin.probe import resolve_target, run_probes
from toolpin.scanner import (
    build_client_config_pins,
    compare_client_config_pins,
    entry_fingerprint,
    load_config,
    scan_configs,
    schema_hygiene,
)

ROOT = Path(__file__).resolve().parent.parent
SECRET_ENV = "sk-" + "live-" + "Q7vZp2Lx9Rm4Tn8Wq1Ye6Uj3"
SECRET_HDR = "Bearer " + "Zx8Kp2Mv9Qr4Wt7Ly1Nb6Hs3Jd5F"
SECRET_ARG = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
SECRETS = (SECRET_ENV, SECRET_HDR.split()[1], SECRET_ARG)

FIXTURE = {
    "mcpServers": {
        "floaty": {
            "command": "npx",
            "args": ["-y", "some-mcp@latest"],
            "env": {"API_KEY": SECRET_ENV, "MODE": "prod"},
        },
        "py": {"command": "uvx", "args": ["mcp-server-git"]},
        "pinned-py": {"command": "uvx", "args": ["mcp-server-git==1.2.3"]},
        "container": {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/x/y:latest"]},
        "pinned-container": {
            "command": "docker",
            "args": ["run", "ghcr.io/x/y@sha256:" + "a" * 64],
        },
        "remote": {
            "type": "http",
            "url": "http://mcp.example.com/mcp",
            "headers": {"Authorization": SECRET_HDR},
        },
        "local": {"url": "http://127.0.0.1:9000/mcp", "headers": {"Authorization": SECRET_HDR}},
        "placeholder": {"command": "node", "args": ["s.js"], "env": {"TOKEN": "${MY_TOKEN}"}},
        "shell": {"command": "bash", "args": ["-c", "echo hi"]},
        "scoped": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},
        "relative": {"command": "./bin/server", "args": ["--token", SECRET_ARG]},
    }
}


def write_cfg(tmp_path: Path, data=None, name=".mcp.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data if data is not None else FIXTURE), encoding="utf-8")
    return p


def rules(findings):
    return [f.rule for f in findings]


def test_static_checks(tmp_path):
    cf = load_config(write_cfg(tmp_path))
    assert cf.error is None and cf.scope == "project"
    fs = scan_configs([cf])
    by_tool = {}
    for f in fs:
        by_tool.setdefault(f.tool, set()).add(f.rule)
    assert "config.project_scoped" in rules(fs)
    assert "config.floating_launcher" in by_tool["floaty"]
    assert "config.plaintext_secret" in by_tool["floaty"]
    assert "config.floating_launcher" in by_tool["py"]
    assert "pinned-py" not in by_tool
    assert "config.floating_launcher" in by_tool["container"]
    assert "pinned-container" not in by_tool
    assert {"config.plaintext_secret", "config.cleartext_credentials"} <= by_tool["remote"]
    assert "config.plaintext_secret" in by_tool["local"]
    assert "config.cleartext_credentials" not in by_tool["local"]
    assert "placeholder" not in by_tool
    assert "config.shell_wrapper" in by_tool["shell"]
    assert "scoped" not in by_tool
    assert "config.unsafe_command_path" in by_tool["relative"]
    assert "config.plaintext_secret" in by_tool["relative"]
    blob = json.dumps([f.to_dict() for f in fs])
    for s in SECRETS:
        assert s not in blob


def test_malformed_json_fails_closed(tmp_path, capsys):
    p = tmp_path / "mcp.json"
    p.write_text('{"mcpServers": {', encoding="utf-8")
    cf = load_config(p)
    assert cf.error and "malformed" in cf.error
    fs = scan_configs([cf])
    assert rules(fs) == ["config.invalid_json"]
    rc = main(["scan", "--config", str(p)])
    assert rc == 2
    assert "config.invalid_json" in capsys.readouterr().out


def test_jsonc_and_vscode_servers_format(tmp_path):
    p = tmp_path / "mcp.json"
    p.write_text(
        '{ // c\n "servers": {"v": {"type": "stdio", "command": "uvx", "args": ["x"],},}, }',
        encoding="utf-8",
    )
    cf = load_config(p)
    assert cf.error is None and cf.fmt == "servers" and [e.name for e in cf.entries] == ["v"]


def test_bad_shapes(tmp_path):
    cf = load_config(write_cfg(tmp_path, {"mcpServers": []}, "mcp.json"))
    assert cf.error
    cf = load_config(write_cfg(tmp_path, {"mcpServers": {"a": {"args": []}}}, "m2.json"))
    assert "config.invalid_entry" in rules(scan_configs([cf]))
    cf = load_config(write_cfg(tmp_path, [1, 2], "m3.json"))
    assert cf.error


def test_claude_json_projects_are_project_scoped(tmp_path):
    data = {
        "mcpServers": {"u": {"command": "node", "args": ["a.js"]}},
        "projects": {"/home/x/proj": {"mcpServers": {"p": {"command": "node", "args": ["b.js"]}}}},
    }
    cf = load_config(write_cfg(tmp_path, data, ".claude.json"))
    assert {e.name: e.scope for e in cf.entries} == {"u": "explicit", "/home/x/proj::p": "project"}
    assert "config.project_scoped" in rules(scan_configs([cf]))


def test_world_writable_command(tmp_path):
    exe = tmp_path / "srv"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o777)
    cf = load_config(write_cfg(tmp_path, {"mcpServers": {"w": {"command": str(exe)}}}, "m.json"))
    assert "config.unsafe_command_path" in rules(scan_configs([cf]))
    missing = load_config(
        write_cfg(tmp_path, {"mcpServers": {"w": {"command": "/nonexistent/srv"}}}, "m4.json")
    )
    scan_configs([missing])  # must not crash


def test_schema_hygiene():
    fs = schema_hygiene(
        [
            {"name": "open", "inputSchema": {"type": "object"}},
            {"name": "closed", "inputSchema": {"type": "object", "additionalProperties": False}},
        ]
    )
    assert [(f.rule, f.tool, f.severity) for f in fs] == [("config.schema_open", "open", "low")]


def test_fingerprint_ignores_env_values_and_key_order():
    a = {"mcpServers": {"s": {"command": "npx", "args": ["x@1.0.0"], "env": {"B": "1", "A": "2"}}}}
    b = {
        "mcpServers": {
            "s": {"env": {"A": "changed", "B": "zzz"}, "args": ["x@1.0.0"], "command": "npx"}
        }
    }
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        pa = Path(d) / "a.json"
        pb = Path(d) / "b.json"
        pa.write_text(json.dumps(a))
        pb.write_text(json.dumps(b))
        ea = load_config(pa).entries[0]
        eb = load_config(pb).entries[0]
        assert entry_fingerprint(ea) == entry_fingerprint(eb)
        pc = Path(d) / "c.json"
        pc.write_text(
            json.dumps(
                {"mcpServers": {"s": {"command": "npx", "args": ["x@1.0.0"], "env": {"A": "1"}}}}
            )
        )
        assert entry_fingerprint(load_config(pc).entries[0]) != entry_fingerprint(ea)


def test_pin_and_check_lock(tmp_path, capsys):
    cfg = write_cfg(tmp_path)
    lock = tmp_path / "pins.lock"
    main(["scan", "--config", str(cfg), "--pin", str(lock)])
    capsys.readouterr()
    data = json.loads(lock.read_text())
    text = lock.read_text()
    for s in SECRETS:
        assert s not in text
    assert set(data["client_config"]["files"][str(cfg)]["servers"]) == set(FIXTURE["mcpServers"])
    main(["scan", "--config", str(cfg), "--check-lock", str(lock), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert not [f for f in out["findings"] if f["rule"].startswith("pin.")]
    changed = json.loads(json.dumps(FIXTURE))
    changed["mcpServers"]["scoped"]["args"] = ["-y", "@scope/pkg@9.9.9"]
    changed["mcpServers"]["newone"] = {"command": "node", "args": ["n.js"]}
    del changed["mcpServers"]["py"]
    cfg.write_text(json.dumps(changed))
    fs = compare_client_config_pins(data, [load_config(cfg)])
    got = {(f.rule, f.tool) for f in fs}
    assert ("pin.server_entry_changed", "scoped") in got
    assert ("pin.server_entry_added", "newone") in got
    assert ("pin.server_entry_removed", "py") in got
    rc = main(["scan", "--config", str(cfg), "--check-lock", str(lock)])
    assert rc == 1
    pins = build_client_config_pins([load_config(cfg)])
    assert pins["files"]


def test_no_secret_in_any_output_format(tmp_path, capsys):
    cfg = write_cfg(tmp_path)
    outs = []
    for fmt in ("text", "json", "sarif"):
        main(["scan", "--config", str(cfg), "--format", fmt])
        cap = capsys.readouterr()
        outs.append(cap.out + cap.err)
    sar = tmp_path / "out.sarif"
    main(["scan", "--config", str(cfg), "--sarif", str(sar)])
    cap = capsys.readouterr()
    outs.append(cap.out + cap.err + sar.read_text())
    lock = tmp_path / "p.lock"
    main(["scan", "--config", str(cfg), "--pin", str(lock), "--format", "json"])
    cap = capsys.readouterr()
    outs.append(cap.out + lock.read_text())
    for o in outs:
        for s in SECRETS:
            assert s not in o


def test_exit_codes_and_missing(tmp_path, capsys):
    cfg = write_cfg(tmp_path, {"mcpServers": {"ok": {"command": "node", "args": ["a.js"]}}})
    assert main(["scan", "--config", str(cfg)]) == 0  # only the low project-scope notice
    assert main(["scan", "--config", str(cfg), "--fail-on", "low"]) == 1
    assert main(["scan", "--config", str(tmp_path / "nope.json")]) == 2
    capsys.readouterr()


def test_existing_scan_unchanged(tmp_path, capsys):
    src = tmp_path / "tools.json"
    src.write_text(json.dumps({"serverInfo": {"name": "s"}, "tools": [{"name": "t"}]}))
    assert main(["scan", "--from-json", str(src)]) == 0
    assert "scanned 1 tools" in capsys.readouterr().out


# ------------------------------------------------------------------ probes
class _Server(threading.Thread):
    """Loopback HTTP server: 'compliant' rejects bad Host/Origin, 'vulnerable' accepts."""

    def __init__(self, mode: str) -> None:
        super().__init__(daemon=True)
        self.mode = mode
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.seen_auth = False
        self.stop = False

    def run(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    continue
                lines = data.decode("latin-1").split("\r\n")
                hosts = [
                    ln.split(":", 1)[1].strip()
                    for ln in lines[1:]
                    if ln.lower().startswith("host:")
                ]
                origins = [
                    ln.split(":", 1)[1].strip()
                    for ln in lines[1:]
                    if ln.lower().startswith("origin:")
                ]
                if any(ln.lower().startswith("authorization:") for ln in lines):
                    self.seen_auth = True
                status = "200 OK"
                if self.mode == "compliant":
                    bad_host = (
                        len(hosts) != 1
                        or not hosts[0]
                        or " " in hosts[0]
                        or hosts[0].rsplit(":", 1)[0] not in ("127.0.0.1", "localhost")
                    )
                    bad_origin = any("rebind" in o for o in origins)
                    if len(hosts) != 1 or " " in (hosts[0] if hosts else ""):
                        status = "400 Bad Request"
                    elif bad_host or bad_origin:
                        status = "403 Forbidden"
                try:
                    conn.sendall(
                        (
                            f"HTTP/1.1 {status}\r\nContent-Length: 2\r\n"
                            "Connection: close\r\n\r\n{{}}"
                        ).encode()
                    )
                except OSError:
                    pass

    def close(self) -> None:
        self.stop = True
        self.sock.close()


@pytest.fixture
def servers():
    made = []

    def make(mode):
        s = _Server(mode)
        s.start()
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


def test_probe_compliant_and_vulnerable(servers):
    good = servers("compliant")
    bad = servers("vulnerable")
    reps, fs = run_probes([("good", f"http://127.0.0.1:{good.port}/mcp", "c")])
    assert not fs, [f.message for f in fs]
    assert {r.outcome for r in reps[0].results} == {"pass"}
    assert len(reps[0].results) == 6
    reps, fs = run_probes([("bad", f"http://127.0.0.1:{bad.port}/mcp", "c")])
    assert {f.rule for f in fs} == {
        "probe.rebound_host_accepted",
        "probe.missing_host_accepted",
        "probe.malformed_host_accepted",
        "probe.origin_equals_host_accepted",
    }
    assert len(fs) == 6
    assert not bad.seen_auth and not good.seen_auth


def test_probe_default_loopback_only_and_opt_in(tmp_path, capsys, monkeypatch):
    cfg = write_cfg(
        tmp_path,
        {
            "mcpServers": {
                "r": {"url": "http://mcp.example.com/mcp"},
                "p": {"url": "http://10.0.0.5/mcp"},
            }
        },
        "mcp.json",
    )
    t, why = resolve_target("http://10.0.0.5/mcp")
    assert t is None and "non-loopback" in why
    t, why = resolve_target("http://169.254.169.254/", allow_private=True)
    assert t is None

    def no_net(*a, **k):
        raise AssertionError("network access without --probe-http")

    monkeypatch.setattr(socket, "create_connection", no_net)
    monkeypatch.setattr(socket.socket, "connect", no_net)
    rc = main(["scan", "--config", str(cfg), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert out["probes"] == []
    assert rc in (0, 1)
    main(["scan", "--config", str(cfg), "--probe-http", "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert len(out["probes"]) == 2 and all(p["skipped"] for p in out["probes"])


def test_probe_cli_flags_vulnerable_server(servers, tmp_path, capsys):
    bad = servers("vulnerable")
    cfg = write_cfg(
        tmp_path, {"mcpServers": {"b": {"url": f"http://127.0.0.1:{bad.port}/mcp"}}}, "mcp.json"
    )
    rc = main(["probe", "--config", str(cfg), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert any(f["rule"] == "probe.rebound_host_accepted" for f in out["findings"])
    good = servers("compliant")
    cfg2 = write_cfg(
        tmp_path, {"mcpServers": {"g": {"url": f"http://localhost:{good.port}/mcp"}}}, "m2.json"
    )
    rc = main(["probe", "--config", str(cfg2)])
    capsys.readouterr()
    assert rc == 0


def test_client_config_conformance_vectors(tmp_path):
    vec = json.loads((ROOT / "conformance" / "client-config.json").read_text())
    for case in vec["parse_cases"]:
        p = tmp_path / case.get("filename", "mcp.json")
        p.write_text(case["text"], encoding="utf-8")
        cf = load_config(p)
        assert (cf.error is not None) == case["error"], case["id"]
        assert sorted(e.name for e in cf.entries) == sorted(case["servers"]), case["id"]
        if "scope" in case:
            assert cf.scope == case["scope"], case["id"]
    for case in vec["fingerprint_cases"]:
        fps = []
        for i, cfg in enumerate(case["configs"]):
            p = tmp_path / f"fp{i}.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            fps.append(entry_fingerprint(load_config(p).entries[0]))
        assert (fps[0] == fps[1]) == case["same"], case["id"]
    for case in vec["check_cases"]:
        p = tmp_path / case.get("filename", "mcp.json")
        p.write_text(json.dumps(case["config"]), encoding="utf-8")
        cf = load_config(p)
        fs = scan_configs([cf])
        got = sorted({f.rule for f in fs})
        assert got == sorted(case["rules"]), (case["id"], got)
        blob = json.dumps([f.to_dict() for f in fs]) + json.dumps(build_client_config_pins([cf]))
        for s in case.get("must_not_contain", []):
            assert s not in blob, case["id"]
    for case in vec["pin_cases"]:
        p = tmp_path / case["path"]
        p.write_text(json.dumps(case["config"]), encoding="utf-8")
        lock = json.loads(json.dumps(case["lock"]).replace('"pin.json"', json.dumps(str(p))))
        fs = compare_client_config_pins(lock, [load_config(str(p))])
        assert sorted((f.rule, f.tool) for f in fs) == sorted(tuple(x) for x in case["expect"]), (
            case["id"]
        )


def test_scan_schema_output(tmp_path, capsys):
    jsonschema = pytest.importorskip("jsonschema")
    cfg = write_cfg(tmp_path)
    main(["scan", "--config", str(cfg), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    schema = json.loads((ROOT / "schemas" / "client-config-scan.v1.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(out)


def test_discover_flag(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".claude.json").write_text(
        json.dumps({"mcpServers": {"h": {"command": "npx", "args": ["-y", "p"]}}})
    )
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".mcp.json").write_text(json.dumps({"mcpServers": {"p": {"command": "node"}}}))
    rc = main(["scan", "--discover", "--dir", str(proj), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert {c["scope"] for c in out["configs"]} == {"user", "project"}
    assert rc == 1
    assert os.path.exists(proj / ".mcp.json")
