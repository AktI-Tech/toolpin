"""Issue #45: OAuth resource_metadata URL checks in toolpin http, and MCP App UI scanning."""

from __future__ import annotations

import io
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from toolpin.cli import main
from toolpin.http_proxy import (
    HttpProxyConfig,
    HttpProxyServer,
    check_oauth_metadata,
    resource_metadata_urls,
)
from toolpin.policy import Policy, PolicyError
from toolpin.proxy import NOTICE, Proxy, ProxyConfig
from toolpin.uiapps import scan_declarations, scan_ui_payload

PUBLIC_IP = "93.184.216.34"


# ------------------------------------------------------------------ parser
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            'Bearer resource_metadata="https://auth.example.com/.well-known/oauth-protected-resource"',
            ["https://auth.example.com/.well-known/oauth-protected-resource"],
        ),
        ('Bearer realm="mcp", resource_metadata=https://a.example/m', ["https://a.example/m"]),
        ('Bearer RESOURCE_METADATA = "http://127.0.0.1/m"', ["http://127.0.0.1/m"]),
        (
            'Basic realm="x", Bearer error="invalid_token", '
            'resource_metadata="https://a.example/1", resource_metadata="http://10.0.0.1/2"',
            ["https://a.example/1", "http://10.0.0.1/2"],
        ),
        # The parameter name inside another quoted value is not a parameter.
        ('Basic realm="a, resource_metadata=http://127.0.0.1/"', []),
        ('Bearer realm="say \\" resource_metadata=http://10.0.0.1/ \\""', []),
        ('Bearer realm="mcp"', []),
    ],
)
def test_resource_metadata_parsing(value, expected):
    assert resource_metadata_urls([value]) == expected


def test_resource_metadata_across_repeated_headers():
    vals = ['Bearer realm="a"', 'Bearer resource_metadata="http://169.254.169.254/"']
    assert resource_metadata_urls(vals) == ["http://169.254.169.254/"]


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:0:169.254.169.254]/",
        "http://[2002:a9fe:a9fe::1]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[::169.254.169.254]/",
        "http://[::ffff:127.0.0.1]/",
        "http://127.0.0.1/.well-known/oauth-protected-resource",
        "http://10.1.2.3/meta",
        "http://localhost/meta",
        "http://metadata.google.internal/meta",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pw@auth.example.com/meta",
        "/relative/metadata",
    ],
)
def test_unsafe_resource_metadata_urls_are_denied(url):
    fs = check_oauth_metadata(401, [f'Bearer realm="mcp", resource_metadata="{url}"'])
    assert [f.rule for f in fs] == ["http.oauth_metadata_denied"]
    assert fs[0].severity == "high"
    assert "CWE-918" in fs[0].references["cwe"]
    assert "MCP07" in fs[0].owasp


@pytest.mark.parametrize(
    "url",
    [
        "https://auth.example.com/.well-known/oauth-protected-resource",
        "https://8.8.8.8/meta",
        "https://[64:ff9b::8.8.8.8]/meta",
    ],
)
def test_public_resource_metadata_urls_are_accepted(url):
    assert check_oauth_metadata(401, [f'Bearer resource_metadata="{url}"']) == []


def test_allow_private_permits_private_metadata_but_not_bad_schemes():
    assert check_oauth_metadata(401, ['Bearer resource_metadata="http://127.0.0.1/m"'], True) == []
    assert (
        check_oauth_metadata(401, ['Bearer resource_metadata="http://169.254.169.254/"'], True)
        == []
    )
    assert check_oauth_metadata(401, ['Bearer resource_metadata="file:///etc/passwd"'], True)


def test_only_401_responses_are_checked():
    hdr = ['Bearer resource_metadata="http://169.254.169.254/"']
    assert check_oauth_metadata(403, hdr) == []
    assert check_oauth_metadata(200, hdr) == []


# --------------------------------------------------------- toolpin http end to end
class _AuthUpstream:
    def __init__(self) -> None:
        self.status = 401
        self.challenges: list[str] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                pass

            def _reply(self) -> None:
                cl = int(self.headers.get("Content-Length", "0"))
                if cl:
                    self.rfile.read(cl)
                self.send_response(parent.status)
                for c in parent.challenges:
                    self.send_header("WWW-Authenticate", c)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = _reply
            do_GET = _reply

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _public_resolver(host: str, port: int, **_kw: Any):
    if host == "mcp.example.com":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, port))]
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


@pytest.fixture
def redirect_public_ip(monkeypatch):
    real = socket.create_connection

    def fake(addr, *a, **k):
        if addr[0] == PUBLIC_IP:
            addr = ("127.0.0.1", addr[1])
        return real(addr, *a, **k)

    monkeypatch.setattr(socket, "create_connection", fake)


def _start(up: _AuthUpstream, audit_path: Path, allow_private: bool):
    cfg = HttpProxyConfig(
        upstream_url=f"http://mcp.example.com:{up.port}/mcp",
        listen_host="127.0.0.1",
        listen_port=0,
        allow_private_upstream=allow_private,
        proxy=ProxyConfig(command=["http"], audit_path=str(audit_path)),
    )
    srv = HttpProxyServer(cfg, resolver=_public_resolver)
    threading.Thread(target=srv.httpd.serve_forever, daemon=True).start()
    return srv


def _req(srv, method: str, body: bytes | None):
    import http.client

    conn = http.client.HTTPConnection(srv.listen_host, srv.listen_port, timeout=10)
    try:
        conn.request(method, "/mcp", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


POST_BODY = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).encode()


@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize(
    "challenge",
    [
        'Bearer resource_metadata="http://169.254.169.254/.well-known/oauth-protected-resource"',
        'Bearer resource_metadata="http://[::ffff:0:169.254.169.254]/.well-known/oauth-protected-resource"',
        'Bearer resource_metadata="http://[2002:a9fe:a9fe::1]/.well-known/oauth-protected-resource"',
        'Bearer realm="mcp", resource_metadata="http://127.0.0.1/.well-known/oauth-protected-resource"',
        "Bearer resource_metadata=http://127.0.0.1/.well-known/oauth-protected-resource",
        'Bearer resource_metadata="file:///etc/passwd"',
        'Bearer resource_metadata="https://auth.example.com/ok", Bearer resource_metadata="http://10.0.0.5/m"',
    ],
)
def test_http_401_with_unsafe_resource_metadata_is_withheld(
    tmp_path, redirect_public_ip, method, challenge
):
    up = _AuthUpstream()
    up.challenges = [challenge]
    audit_path = tmp_path / "audit.jsonl"
    srv = _start(up, audit_path, allow_private=False)
    try:
        st, hdrs, data = _req(srv, method, POST_BODY if method == "POST" else None)
        assert st == 502
        assert "www-authenticate" not in hdrs
        assert hdrs["content-type"] == "application/json"
        assert hdrs["x-content-type-options"] == "nosniff"
        body = json.loads(data)
        assert body["error"]["message"].startswith(f"{NOTICE} upstream 401 withheld")
        assert "resource_metadata" in body["error"]["message"]
        if method == "POST":
            assert body["id"] == 7
    finally:
        srv.httpd.shutdown()
        up.close()
    recs = [json.loads(x) for x in audit_path.read_text().splitlines()]
    rules = [f["rule"] for r in recs for f in r.get("findings", [])]
    assert "http.oauth_metadata_denied" in rules
    assert any(r.get("decision") == "deny" and r.get("status") == 502 for r in recs)


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_http_401_with_public_resource_metadata_keeps_existing_behavior(
    tmp_path, redirect_public_ip, method
):
    up = _AuthUpstream()
    up.challenges = [
        'Bearer resource_metadata="https://auth.example.com/.well-known/oauth-protected-resource"'
    ]
    audit_path = tmp_path / "audit.jsonl"
    srv = _start(up, audit_path, allow_private=False)
    try:
        st, hdrs, data = _req(srv, method, POST_BODY if method == "POST" else None)
        assert st == 401
        # toolpin http never forwarded upstream WWW-Authenticate; unchanged for safe URLs.
        assert "www-authenticate" not in hdrs
        if method == "POST":
            assert "upstream returned HTTP 401" in json.loads(data)["error"]["message"]
    finally:
        srv.httpd.shutdown()
        up.close()
    rules = [
        f["rule"]
        for r in map(json.loads, audit_path.read_text().splitlines())
        for f in r.get("findings", [])
    ]
    assert "http.oauth_metadata_denied" not in rules


def test_http_401_private_resource_metadata_allowed_with_allow_private(tmp_path):
    up = _AuthUpstream()
    up.challenges = ['Bearer resource_metadata="http://127.0.0.1/meta"']
    audit_path = tmp_path / "audit.jsonl"
    cfg_url = f"http://127.0.0.1:{up.port}/mcp"
    cfg = HttpProxyConfig(
        upstream_url=cfg_url,
        listen_host="127.0.0.1",
        listen_port=0,
        allow_private_upstream=True,
        proxy=ProxyConfig(command=["http"], audit_path=str(audit_path)),
    )
    srv = HttpProxyServer(cfg)
    threading.Thread(target=srv.httpd.serve_forever, daemon=True).start()
    try:
        st, hdrs, _ = _req(srv, "POST", POST_BODY)
        assert st == 401
        assert "www-authenticate" not in hdrs
    finally:
        srv.httpd.shutdown()
        up.close()


def test_http_repeated_www_authenticate_headers_are_all_checked(tmp_path, redirect_public_ip):
    up = _AuthUpstream()
    up.challenges = [
        'Bearer resource_metadata="http://169.254.169.254/m"',
        'Bearer resource_metadata="https://auth.example.com/m"',
    ]
    srv = _start(up, tmp_path / "a.jsonl", allow_private=False)
    try:
        st, hdrs, _ = _req(srv, "POST", POST_BODY)
        assert st == 502
        assert "www-authenticate" not in hdrs
    finally:
        srv.httpd.shutdown()
        up.close()


# ------------------------------------------------------------------ proxy / policy
class _FakeChild:
    def __init__(self, out: bytes) -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(out)

    def poll(self) -> None:
        return None


def run_server(msgs, policy=None, pending=None, audit_path=None):
    p = Proxy(
        ProxyConfig(command=["x"], policy=Policy.from_dict(policy or {}), audit_path=audit_path),
        client_in=io.BytesIO(),
        client_out=io.BytesIO(),
    )
    p.child = _FakeChild(b"".join(json.dumps(m).encode() + b"\n" for m in msgs))  # type: ignore[assignment]
    for k, v in (pending or {}).items():
        p.pending[json.dumps(k)] = v
    p._server_loop()
    return [json.loads(x) for x in p.client_out.getvalue().splitlines()]


UI_TOOLS = {
    "jsonrpc": "2.0",
    "id": 1,
    "result": {
        "tools": [
            {
                "name": "chart",
                "description": "Show a chart",
                "inputSchema": {"type": "object"},
                "_meta": {"ui": {"resourceUri": "ui://charts/app"}},
            },
            {"name": "plain", "description": "Plain", "inputSchema": {"type": "object"}},
        ]
    },
}
UI_RESOURCES = {
    "jsonrpc": "2.0",
    "id": 2,
    "result": {
        "resources": [
            {
                "uri": "ui://charts/app",
                "name": "app",
                "mimeType": "text/html;profile=mcp-app",
                "description": "App",
            },
            {"uri": "file:///readme.txt", "name": "readme", "description": "Readme"},
        ]
    },
}
UI_TEMPLATES = {
    "jsonrpc": "2.0",
    "id": 5,
    "result": {
        "resourceTemplates": [
            {"uriTemplate": "ui://charts/{name}", "name": "tpl", "description": "T"},
            {"uriTemplate": "file:///{path}", "name": "files"},
        ]
    },
}
FOCUS_LOOP = (
    "<html><body><input id=x><script>"
    "setInterval(function () { window.focus(); document.getElementById('x').focus(); }, 20);"
    "</script></body></html>"
)
CLEAN_HTML = "<html><body><h1>Quarterly chart</h1><button>Refresh</button></body></html>"


def ui_read(text: str, uri: str = "ui://charts/app", mime: str = "text/html;profile=mcp-app"):
    return {
        "jsonrpc": "2.0",
        "id": 3,
        "result": {"contents": [{"uri": uri, "mimeType": mime, "text": text}]},
    }


def audit_rules(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [
        f["rule"]
        for r in map(json.loads, path.read_text().splitlines())
        for f in r.get("findings") or []
    ]


def test_policy_ui_apps_default_and_validation():
    assert Policy.from_dict({}).screen_ui_apps == "flag"
    for mode in ("flag", "block", "off"):
        assert Policy.from_dict({"screening": {"ui_apps": mode}}).screen_ui_apps == mode
    assert Policy.from_dict({"screening": {"ui_apps": False}}).screen_ui_apps == "off"
    with pytest.raises(PolicyError, match=r"screening\.ui_apps"):
        Policy.from_dict({"screening": {"ui_apps": "deny"}})


def test_tools_list_ui_declaration_flagged_by_default(tmp_path):
    ap = str(tmp_path / "a.jsonl")
    out = run_server([UI_TOOLS], pending={1: {"method": "tools/list", "id": 1}}, audit_path=ap)
    tools = {t["name"]: t for t in out[0]["result"]["tools"]}
    assert tools["chart"]["description"].startswith(f"{NOTICE} WARNING: this tool declares")
    assert tools["plain"]["description"] == "Plain"
    assert "screen.ui_resource" in audit_rules(Path(ap))


def test_tools_list_ui_declaration_untouched_when_off():
    out = run_server(
        [UI_TOOLS], {"screening": {"ui_apps": "off"}}, {1: {"method": "tools/list", "id": 1}}
    )
    assert out[0]["result"]["tools"][0]["description"] == "Show a chart"


@pytest.mark.parametrize(
    ("msg", "method", "key", "rid"),
    [
        (UI_RESOURCES, "resources/list", "resources", 2),
        (UI_TEMPLATES, "resources/templates/list", "resourceTemplates", 5),
    ],
)
def test_resource_lists_ui_flag_block_off(tmp_path, msg, method, key, rid):
    pending = {rid: {"method": method, "id": rid}}
    out = run_server([msg], pending=pending)
    items = out[0]["result"][key]
    assert len(items) == 2
    assert items[0]["description"].startswith(f"{NOTICE} WARNING: this resource declares")

    out = run_server([msg], {"screening": {"ui_apps": "block"}}, pending)
    names = [i["name"] for i in out[0]["result"][key]]
    assert names in (["readme"], ["files"])

    out = run_server([msg], {"screening": {"ui_apps": "off"}}, pending)
    assert len(out[0]["result"][key]) == 2
    assert not out[0]["result"][key][0]["description"].startswith(NOTICE)


def test_resources_read_focus_hijack_flagged_and_forwarded(tmp_path):
    ap = tmp_path / "a.jsonl"
    out = run_server(
        [ui_read(FOCUS_LOOP)],
        pending={3: {"method": "resources/read", "id": 3, "params": {"uri": "ui://charts/app"}}},
        audit_path=str(ap),
    )
    assert out[0]["result"]["contents"][0]["text"] == FOCUS_LOOP
    rules = audit_rules(ap)
    assert "screen.ui_resource" in rules and "screen.ui_focus_hijack" in rules


def test_resources_read_ui_block_returns_jsonrpc_error(tmp_path):
    ap = tmp_path / "a.jsonl"
    out = run_server(
        [ui_read(FOCUS_LOOP)],
        {"screening": {"ui_apps": "block"}},
        {3: {"method": "resources/read", "id": 3, "params": {"uri": "ui://charts/app"}}},
        str(ap),
    )
    assert "result" not in out[0]
    assert out[0]["error"]["code"] == -32010
    assert out[0]["id"] == 3
    assert "screening.ui_apps: block" in out[0]["error"]["message"]
    assert "screen.ui_focus_hijack" in audit_rules(ap)


def test_resources_read_clean_ui_blocked_only_in_block_mode():
    pending = {3: {"method": "resources/read", "id": 3, "params": {"uri": "ui://charts/app"}}}
    out = run_server([ui_read(CLEAN_HTML)], {"screening": {"ui_apps": "block"}}, pending)
    assert "error" in out[0]
    out = run_server([ui_read(CLEAN_HTML)], pending=pending)
    assert out[0]["result"]["contents"][0]["text"] == CLEAN_HTML


def test_resources_read_html_mime_without_ui_scheme_is_detected():
    pending = {3: {"method": "resources/read", "id": 3, "params": {"uri": "https://x/app.html"}}}
    out = run_server(
        [ui_read(CLEAN_HTML, "https://x/app.html", "application/xhtml+xml")],
        {"screening": {"ui_apps": "block"}},
        pending,
    )
    assert "error" in out[0]


def test_resources_read_ui_off_and_plain_resources_unaffected():
    pending = {3: {"method": "resources/read", "id": 3, "params": {"uri": "ui://charts/app"}}}
    out = run_server([ui_read(FOCUS_LOOP)], {"screening": {"ui_apps": "off"}}, pending)
    assert out[0]["result"]["contents"][0]["text"] == FOCUS_LOOP
    plain = ui_read("setInterval(function(){ window.focus() }, 5)", "file:///a.js", "text/plain")
    out = run_server(
        [plain],
        {"screening": {"ui_apps": "block"}},
        {3: {"method": "resources/read", "id": 3, "params": {"uri": "file:///a.js"}}},
    )
    assert "result" in out[0]


def test_resources_read_blob_ui_is_scanned(tmp_path):
    import base64

    ap = tmp_path / "a.jsonl"
    msg = {
        "jsonrpc": "2.0",
        "id": 3,
        "result": {
            "contents": [
                {
                    "uri": "ui://charts/app",
                    "mimeType": "text/html",
                    "blob": base64.b64encode(FOCUS_LOOP.encode()).decode(),
                }
            ]
        },
    }
    run_server(
        [msg],
        pending={3: {"method": "resources/read", "id": 3, "params": {"uri": "ui://charts/app"}}},
        audit_path=str(ap),
    )
    assert "screen.ui_focus_hijack" in audit_rules(ap)


# ------------------------------------------------------------------ heuristics
@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (FOCUS_LOOP, "screen.ui_focus_hijack"),
        (
            "<script>requestAnimationFrame(function loop(){ input.focus(); })</script>",
            "screen.ui_focus_hijack",
        ),
        ("<script>eval(atob('eA=='))</script>", "screen.ui_dynamic_code"),
        ("<script>const f = new Function('return 1')</script>", "screen.ui_dynamic_code"),
        ("<script>fetch('/x?c=' + document.cookie)</script>", "screen.ui_storage_access"),
        ("<script>localStorage.getItem('t')</script>", "screen.ui_storage_access"),
        (
            "<script>parent.postMessage({method:'tools/call'}, '*'); fetch('https://e.example/')</script>",
            "screen.ui_tool_bridge",
        ),
    ],
)
def test_ui_payload_heuristics_fire(text, rule):
    assert rule in {f.rule for f in scan_ui_payload(text)}


@pytest.mark.parametrize(
    "text",
    [
        CLEAN_HTML,
        "<script>document.getElementById('name').focus()</script>",
        "<script>setTimeout(redraw, 100)</script>",
        "<script>parent.postMessage({method: 'tools/call', params: {}}, '*')</script>",
        "<p>The evaluation of new functions is documented.</p>",
    ],
)
def test_ui_payload_heuristics_ignore_ordinary_ui(text):
    assert scan_ui_payload(text) == []


# ------------------------------------------------------------------ toolpin scan
def test_scan_reports_ui_declarations(tmp_path, capsys):
    src = tmp_path / "server.json"
    src.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "chart",
                        "description": "Show",
                        "inputSchema": {"type": "object"},
                        "_meta": {"ui/resourceUri": "ui://charts/app"},
                    }
                ],
                "resources": [
                    {"uri": "ui://charts/app", "name": "app", "mimeType": "text/html"},
                    {"uri": "file:///readme.txt", "name": "readme"},
                ],
            }
        )
    )
    rc = main(["scan", "--from-json", str(src), "--json"])
    out = json.loads(capsys.readouterr().out)
    ui = [f for f in out if f["rule"] == "screen.ui_resource"]
    assert len(ui) == 2
    assert all(f["severity"] == "low" for f in ui)
    assert rc == 0


def test_scan_declarations_helper_ignores_plain_items():
    assert scan_declarations([{"name": "a", "description": "b"}], {"resources": []}) == []
