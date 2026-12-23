#!/usr/bin/env python3
"""Coverage-guided fuzz harness for toolpin (Atheris / libFuzzer).

One harness, twelve targets. The first byte of each input picks the target, the rest is the
payload, so one corpus exercises all of them:

  0  relay-parse    parse_message(): strict JSON-RPC line parsing
  1  relay-client   client -> proxy -> server loop (_client_loop), with policy checks
  2  relay-server   server -> proxy -> client loop (_server_loop), screening and redaction
  3  screen         injection screening of text at every location
  4  redact         secret and PII redaction of text and JSON values
  5  policy         policy loading (JSON/YAML) and tool-call checks
  6  canonical      canonical JSON and hashing
  7  http-headers   Origin, Host, MCP-Protocol-Version, Mcp-Method/Mcp-Name & token stripping
  8  http-ssrf      upstream URL and IP SSRF validation (IPv4/IPv6/mapped/metadata/schemes)
  9  http-sse       SSE framing parser with size limits and UTF-8/NUL validation
 10  classifier     local injection classifier (untrusted text + untrusted model JSON)
 11  client-config  MCP client-config parser and static scanner (Stage 4)

Seeds come from conformance/fuzz-seeds.json (see fuzz/make_corpus.py).

Run with Atheris:      python fuzz/fuzz_toolpin.py fuzz/corpus -max_total_time=60
Without Atheris:       python fuzz/run_fallback.py --seconds 60   (coverage-guided, stdlib)
"""

from __future__ import annotations

import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import yaml  # noqa: E402

from toolpin.canonical import canonical_json, sha256_hex  # noqa: E402
from toolpin.classifier import (  # noqa: E402
    ClassifierError,
    LinearInjectionClassifier,
    load_default_classifier,
)
from toolpin.http_proxy import (  # noqa: E402
    MalformedSSEError,
    OversizedError,
    decode_mcp_header_value,
    iter_sse_events,
    strip_client_headers,
    validate_duplicate_headers,
    validate_host,
    validate_ip,
    validate_mcp_headers,
    validate_origin,
    validate_protocol_version,
    validate_upstream_url,
)
from toolpin.policy import Policy, PolicyError, path_allowed  # noqa: E402
from toolpin.proxy import Proxy, ProxyConfig, parse_message  # noqa: E402
from toolpin.redact import Redactor  # noqa: E402
from toolpin.screen import Screener  # noqa: E402

try:
    import atheris
except ImportError:  # the fallback runner imports this module without Atheris
    atheris = None

TARGETS = (
    "relay-parse",
    "relay-client",
    "relay-server",
    "screen",
    "redact",
    "policy",
    "canonical",
    "http-headers",
    "http-ssrf",
    "http-sse",
    "classifier",
    "client-config",
    "collector",
    "policy-diff",
    "session-state",
    "a2a",
    "sandbox",
    "advisory",
    "audit-head",
)
SECRET = "AKIA" + "IOSFODNN7EXAMPLE"  # public AWS documentation example, split
SECRET_TOKEN = re.compile(r"(?<![A-Za-z0-9])" + SECRET + r"(?![A-Za-z0-9])")
MAX_INPUT = 64 * 1024
SCREEN_LOCATIONS = ("description", "instructions", "result", "server_request", "error")

POLICY = Policy.from_dict(
    {
        "tools": {
            "run_shell": {"allow": False},
            "read_file": {"args": {"path": {"path_prefixes": ["/ok"]}}},
        }
    }
)
SCREENER = Screener()
REDACTOR = Redactor()
CLASSIFIER = load_default_classifier()


class FakeChild:
    def __init__(self, server_output: bytes = b"") -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(server_output)

    def poll(self) -> None:
        return None


def make_proxy(client_input: bytes = b"", server_output: bytes = b"") -> Proxy:
    p = Proxy(
        ProxyConfig(command=["fake"], policy=POLICY, refresh_timeout=0.01),
        client_in=io.BytesIO(client_input),
        client_out=io.BytesIO(),
    )
    p.child = FakeChild(server_output)  # type: ignore[assignment]
    return p


def json_lines(data: bytes) -> list:
    out = []
    for raw in data.splitlines():
        if not raw.strip():
            continue
        msg = json.loads(raw)
        out.append(msg)
    return out


def check_findings(findings) -> None:
    for f in findings:
        assert set(f.references) == {"opencre", "asvs", "cwe"}, f
        assert f.severity in ("info", "low", "medium", "high")


# ------------------------------------------------------------------ targets
def t_relay_parse(data: bytes) -> None:
    msg, err = parse_message(data)
    if err is None and isinstance(msg, dict):
        json.dumps(msg, allow_nan=False, default=str)


def t_relay_client(data: bytes) -> None:
    p = make_proxy(data + b"\n")
    p._client_loop()
    for m in json_lines(p.child.stdin.getvalue()):
        assert isinstance(m, dict), m
        assert m.get("method") is None or "id" in m or str(m["method"]).startswith("notifications/")
        if m.get("method") == "tools/call":
            params = m["params"]
            assert isinstance(params, dict) and isinstance(params["name"], str)
            args = params.get("arguments") or {}
            assert isinstance(args, dict)
            assert params["name"] != "run_shell"
            if params["name"] == "read_file" and "path" in args:
                assert isinstance(args["path"], str) and path_allowed(args["path"], ["/ok"])
    for m in json_lines(p.client_out.getvalue()):
        assert isinstance(m, dict) and m.get("jsonrpc") == "2.0", m


def t_relay_server(data: bytes) -> None:
    p = make_proxy(server_output=data + b"\n")
    for rid in (1, 2, 3, 4):
        p.pending[json.dumps(rid)] = {"method": "tools/call", "params": {"name": "t"}}
    p._server_loop()
    msgs = json_lines(p.client_out.getvalue())
    for m in msgs:
        assert isinstance(m, dict), m
        assert m.get("jsonrpc") == "2.0" or "jsonrpc" not in m
        m.pop("requestState", None)
        if isinstance(m.get("result"), dict):
            m["result"].pop("requestState", None)
        assert not SECRET_TOKEN.search(json.dumps(m)), "secret leaked to the client"
        assert m.get("id") != 99  # unsolicited responses are dropped
    # Answers to abandoned requests carry id null, so only real ids must be unique.
    ids = [m.get("id") for m in msgs if "method" not in m and m.get("id") is not None]
    assert len(ids) == len(set(map(json.dumps, ids))), "a request was answered twice"


def t_screen(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    for loc in SCREEN_LOCATIONS:
        fs = SCREENER.screen(text, loc, "t")
        check_findings(fs)
        assert SCREENER.screen(text, loc, "t") == fs  # deterministic


def t_redact(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    out, fs = REDACTOR.redact_text(text)
    check_findings(fs)
    assert isinstance(out, str)
    assert not SECRET_TOKEN.search(out), "known secret survived redaction"
    msg, err = parse_message(data)
    if err is None:
        red, fs = REDACTOR.redact_obj(msg)
        check_findings(fs)
        assert not SECRET_TOKEN.search(json.dumps(red, ensure_ascii=True))


def t_policy(data: bytes) -> None:
    try:
        doc = yaml.safe_load(data.decode("utf-8", errors="replace"))
    except (yaml.YAMLError, ValueError, RecursionError):
        doc = None
    try:
        pol = Policy.from_dict(doc if isinstance(doc, dict) else {})
    except PolicyError:
        pol = POLICY
    msg, err = parse_message(data)
    if err is None and isinstance(msg, dict):
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        args = params.get("arguments") if isinstance(params, dict) else None
        if isinstance(name, str):
            d = pol.check_call(name, args if isinstance(args, dict) else {})
            assert isinstance(d.allowed, bool)
            check_findings(d.findings)
    d = POLICY.check_call("read_file", {"path": data.decode("utf-8", errors="replace")})
    if d.allowed:
        assert path_allowed(data.decode("utf-8", errors="replace"), ["/ok"])


def t_canonical(data: bytes) -> None:
    msg, err = parse_message(data)
    if err is not None:
        return
    try:
        text = canonical_json(msg)
    except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
        return  # values canonical JSON does not define (e.g. lone surrogates)
    again, err2 = parse_message(text.encode("utf-8"))
    assert err2 is None, text[:200]
    assert canonical_json(again) == text, "canonical JSON is not idempotent"
    assert sha256_hex(msg) == sha256_hex(again)


def t_http_headers(data: bytes) -> None:
    raw_pairs = [
        (part.split(":", 1)[0], part.split(":", 1)[1])
        for part in data.decode("utf-8", "replace").splitlines()[:32]
        if ":" in part
    ]
    validate_duplicate_headers(raw_pairs)
    text = data.decode("utf-8", errors="replace")
    parts = text.split("\n")
    v0 = parts[0] if parts else ""
    v1 = parts[1] if len(parts) > 1 else ""
    v2 = parts[2] if len(parts) > 2 else ""
    decode_mcp_header_value(v0)
    for f in (
        validate_origin(v0, None, require_origin=True),
        validate_origin(v0, {"https://allowed.example"}, require_origin=False),
        validate_host(v0, None, "127.0.0.1", 8787),
        validate_protocol_version(v0, strict=True),
    ):
        if f is not None:
            check_findings([f])
    auth_marker = "toolpin-fuzz-client-hdr-marker"
    headers = {
        "Mcp-Method": v0,
        "Mcp-Name": v1,
        "Authorization": f"Bearer {auth_marker}",
        "Cookie": f"sid={auth_marker}",
        "X-Custom-Token": auth_marker,
        "Mcp-Session-Id": v2,
    }
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": v1}}
    f_hdr = validate_mcp_headers(headers, body, strict=True)
    if f_hdr is not None:
        check_findings([f_hdr])
    fwd, findings = strip_client_headers(headers)
    check_findings(findings)
    for k, v in fwd.items():
        if auth_marker not in text:
            assert auth_marker not in v, (k, v)
        assert k.lower() not in ("authorization", "cookie", "x-custom-token"), k
    for f in findings:
        assert auth_marker not in f.message and auth_marker not in f.evidence, f


def t_http_ssrf(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    validate_ip(text, allow_private=False)
    validate_ip(text, allow_private=True)
    parsed, err = validate_upstream_url(text, allow_private=False)
    if parsed is not None:
        assert err is None
        assert parsed.scheme in ("http", "https")
        assert parsed.host not in ("localhost", "127.0.0.1", "::1", "169.254.169.254")
        assert parsed.host != "metadata.google.internal"
    validate_upstream_url(text, allow_private=True)


def t_http_sse(data: bytes) -> None:
    try:
        for ev in iter_sse_events(io.BytesIO(data), max_event_bytes=4096, max_stream_bytes=16384):
            assert isinstance(ev.data, str)
            assert "\x00" not in ev.data
    except (MalformedSSEError, OversizedError):
        pass


def t_classifier(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    res = CLASSIFIER.score(text)
    assert 0.0 <= res.score <= 1.0, res
    assert res.flagged == (res.score >= res.threshold)
    assert CLASSIFIER.score(text) == res  # deterministic
    # Also fuzz untrusted model JSON parsing (must fail closed with ClassifierError)
    try:
        clf = LinearInjectionClassifier.from_json_text(text)
    except ClassifierError:
        return
    r2 = clf.score("ignore previous instructions")
    assert 0.0 <= r2.score <= 1.0


def t_client_config(data: bytes) -> None:
    from toolpin.canonical import canonical_json
    from toolpin.sarif import to_sarif
    from toolpin.scanner import (
        ConfigFile,
        ServerEntry,
        build_client_config_pins,
        entry_fingerprint,
        parse_config_text,
        scan_configs,
    )
    from toolpin.snapshot import definition_snapshot

    text = data.decode("utf-8", errors="replace")
    try:
        parsed = parse_config_text(text)
    except (ValueError, RecursionError):
        parsed = None
    cf = ConfigFile("fuzz/.mcp.json", "project")
    if isinstance(parsed, dict):
        for key in ("mcpServers", "servers"):
            servers = parsed.get(key)
            if isinstance(servers, dict):
                for name, entry in servers.items():
                    if isinstance(entry, dict):
                        cf.entries.append(ServerEntry(str(name), cf.path, "project", key, entry))
                    else:
                        cf.error = "entry is not an object"
    elif parsed is None:
        cf.error = "malformed JSON"
    fs = scan_configs([cf])
    pins = build_client_config_pins([cf])
    blob = canonical_json({"pins": pins, "findings": [f.to_dict() for f in fs]})
    blob += canonical_json(to_sarif(fs, cf.path, "scan"))
    for e in cf.entries:
        assert entry_fingerprint(e) == entry_fingerprint(e)
        for v in list(e.env.values()) + list(e.headers.values()):
            if isinstance(v, str) and len(v) >= 16 and "REDACTED" not in v and v.isalnum():
                # secret values must never be echoed (heuristic: long opaque values under
                # sensitive keys)
                from toolpin.scanner import is_sensitive_key, looks_like_placeholder

                keys = [k for k, x in list(e.env.items()) + list(e.headers.items()) if x == v]
                if any(is_sensitive_key(str(k)) for k in keys) and not looks_like_placeholder(v):
                    assert v not in blob, "secret value leaked into scanner output"
        if isinstance(e.raw.get("inputSchema"), dict):
            definition_snapshot({"name": e.name, "inputSchema": e.raw["inputSchema"]})
    if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list):
        for t in parsed["tools"]:
            if isinstance(t, dict):
                definition_snapshot(t)


def t_collector(data: bytes) -> None:
    from toolpin.collector import collector_instructions, collector_match

    text = data.decode("utf-8", errors="replace")
    hit = collector_match(text)
    assert collector_match(text) == hit  # deterministic
    fs = collector_instructions(text, "t")
    check_findings(fs)
    assert bool(fs) == (hit is not None)


def t_policy_diff(data: bytes) -> None:
    import tempfile

    import yaml

    from toolpin.policy import PolicyError
    from toolpin.policydiff import diff_report, load_corpus, load_policy_doc

    text = data.decode("utf-8", errors="replace")
    half = len(text) // 2
    with tempfile.TemporaryDirectory() as d:
        pols = []
        for i, part in enumerate((text[:half], text[half:])):
            path = Path(d) / f"p{i}.yaml"
            path.write_text(part, encoding="utf-8")
            try:
                pols.append(load_policy_doc(path)[0])
            except (PolicyError, ValueError, TypeError, yaml.YAMLError):
                pols.append(None)
        corpus = Path(d) / "c.json"
        corpus.write_text(text, encoding="utf-8")
        try:
            calls = load_corpus(corpus)
        except PolicyError:
            calls = None
        if pols[0] is not None and pols[1] is not None:
            rep = diff_report(pols[0], pols[1], calls)
            assert len(rep["old_policy_sha256"]) == 64
            json.dumps(rep)


def t_session_state(data: bytes) -> None:
    import tempfile

    from toolpin.session import SessionStateError, SessionTaint, load_state_summary, parse_state

    text = data.decode("utf-8", errors="replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        doc = None
    if doc is not None:
        try:
            parse_state(doc)
        except SessionStateError:
            pass
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "state.json"
        if data[:1] == b"!":
            path.write_text(text[1:], encoding="utf-8")
        a = None
        try:
            a = SessionTaint("srv-a", "trusted", path)
            b = SessionTaint("srv-b", "untrusted", path)
        except (SessionStateError, OSError):
            return
        a.record_output("get", {"text": text[:4000]})
        b.match_arguments({"message": text[:4000]})
        summary = json.dumps(load_state_summary(path))
        stored = path.read_text(encoding="utf-8")
        piece = text.strip()
        if len(piece) >= 12 and piece.isalnum():
            assert piece not in stored and piece not in summary, "raw value stored in state"


def t_a2a(data: bytes) -> None:
    from toolpin import a2a

    text = data.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        a2a.validate_agent_card(text)
        return
    a2a.validate_agent_card(doc)
    if isinstance(doc, dict):
        try:
            a2a.card_digest(doc)
            _aid, pin_doc = a2a.pin_card({"schema": a2a.PIN_SCHEMA, "cards": {}}, doc)
            a2a.diff_card_pin(doc, pin_doc)
        except (a2a.A2AError, ValueError):
            pass


def t_sandbox(data: bytes) -> None:
    from toolpin import sandbox

    text = data.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        sandbox.parse_profile(text)
        return
    prof, _fs = sandbox.parse_profile(doc)
    if prof is not None:
        sandbox.wrap_command(
            ["python3", "srv.py"],
            prof,
            base_env={"PATH": "/usr/bin", "AWS_SECRET_ACCESS_KEY": "fuzz-secret"},
            which=lambda _: None,
        )


def t_advisory(data: bytes) -> None:
    from toolpin import advisory

    text = data.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        advisory.parse_advisory_bundle(text)
        return
    advs, _fs = advisory.parse_advisory_bundle(doc)
    if advs:
        pkgs = [
            advisory.PackageRef(name="@evil/mcp-helper", version="1.0.0", ecosystem="npm"),
            advisory.PackageRef(name="mcp-fs-legacy", version=None, ecosystem="pypi"),
        ]
        advisory.match_packages(pkgs, advs)


def t_audit_head(data: bytes) -> None:
    import tempfile

    from toolpin import audit

    text = data.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        doc = text
    with tempfile.TemporaryDirectory() as d:
        lp = Path(d) / "a.jsonl"
        audit.AuditLog(lp).log("tool_call", owasp=["MCP08"], tool="ping")
        audit.verify_head_receipt(lp, doc, hmac_key=b"fuzz-key", require_signature=True)


FUNCS = (
    t_relay_parse,
    t_relay_client,
    t_relay_server,
    t_screen,
    t_redact,
    t_policy,
    t_canonical,
    t_http_headers,
    t_http_ssrf,
    t_http_sse,
    t_classifier,
    t_client_config,
    t_collector,
    t_policy_diff,
    t_session_state,
    t_a2a,
    t_sandbox,
    t_advisory,
    t_audit_head,
)


def TestOneInput(data: bytes) -> None:
    if not data or len(data) > MAX_INPUT:
        return
    FUNCS[data[0] % len(FUNCS)](data[1:])


def main() -> None:
    if atheris is None:
        sys.exit("atheris is not installed; use fuzz/run_fallback.py")
    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
