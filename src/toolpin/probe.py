"""Opt-in live Host/Origin probes for configured HTTP MCP servers (Stage 4).

Never runs unless the user passes `--probe-http` (or `toolpin probe`). Probes are minimal
and read-only: an empty HTTP POST with no credentials, strict timeouts and a bounded
response read. By default only loopback targets are probed; private/LAN targets need
`--allow-private-probe`, and addresses are checked with the same SSRF IP tables as
`toolpin http` (explicit, Python-version-independent CIDRs).

Checks (MCP Security Testing Guide: Origin/Host validation; DNS rebinding):
  rebound Host, no Origin                 -> must be rejected (non-2xx)
  rebound Host, loopback Origin           -> must be rejected
  missing/blank Host (raw HTTP/1.1)       -> must be rejected
  malformed Host / duplicate Host         -> must be rejected
  Origin equal to the rebound Host        -> must be rejected
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from toolpin.findings import Finding
from toolpin.http_proxy import _METADATA_HOSTS, validate_ip

REBOUND_HOST = "rebind.invalid"
DEFAULT_TIMEOUT = 3.0
MAX_READ = 4096


@dataclass
class ProbeTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    connect_ip: str
    server: str = ""
    config: str = ""


@dataclass
class ProbeResult:
    check: str
    status: int | None
    outcome: str  # "pass" | "fail" | "error" | "skipped"
    detail: str = ""


@dataclass
class ProbeReport:
    target: str
    server: str
    results: list[ProbeResult] = field(default_factory=list)
    skipped: str | None = None


def _is_loopback_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return a.is_loopback


def resolve_target(
    url: str,
    *,
    allow_private: bool = False,
    server: str = "",
    config: str = "",
    resolver: Any = socket.getaddrinfo,
) -> tuple[ProbeTarget | None, str | None]:
    """Parse and resolve a configured URL; returns (target, skip_reason)."""
    try:
        p = urlsplit(url)
        scheme = p.scheme.lower()
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        return None, "invalid URL"
    if scheme not in ("http", "https") or not host:
        return None, "not an http(s) URL"
    if p.username is not None or p.password is not None:
        # still probe, but never send the credentials
        pass
    if port is None:
        port = 443 if scheme == "https" else 80
    if host in _METADATA_HOSTS:
        return None, "metadata hostname is never probed"
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None, "DNS resolution failed"
    ips = [str(i[4][0]) for i in infos if i[4]]
    if not ips:
        return None, "DNS resolution returned no addresses"
    for ip in ips:
        if _is_loopback_ip(ip):
            continue
        if not allow_private:
            return None, "non-loopback target (pass --allow-private-probe to probe it)"
        reason = validate_ip(ip, allow_private=False)
        if reason and ("link-local" in reason or "169.254" in reason):
            return None, f"link-local/metadata address not probed ({reason})"
        try:
            a = ipaddress.ip_address(ip.split("%", 1)[0])
            if a.is_multicast or a.is_unspecified:
                return None, "multicast or unspecified address not probed"
        except ValueError:
            return None, "invalid resolved address"
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    return ProbeTarget(url, scheme, host, port, path, ips[0].split("%", 1)[0], server, config), None


def _host_header_for(t: ProbeTarget) -> str:
    h = f"[{t.host}]" if ":" in t.host else t.host
    default = 443 if t.scheme == "https" else 80
    return h if t.port == default else f"{h}:{t.port}"


def _connect(t: ProbeTarget, timeout: float) -> socket.socket:
    fam = socket.AF_INET6 if ":" in t.connect_ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((t.connect_ip, t.port))
        if t.scheme == "https":
            ctx = ssl.create_default_context()
            s = ctx.wrap_socket(s, server_hostname=t.host)
    except BaseException:
        s.close()
        raise
    return s


def _read_status(sock: socket.socket) -> int | None:
    data = b""
    while b"\r\n" not in data and len(data) < MAX_READ:
        chunk = sock.recv(min(1024, MAX_READ - len(data)))
        if not chunk:
            break
        data += chunk
    line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split(" ")
    if len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1].isdigit():
        return int(parts[1])
    return None


def _raw_request(t: ProbeTarget, header_lines: list[str], timeout: float) -> int | None:
    """Send POST with exactly the given header lines (allows missing/duplicate Host)."""
    req = f"POST {t.path} HTTP/1.1\r\n" + "".join(h + "\r\n" for h in header_lines)
    req += (
        "Content-Length: 0\r\nConnection: close\r\n"
        "Accept: application/json, text/event-stream\r\n\r\n"
    )
    sock = _connect(t, timeout)
    try:
        sock.sendall(req.encode("latin-1"))
        return _read_status(sock)
    finally:
        sock.close()


CHECKS: tuple[tuple[str, str], ...] = (
    ("rebound_host_no_origin", "probe.rebound_host_accepted"),
    ("rebound_host_loopback_origin", "probe.rebound_host_accepted"),
    ("missing_host", "probe.missing_host_accepted"),
    ("malformed_host", "probe.malformed_host_accepted"),
    ("duplicate_host", "probe.malformed_host_accepted"),
    ("origin_equals_rebound_host", "probe.origin_equals_host_accepted"),
)

CHECK_DESCRIPTIONS = {
    "rebound_host_no_origin": f"rebound Host '{REBOUND_HOST}' without Origin",
    "rebound_host_loopback_origin": f"rebound Host '{REBOUND_HOST}' with loopback Origin",
    "missing_host": "missing Host header (HTTP/1.1)",
    "malformed_host": "malformed Host header 'bad host:99999'",
    "duplicate_host": "duplicate Host headers",
    "origin_equals_rebound_host": f"Origin equal to rebound Host '{REBOUND_HOST}'",
}


def _headers_for(check: str, t: ProbeTarget) -> list[str]:
    real = _host_header_for(t)
    loop_origin = f"Origin: http://127.0.0.1:{t.port}"
    if check == "rebound_host_no_origin":
        return [f"Host: {REBOUND_HOST}"]
    if check == "rebound_host_loopback_origin":
        return [f"Host: {REBOUND_HOST}", loop_origin]
    if check == "missing_host":
        return []
    if check == "malformed_host":
        return ["Host: bad host:99999"]
    if check == "duplicate_host":
        return [f"Host: {real}", f"Host: {REBOUND_HOST}"]
    if check == "origin_equals_rebound_host":
        return [f"Host: {REBOUND_HOST}", f"Origin: http://{REBOUND_HOST}"]
    raise ValueError(check)


def probe_target(t: ProbeTarget, timeout: float = DEFAULT_TIMEOUT) -> ProbeReport:
    rep = ProbeReport(target=_display_url(t), server=t.server)
    # Baseline: the legitimate request must reach an HTTP server at all.
    try:
        base = _raw_request(t, [f"Host: {_host_header_for(t)}"], timeout)
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        rep.skipped = f"baseline connection failed: {type(exc).__name__}"
        return rep
    if base is None:
        rep.skipped = "baseline request did not get an HTTP response"
        return rep
    for check, _rule in CHECKS:
        try:
            status = _raw_request(t, _headers_for(check, t), timeout)
        except (OSError, ssl.SSLError) as exc:
            # A server that drops the connection without answering rejects the request.
            rep.results.append(
                ProbeResult(check, None, "pass", f"connection closed ({type(exc).__name__})")
            )
            continue
        if status is None:
            rep.results.append(ProbeResult(check, None, "pass", "no HTTP response (closed)"))
        elif 200 <= status < 300:
            rep.results.append(
                ProbeResult(check, status, "fail", f"HTTP {status}: request accepted")
            )
        else:
            rep.results.append(ProbeResult(check, status, "pass", f"HTTP {status}: rejected"))
    return rep


def _display_url(t: ProbeTarget) -> str:
    h = f"[{t.host}]" if ":" in t.host else t.host
    return f"{t.scheme}://{h}:{t.port}{t.path.split('?', 1)[0]}"


def probe_findings(reports: list[ProbeReport]) -> list[Finding]:
    rules = dict(CHECKS)
    out: list[Finding] = []
    for rep in reports:
        if rep.skipped:
            out.append(
                Finding(
                    "probe.skipped",
                    "info",
                    f"{rep.target}: not probed: {rep.skipped}",
                    location=rep.target,
                    tool=rep.server or None,
                )
            )
            continue
        for r in rep.results:
            if r.outcome == "fail":
                out.append(
                    Finding(
                        rules[r.check],
                        "high",
                        f"{rep.target} accepted a request with {CHECK_DESCRIPTIONS[r.check]} "
                        f"({r.detail}); possible DNS rebinding / missing Host or Origin validation",
                        location=rep.target,
                        tool=rep.server or None,
                        evidence=r.check,
                    )
                )
    return out


def run_probes(
    entries: list[tuple[str, str, str]],
    *,
    allow_private: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[list[ProbeReport], list[Finding]]:
    """entries: (server name, url, config path)."""
    reports: list[ProbeReport] = []
    skipped: list[Finding] = []
    seen: set[str] = set()
    for server, url, config in entries:
        if url in seen:
            continue
        seen.add(url)
        t, why = resolve_target(url, allow_private=allow_private, server=server, config=config)
        if t is None:
            reports.append(ProbeReport(target="<configured url>", server=server, skipped=why))
            continue
        reports.append(probe_target(t, timeout))
    return reports, probe_findings(reports) + skipped
