"""Streamable HTTP proxy for MCP servers (Stage 3).

Sits between an MCP Streamable HTTP client and an upstream HTTP/HTTPS MCP server while
reusing toolpin.proxy.Proxy for pinning, policy, injection screening, redaction, taint,
confirmations, audit logging and optional OpenTelemetry export.

Implements the MCP Streamable HTTP transport (2025-11-25 and 2026-07-28 draft):
* Origin and Host validation on every incoming request (DNS-rebinding protection).
* MCP-Protocol-Version, Mcp-Method and Mcp-Name header validation (with RFC 9110 ASCII
  checks and Base64 sentinel decoding) -> HTTP 400 with JSON-RPC -32020 (HeaderMismatch).
* Strict credential isolation: client Authorization/Cookie/API-key headers are stripped
  and never forwarded upstream; optional upstream credentials come from a separate env var.
* DNS-pinned SSRF protection on upstream connections (blocks loopback, private, link-local,
  cloud metadata, CGNAT, multicast, reserved, IPv4-mapped IPv6, 6to4, Teredo) with
  redirects disabled by default (or re-validated hop-by-hop with cross-origin auth strip).
* Bounded request/response/SSE sizes and fail-closed SSE JSON-RPC framing.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urljoin, urlsplit

from toolpin.findings import Finding
from toolpin.identity import request_identity_fields
from toolpin.proxy import (
    NOTICE,
    Proxy,
    ProxyConfig,
    _rpc_error,
    parse_message,
)

DEFAULT_LISTEN = "127.0.0.1:8787"
DEFAULT_MAX_REQUEST_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_SSE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_SSE_EVENT_BYTES = 4 * 1024 * 1024
DEFAULT_UPSTREAM_TIMEOUT = 30.0
HEADER_MISMATCH_CODE = -32020

_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:-[A-Za-z0-9._-]{1,32})?$")
_B64_SENTINEL_PREFIX = "=?base64?"
_B64_SENTINEL_SUFFIX = "?="

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-forwarded-authorization",
        "x-client-token",
        "x-session-token",
        "x-secret",
    }
)

_CREDENTIAL_SUFFIXES = (
    "-authorization",
    "-api-key",
    "-auth-token",
    "-access-token",
    "-token",
    "-secret",
    "-credential",
    "-password",
    "-cookie",
)

_FORWARD_CLIENT_HEADERS = frozenset(
    {
        "accept",
        "content-type",
        "mcp-session-id",
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
        "last-event-id",
        "user-agent",
    }
)

_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
        "metadata.packet.net",
    }
)

_BLOCKED_NETS_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Alibaba metadata 100.100.100.200
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local & cloud metadata 169.254.169.254
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_BLOCKED_NETS_V6 = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),  # ULA (includes AWS IPv6 metadata fd00:ec2::254)
    ipaddress.ip_network("fe80::/10"),  # link-local
    ipaddress.ip_network("ff00::/8"),  # multicast
    ipaddress.ip_network("100::/64"),  # discard
    ipaddress.ip_network("2001:db8::/32"),  # documentation
    # Stage 4: Python-version-independent tables matching Python 3.12/3.13 ipaddress
    # (IANA IPv6 Special-Purpose Address Registry). Python 3.11 treats these as global.
    ipaddress.ip_network("2002::/16"),  # 6to4 (deprecated, RFC 7526)
    ipaddress.ip_network("3fff::/20"),  # documentation (RFC 9637)
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use (RFC 8215)
)

# 2001::/23 is "not globally reachable" except these allocations, which Python 3.12+
# reports as global (and Python 3.11 as private): protocol assignments, ORCHIDv2
# (2001:20::/28) and Drone Remote ID (2001:30::/28).
_NON_GLOBAL_V6_TEREDO_BLOCK = ipaddress.ip_network("2001::/23")
_GLOBAL_V6_EXCEPTIONS = (
    ipaddress.ip_network("2001:1::1/128"),
    ipaddress.ip_network("2001:1::2/128"),
    ipaddress.ip_network("2001:3::/32"),
    ipaddress.ip_network("2001:4:112::/48"),
    ipaddress.ip_network("2001:20::/28"),
    ipaddress.ip_network("2001:30::/28"),
)

# IPv6 prefixes whose low 32 bits are an embedded IPv4 address (issue #38).
# ::/96 also contains :: (unspecified) and ::1 (loopback); those stay blocked
# because the embedded IPv4 (0.0.0.0 and 0.0.0.1) is in 0.0.0.0/8.
_EMBEDDED_V4_V6_PREFIXES = (
    (ipaddress.ip_network("64:ff9b::/96"), "NAT64 well-known IPv6"),  # RFC 6052
    (ipaddress.ip_network("::ffff:0:0:0/96"), "IPv4-translated IPv6"),  # SIIT, RFC 2765
    (ipaddress.ip_network("::/96"), "IPv4-compatible IPv6"),  # deprecated, RFC 4291
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


# ------------------------------------------------------------------ errors
class HttpProxyError(Exception):
    """Base error for HTTP proxy failures."""


class SSRFBlockedError(HttpProxyError):
    """Upstream URL or resolved IP was blocked by the SSRF guard."""


class OversizedError(HttpProxyError):
    """Request, response or SSE stream exceeded configured byte limits."""


class MalformedSSEError(HttpProxyError):
    """Upstream SSE stream was malformed or carried invalid JSON-RPC."""


# ------------------------------------------------------- header validation
def is_valid_ascii_header_value(raw: str) -> bool:
    """RFC 9110 field-value check: printable US-ASCII plus SP/HTAB, no CTLs or CR/LF."""
    if not isinstance(raw, str):
        return False
    for ch in raw:
        code = ord(ch)
        if code in (0x09, 0x20):
            continue
        if 0x21 <= code <= 0x7E:
            continue
        return False
    return True


def decode_mcp_header_value(raw: str) -> tuple[str | None, str | None]:
    """Validate an MCP header value (RFC 9110 ASCII) and decode =?base64?...?= sentinel."""
    if not is_valid_ascii_header_value(raw):
        return None, "header contains invalid or non-ASCII characters"
    val = raw.strip(" \t")
    if not val:
        return None, "header value is empty"
    if val.startswith(_B64_SENTINEL_PREFIX) and val.endswith(_B64_SENTINEL_SUFFIX):
        inner = val[len(_B64_SENTINEL_PREFIX) : -len(_B64_SENTINEL_SUFFIX)]
        if not inner or any(c in inner for c in " \t\r\n"):
            return None, "malformed base64 sentinel in MCP header"
        try:
            decoded_bytes = base64.b64decode(inner.encode("ascii"), validate=True)
        except (binascii.Error, ValueError):
            return None, "invalid base64 payload in MCP header"
        try:
            decoded = decoded_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return None, "base64 MCP header payload is not valid UTF-8"
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded):
            return None, "decoded MCP header contains control characters"
        return decoded, None
    if _B64_SENTINEL_PREFIX in val or val.startswith("=?"):
        return None, "malformed encoded-word sentinel in MCP header"
    return val, None


def is_loopback_host(host: str) -> bool:
    """Return True if host is a loopback literal or 'localhost'."""
    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def normalize_origin(origin: str) -> str | None:
    """Normalize an HTTP Origin to 'scheme://host[:port]', or None if invalid."""
    if not is_valid_ascii_header_value(origin):
        return None
    s = origin.strip(" \t")
    if not s or s.lower() == "null" or "*" in s or any(c in s for c in " \t"):
        return None
    try:
        p = urlsplit(s)
    except ValueError:
        return None
    scheme = p.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if p.username is not None or p.password is not None:
        return None
    if p.path not in ("", "/") or p.query or p.fragment:
        return None
    if not p.hostname:
        return None
    try:
        port = p.port
    except ValueError:
        return None
    host = p.hostname.lower()
    if ":" in host:
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


def validate_origin(
    origin: str | None,
    allowed_origins: set[str] | None = None,
    require_origin: bool = False,
) -> Finding | None:
    """Validate incoming Origin header against DNS rebinding and CSRF."""
    if origin is None:
        if require_origin:
            return Finding(
                "http.origin_denied",
                "high",
                "missing required Origin header",
                location="http",
            )
        return None
    norm = normalize_origin(origin)
    if norm is None:
        return Finding(
            "http.origin_denied",
            "high",
            "invalid Origin header",
            location="http",
            evidence=origin[:120],
        )
    if allowed_origins:
        allowed_norm = {n for a in allowed_origins if (n := normalize_origin(a)) is not None}
        if norm not in allowed_norm:
            return Finding(
                "http.origin_denied",
                "high",
                f"Origin '{norm}' is not in the allowed origins list",
                location="http",
                evidence=norm[:120],
            )
        return None
    # Default local posture: allow loopback origins only.
    host = urlsplit(norm).hostname or ""
    if not is_loopback_host(host):
        return Finding(
            "http.origin_denied",
            "high",
            f"non-loopback Origin '{norm}' denied by default",
            location="http",
            evidence=norm[:120],
        )
    return None


def _parse_host_header(raw: str) -> tuple[str, int | None] | None:
    """Parse HTTP Host header into (lowercase_hostname, optional_port)."""
    if not is_valid_ascii_header_value(raw):
        return None
    s = raw.strip(" \t")
    if not s or any(c in s for c in " \t/@?#\\"):
        return None
    try:
        p = urlsplit(f"http://{s}")
    except ValueError:
        return None
    if p.username is not None or p.password is not None or p.path or p.query or p.fragment:
        return None
    if not p.hostname:
        return None
    try:
        port = p.port
    except ValueError:
        return None
    return p.hostname.lower(), port


def validate_host(
    host: str | None,
    allowed_hosts: set[str] | None,
    bind_host: str,
    bind_port: int,
) -> Finding | None:
    """Validate incoming HTTP Host header against DNS rebinding."""
    if not host:
        return Finding("http.host_denied", "high", "missing Host header", location="http")
    parsed = _parse_host_header(host)
    if parsed is None:
        return Finding(
            "http.host_denied",
            "high",
            "malformed Host header",
            location="http",
            evidence=host[:120],
        )
    hostname, port = parsed
    if allowed_hosts:
        ok = False
        for entry in allowed_hosts:
            ep = _parse_host_header(entry)
            if ep is None:
                continue
            ehost, eport = ep
            if hostname == ehost and (eport is None or port == eport):
                ok = True
                break
        if not ok:
            return Finding(
                "http.host_denied",
                "high",
                f"Host '{host.strip()}' is not in the allowed hosts list",
                location="http",
                evidence=host.strip()[:120],
            )
        return None
    if is_loopback_host(bind_host):
        host_ok = is_loopback_host(hostname)
    else:
        host_ok = hostname == bind_host.strip().lower().strip("[]")
    port_ok = port is None or bind_port <= 0 or port == bind_port
    if not (host_ok and port_ok):
        return Finding(
            "http.host_denied",
            "high",
            f"Host '{host.strip()}' does not match listening interface",
            location="http",
            evidence=host.strip()[:120],
        )
    return None


def validate_protocol_version(version: str | None, strict: bool = False) -> Finding | None:
    """Validate MCP-Protocol-Version header syntax when present (or required in strict mode)."""
    if version is None:
        if strict:
            return Finding(
                "http.protocol_version_invalid",
                "medium",
                "missing required MCP-Protocol-Version header",
                location="http",
            )
        return None
    if not is_valid_ascii_header_value(version):
        return Finding(
            "http.protocol_version_invalid",
            "medium",
            "MCP-Protocol-Version contains invalid characters",
            location="http",
            evidence=version[:80],
        )
    v = version.strip(" \t")
    if not _VERSION_RE.match(v):
        return Finding(
            "http.protocol_version_invalid",
            "medium",
            f"invalid MCP-Protocol-Version '{v[:60]}'",
            location="http",
            evidence=v[:80],
        )
    return None


def expected_mcp_headers(body: Any) -> tuple[str | None, str | None]:
    """Return expected (Mcp-Method, Mcp-Name) for a JSON-RPC body."""
    if not isinstance(body, dict):
        return None, None
    method = body.get("method")
    if not isinstance(method, str):
        return None, None
    params = body.get("params")
    if not isinstance(params, dict):
        return method, None
    name: str | None = None
    if method in ("tools/call", "prompts/get"):
        raw = params.get("name")
        if isinstance(raw, str):
            name = raw
    elif method == "resources/read":
        raw = params.get("uri")
        if isinstance(raw, str):
            name = raw
    return method, name


# Headers that MUST NOT appear more than once on an HTTP request (RFC 9110 §7.2,
# RFC 9112 §6.3, and MCP Streamable HTTP singleton transport/auth headers).
SINGLETON_TRANSPORT_HEADERS: tuple[tuple[str, str], ...] = (
    ("host", "Host"),
    ("origin", "Origin"),
    ("content-length", "Content-Length"),
    ("transfer-encoding", "Transfer-Encoding"),
    ("mcp-protocol-version", "MCP-Protocol-Version"),
    ("mcp-session-id", "Mcp-Session-Id"),
    ("last-event-id", "Last-Event-Id"),
    ("authorization", "Authorization"),
)


def validate_duplicate_headers(raw_headers: Sequence[tuple[str, str]]) -> list[Finding]:
    """Reject repeated singleton HTTP/MCP headers before dict collapsing (RFC 9110 §7.2).

    Collapsing repeated headers into a dict silently keeps only the last (or first)
    value, allowing proxy/intermediary disagreement on Host, Origin, Content-Length,
    Transfer-Encoding, or MCP transport headers.
    """
    counts: dict[str, int] = {}
    for name, _value in raw_headers:
        nl = name.lower()
        counts[nl] = counts.get(nl, 0) + 1
    findings: list[Finding] = []
    for key, display in SINGLETON_TRANSPORT_HEADERS:
        n = counts.get(key, 0)
        if n <= 1:
            continue
        if key == "host":
            findings.append(
                Finding(
                    "http.duplicate_host",
                    "high",
                    f"multiple Host headers ({n}) in request (RFC 9110 §7.2)",
                    location="http",
                )
            )
        elif key == "origin":
            findings.append(
                Finding(
                    "http.duplicate_origin",
                    "high",
                    f"multiple Origin headers ({n}) in request",
                    location="http",
                )
            )
        else:
            findings.append(
                Finding(
                    "http.duplicate_header",
                    "high",
                    f"multiple {display} headers ({n}) in request",
                    location="http",
                )
            )
    return findings


def _header_get(headers: Mapping[str, str], target: str) -> str | None:
    tl = target.lower()
    for k, v in headers.items():
        if k.lower() == tl:
            return v
    return None


def validate_mcp_headers(
    headers: Mapping[str, str],
    body: Any,
    strict: bool = False,
) -> Finding | None:
    """Validate Mcp-Method and Mcp-Name headers against the JSON-RPC payload."""
    exp_method, exp_name = expected_mcp_headers(body)
    hdr_method = _header_get(headers, "Mcp-Method")
    hdr_name = _header_get(headers, "Mcp-Name")

    if hdr_method is not None:
        dec_method, err = decode_mcp_header_value(hdr_method)
        if err is not None:
            return Finding(
                "http.header_mismatch",
                "high",
                f"invalid Mcp-Method header: {err}",
                location="http",
                evidence=hdr_method[:120],
            )
        if exp_method is None or dec_method != exp_method:
            return Finding(
                "http.header_mismatch",
                "high",
                f"Mcp-Method header '{dec_method}' does not match JSON-RPC method '{exp_method}'",
                location="http",
                evidence=f"header={dec_method} body={exp_method}"[:120],
            )
    elif strict and exp_method is not None:
        return Finding(
            "http.header_mismatch",
            "high",
            f"missing required Mcp-Method header for '{exp_method}'",
            location="http",
            evidence=exp_method[:120],
        )

    if hdr_name is not None:
        dec_name, err = decode_mcp_header_value(hdr_name)
        if err is not None:
            return Finding(
                "http.header_mismatch",
                "high",
                f"invalid Mcp-Name header: {err}",
                location="http",
                evidence=hdr_name[:120],
            )
        if exp_name is None or dec_name != exp_name:
            return Finding(
                "http.header_mismatch",
                "high",
                f"Mcp-Name header '{dec_name}' does not match JSON-RPC target '{exp_name}'",
                location="http",
                evidence=f"header={dec_name} body={exp_name}"[:120],
            )
    elif strict and exp_name is not None:
        return Finding(
            "http.header_mismatch",
            "high",
            f"missing required Mcp-Name header for '{exp_name}'",
            location="http",
            evidence=exp_name[:120],
        )

    return None


def _is_credential_header(name_lower: str) -> bool:
    if name_lower.startswith("mcp-") or name_lower == "last-event-id":
        return False
    if name_lower in _CREDENTIAL_HEADERS:
        return True
    return any(name_lower.endswith(suf) for suf in _CREDENTIAL_SUFFIXES)


def strip_client_headers(
    headers: Mapping[str, str],
) -> tuple[dict[str, str], list[Finding]]:
    """Return safe upstream headers and findings for any stripped client credentials.

    Credential values are NEVER placed in findings or logs; only the header name is recorded.
    """
    conn_tokens: set[str] = set()
    conn_val = _header_get(headers, "Connection")
    if conn_val:
        conn_tokens = {t.strip().lower() for t in conn_val.split(",") if t.strip()}

    out: dict[str, str] = {}
    findings: list[Finding] = []
    for k, v in headers.items():
        kl = k.lower()
        if _is_credential_header(kl):
            findings.append(
                Finding(
                    "http.token_stripped",
                    "info",
                    f"stripped client credential header '{kl}' before upstream forwarding",
                    location="http",
                    evidence=kl[:120],
                )
            )
            continue
        if kl in _HOP_BY_HOP or kl in conn_tokens:
            continue
        if kl in _FORWARD_CLIENT_HEADERS and is_valid_ascii_header_value(v):
            out[k] = v.strip(" \t")
    return out, findings


# --------------------------------------------------------- SSRF protection
@dataclasses.dataclass(frozen=True)
class ParsedUpstream:
    scheme: str
    host: str
    port: int
    path_query: str
    origin: tuple[str, str, int]

    @property
    def host_header(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return h if self.port == default else f"{h}:{self.port}"


def _ip_block_reason(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str | None:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            r = _ip_block_reason(ip.ipv4_mapped)
            if r:
                return f"IPv4-mapped IPv6 ({r})"
        if ip.sixtofour is not None:
            r = _ip_block_reason(ip.sixtofour)
            if r:
                return f"6to4 IPv6 ({r})"
        if ip.teredo is not None:
            srv, cli = ip.teredo
            for sub in (srv, cli):
                r = _ip_block_reason(sub)
                if r:
                    return f"Teredo IPv6 ({r})"
        # Issue #38: prefixes that carry an IPv4 address in the low 32 bits. Judge them
        # by that embedded IPv4 address, as IPv4-mapped addresses already are. A public
        # embedded IPv4 stays allowed (the whole 6to4 2002::/16 range is still blocked).
        for net, label in _EMBEDDED_V4_V6_PREFIXES:
            if ip in net:
                r = _ip_block_reason(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
                if r:
                    return f"{label} ({r})"
                break
        for net in _BLOCKED_NETS_V6:
            if ip in net:
                return f"non-public IPv6 address in {net}"
        if ip in _NON_GLOBAL_V6_TEREDO_BLOCK and not any(
            ip in net for net in _GLOBAL_V6_EXCEPTIONS
        ):
            return f"non-public IPv6 address in {_NON_GLOBAL_V6_TEREDO_BLOCK}"
        # No fallback to ip.is_global: its tables differ between Python 3.11 and 3.12+.
        return None
    for net in _BLOCKED_NETS_V4:
        if ip in net:
            return f"non-public IPv4 address in {net}"
    # No fallback to ip.is_global (see above); the explicit list covers every non-global
    # IPv4 range of Python 3.12/3.13.
    return None


def validate_ip(ip_str: str, allow_private: bool = False) -> str | None:
    """Return a block reason if ip_str is disallowed, or None if allowed."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return f"invalid IP address '{ip_str[:60]}'"
    if allow_private:
        if ip.is_multicast or ip.is_unspecified:
            return "multicast or unspecified IP address"
        return None
    return _ip_block_reason(ip)


def validate_upstream_url(
    url: str,
    allow_private: bool = False,
) -> tuple[ParsedUpstream | None, str | None]:
    """Validate an upstream HTTP(S) URL against SSRF and URL smuggling."""
    if not isinstance(url, str) or not url.strip():
        return None, "upstream URL is empty"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        return None, "upstream URL contains control characters"
    try:
        p = urlsplit(url.strip())
    except ValueError as exc:
        return None, f"malformed upstream URL: {exc}"
    scheme = p.scheme.lower()
    if scheme not in ("http", "https"):
        return None, f"disallowed upstream scheme '{scheme or '<empty>'}' (only http/https)"
    if p.username is not None or p.password is not None:
        return None, "upstream URL must not contain userinfo credentials"
    if not p.hostname:
        return None, "upstream URL has no hostname"
    try:
        port = p.port
    except ValueError:
        return None, "upstream URL has an invalid port"
    if port is None:
        port = 443 if scheme == "https" else 80
    elif not (1 <= port <= 65535):
        return None, f"upstream port out of range: {port}"
    host = p.hostname.lower().rstrip(".")
    if not host:
        return None, "upstream URL has empty hostname"
    if not allow_private:
        if host in _METADATA_HOSTS or (host.endswith(".internal") and "metadata" in host):
            return None, f"upstream host '{host}' is a blocked metadata hostname"
        if host == "localhost" or host.endswith(".localhost"):
            return None, f"upstream host '{host}' is loopback (pass --allow-private-upstream)"
        # If host is already an IP literal, validate immediately.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            reason = validate_ip(host, allow_private=False)
            if reason:
                return None, f"upstream IP '{host}' blocked: {reason}"
    path = p.path or "/"
    path_query = f"{path}?{p.query}" if p.query else path
    return ParsedUpstream(scheme, host, port, path_query, (scheme, host, port)), None


def resolve_and_validate(
    host: str,
    port: int,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> tuple[str | None, str | None]:
    """Resolve host once, validate EVERY returned IP, and return the pinned IP."""
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return None, f"DNS resolution failed for '{host}': {exc}"
    if not infos:
        return None, f"DNS resolution returned no addresses for '{host}'"
    chosen: str | None = None
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        reason = validate_ip(ip_str, allow_private=allow_private)
        if reason is not None:
            return None, f"resolved IP '{ip_str}' for '{host}' blocked: {reason}"
        if chosen is None:
            chosen = ip_str
    if chosen is None:
        return None, f"DNS resolution returned no usable addresses for '{host}'"
    return chosen, None


# ------------------------------------------------- OAuth resource_metadata (#45)
_AUTH_TOKEN_SEP = set(' \t,()<>@;:\\"/[]?={}')


def _auth_tokens(value: str) -> list[tuple[str, str | None]]:
    """Split a WWW-Authenticate value into (name, value-or-None) items.

    A bare token (scheme or challenge name) has value None; ``name=value`` items carry the
    decoded value (quoted-string escapes removed). Malformed input ends the scan early.
    """
    items: list[tuple[str, str | None]] = []
    i, n = 0, len(value)
    while i < n:
        while i < n and value[i] in " \t,":
            i += 1
        if i >= n:
            break
        start = i
        while i < n and value[i] not in _AUTH_TOKEN_SEP:
            i += 1
        if i == start:
            i += 1  # unexpected separator character: skip it
            continue
        name = value[start:i]
        j = i
        while j < n and value[j] in " \t":
            j += 1
        if j >= n or value[j] != "=":
            items.append((name, None))
            continue
        j += 1
        while j < n and value[j] in " \t":
            j += 1
        if j < n and value[j] == '"':
            j += 1
            buf: list[str] = []
            closed = False
            while j < n:
                c = value[j]
                if c == "\\" and j + 1 < n:
                    buf.append(value[j + 1])
                    j += 2
                    continue
                if c == '"':
                    closed = True
                    j += 1
                    break
                buf.append(c)
                j += 1
            items.append((name, "".join(buf)))
            i = j if closed else n
            continue
        start = j
        while j < n and value[j] not in " \t,":
            j += 1
        items.append((name, value[start:j]))
        i = j
    return items


def resource_metadata_urls(values: list[str]) -> list[str]:
    """Every ``resource_metadata`` auth-param value in WWW-Authenticate header values."""
    out: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        for name, val in _auth_tokens(value):
            if val is not None and name.lower() == "resource_metadata":
                out.append(val.strip())
    return out


def check_oauth_metadata(
    status: int, values: list[str], allow_private: bool = False
) -> list[Finding]:
    """Findings for resource_metadata URLs on an upstream 401 that fail SSRF validation.

    Each advertised URL is checked with ``validate_upstream_url``: only http/https, no
    userinfo, and (unless ``allow_private``) no metadata hostnames, localhost, or IP
    literals in private, loopback, link-local or other non-public ranges, including
    IPv4-mapped, 6to4, Teredo, NAT64, SIIT and IPv4-compatible IPv6 forms. Hostnames are
    not resolved here. Only the first hop is visible: later OAuth discovery, token and
    redirect requests go from the client straight to third-party hosts.
    """
    if status != 401:
        return []
    findings: list[Finding] = []
    for url in resource_metadata_urls(values):
        _parsed, err = validate_upstream_url(url, allow_private=allow_private)
        if err is None and not url:
            err = "resource_metadata URL is empty"
        if err is not None:
            try:
                host = urlsplit(url).hostname or ""
            except ValueError:
                host = ""
            findings.append(
                Finding(
                    "http.oauth_metadata_denied",
                    "high",
                    f"upstream 401 WWW-Authenticate resource_metadata URL"
                    f"{f' for host {host!r}' if host else ''} rejected: {err}",
                    location="http",
                    evidence=host[:120],
                )
            )
    return findings


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP (no second DNS lookup)."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float = DEFAULT_UPSTREAM_TIMEOUT,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pre-validated IP with SNI/cert verification for host."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float = DEFAULT_UPSTREAM_TIMEOUT,
        context: ssl.SSLContext | None = None,
    ) -> None:
        ctx = context or ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


@dataclasses.dataclass
class UpstreamResponse:
    status: int
    reason: str
    headers: dict[str, str]
    response: http.client.HTTPResponse
    conn: http.client.HTTPConnection
    # Every WWW-Authenticate value (a dict keeps only the last repeated header).
    www_authenticate: list[str] = dataclasses.field(default_factory=list)

    def close(self) -> None:
        try:
            self.response.close()
        finally:
            self.conn.close()


class UpstreamClient:
    """SSRF-hardened HTTP(S) client with DNS pinning and redirect re-validation."""

    def __init__(
        self,
        url: str,
        *,
        allow_private: bool = False,
        max_redirects: int = 0,
        timeout: float = DEFAULT_UPSTREAM_TIMEOUT,
        upstream_auth: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    ) -> None:
        parsed, err = validate_upstream_url(url, allow_private=allow_private)
        if err or parsed is None:
            raise SSRFBlockedError(err or "invalid upstream URL")
        self.url = url.strip()
        self.parsed = parsed
        self.allow_private = allow_private
        self.max_redirects = max(0, max_redirects)
        self.timeout = timeout
        self._upstream_auth = upstream_auth
        self._ssl_context = ssl_context
        self._resolver = resolver

    def open(
        self,
        method: str,
        headers: dict[str, str],
        body: bytes | None = None,
    ) -> UpstreamResponse:
        """Open a DNS-pinned upstream request, re-validating any allowed redirect hops."""
        current_url = self.url
        cur_method = method
        cur_body = body
        send_auth = self._upstream_auth is not None
        initial_origin = self.parsed.origin

        for hop in range(self.max_redirects + 1):
            parsed, err = validate_upstream_url(current_url, allow_private=self.allow_private)
            if err or parsed is None:
                raise SSRFBlockedError(err or "invalid upstream URL")
            pinned_ip, err = resolve_and_validate(
                parsed.host,
                parsed.port,
                allow_private=self.allow_private,
                resolver=self._resolver,
            )
            if err or pinned_ip is None:
                raise SSRFBlockedError(err or "DNS validation failed")

            req_headers = dict(headers)
            req_headers["Host"] = parsed.host_header
            if send_auth and self._upstream_auth and parsed.origin == initial_origin:
                req_headers["Authorization"] = self._upstream_auth
            else:
                req_headers.pop("Authorization", None)
                req_headers.pop("authorization", None)

            if parsed.scheme == "https":
                conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                    parsed.host,
                    parsed.port,
                    pinned_ip,
                    timeout=self.timeout,
                    context=self._ssl_context,
                )
            else:
                conn = _PinnedHTTPConnection(
                    parsed.host,
                    parsed.port,
                    pinned_ip,
                    timeout=self.timeout,
                )
            try:
                conn.request(cur_method, parsed.path_query, body=cur_body, headers=req_headers)
                resp = conn.getresponse()
            except Exception:
                conn.close()
                raise

            raw_resp_headers = resp.getheaders()
            resp_headers = {k: v for k, v in raw_resp_headers}
            if resp.status in _REDIRECT_STATUSES:
                loc = _header_get(resp_headers, "Location")
                resp.close()
                conn.close()
                if not loc:
                    raise SSRFBlockedError(f"upstream returned {resp.status} without Location")
                if hop >= self.max_redirects:
                    raise SSRFBlockedError(
                        f"upstream redirect ({resp.status}) blocked "
                        f"(max_redirects={self.max_redirects})"
                    )
                next_url = urljoin(current_url, loc.strip())
                next_parsed, next_err = validate_upstream_url(
                    next_url, allow_private=self.allow_private
                )
                if next_err or next_parsed is None:
                    raise SSRFBlockedError(f"redirect target blocked: {next_err}")
                if next_parsed.origin != initial_origin:
                    send_auth = False
                if resp.status == 303 and cur_method not in ("GET", "HEAD"):
                    cur_method = "GET"
                    cur_body = None
                current_url = next_url
                continue

            return UpstreamResponse(
                status=resp.status,
                reason=resp.reason,
                headers=resp_headers,
                response=resp,
                conn=conn,
                www_authenticate=[
                    v for k, v in raw_resp_headers if k.lower() == "www-authenticate"
                ],
            )

        raise SSRFBlockedError("too many upstream redirects")


# -------------------------------------------------------------- SSE parser
@dataclasses.dataclass(frozen=True)
class SSEEvent:
    data: str
    event: str | None = None
    event_id: str | None = None
    retry: str | None = None


def iter_sse_events(
    stream: Any,
    *,
    max_event_bytes: int = DEFAULT_MAX_SSE_EVENT_BYTES,
    max_stream_bytes: int = DEFAULT_MAX_SSE_BYTES,
) -> Iterator[SSEEvent]:
    """Parse a text/event-stream byte stream with strict size and syntax checks."""
    total_bytes = 0
    buf = bytearray()
    event_type: str | None = None
    event_id: str | None = None
    retry: str | None = None
    data_lines: list[str] = []
    event_bytes = 0
    eof = False

    def next_line() -> bytes | None:
        nonlocal total_bytes, eof
        while True:
            # Find earliest \n or \r
            idx_n = buf.find(b"\n")
            idx_r = buf.find(b"\r")
            if idx_r != -1 and (idx_n == -1 or idx_r < idx_n):
                # Wait for one more byte if \r is at the very end and not EOF (could be \r\n)
                if idx_r == len(buf) - 1 and not eof:
                    chunk = stream.read(4096)
                    if not chunk:
                        eof = True
                    else:
                        total_bytes += len(chunk)
                        if total_bytes > max_stream_bytes:
                            raise OversizedError(f"SSE stream exceeded {max_stream_bytes} bytes")
                        buf.extend(chunk)
                        continue
                if idx_r + 1 < len(buf) and buf[idx_r + 1] == ord("\n"):
                    line = bytes(buf[:idx_r])
                    del buf[: idx_r + 2]
                    return line
                line = bytes(buf[:idx_r])
                del buf[: idx_r + 1]
                return line
            if idx_n != -1:
                line = bytes(buf[:idx_n])
                del buf[: idx_n + 1]
                return line
            if len(buf) > max_event_bytes:
                raise OversizedError(f"SSE line exceeded {max_event_bytes} bytes")
            if eof:
                if buf:
                    line = bytes(buf)
                    buf.clear()
                    return line
                return None
            chunk = stream.read(4096)
            if not chunk:
                eof = True
                continue
            total_bytes += len(chunk)
            if total_bytes > max_stream_bytes:
                raise OversizedError(f"SSE stream exceeded {max_stream_bytes} bytes")
            buf.extend(chunk)

    first_line = True
    while True:
        raw_line = next_line()
        if raw_line is None:
            break
        if first_line and raw_line.startswith(b"\xef\xbb\xbf"):
            raw_line = raw_line[3:]
        first_line = False
        if b"\x00" in raw_line:
            raise MalformedSSEError("SSE stream contains NUL byte")
        event_bytes += len(raw_line) + 1
        if event_bytes > max_event_bytes:
            raise OversizedError(f"SSE event exceeded {max_event_bytes} bytes")
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedSSEError(f"SSE stream is not valid UTF-8: {exc}") from exc

        if line == "":
            if data_lines:
                yield SSEEvent(
                    data="\n".join(data_lines),
                    event=event_type,
                    event_id=event_id,
                    retry=retry,
                )
            event_type = None
            event_id = None
            retry = None
            data_lines = []
            event_bytes = 0
            continue

        if line.startswith(":"):
            continue
        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field, value = line, ""

        if field == "data":
            data_lines.append(value)
        elif field == "event":
            event_type = value
        elif field == "id":
            if "\x00" not in value:
                event_id = value
        elif field == "retry":
            if value.isdigit():
                retry = value


def format_sse_event(
    msg: dict,
    *,
    event_type: str | None = None,
    event_id: str | None = None,
) -> bytes:
    """Serialize a JSON-RPC message as a safe SSE event frame."""
    lines: list[str] = []
    if event_type and is_valid_ascii_header_value(event_type):
        lines.append(f"event: {event_type}")
    if event_id and is_valid_ascii_header_value(event_id):
        lines.append(f"id: {event_id}")
    try:
        payload = json.dumps(msg, ensure_ascii=False)
    except UnicodeEncodeError:
        payload = json.dumps(msg)
    lines.append(f"data: {payload}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


# ---------------------------------------------------------- _HttpRelay
class _HttpRelay(Proxy):
    """Subclass of toolpin.proxy.Proxy that captures writes in thread-local buffers.

    All pinning, policy, screening, redaction, taint, confirmation, audit and telemetry
    logic is inherited directly from Proxy without duplication.
    """

    def __init__(
        self,
        cfg: ProxyConfig,
        internal_sender: Callable[[dict], list[dict]] | None = None,
    ) -> None:
        super().__init__(cfg)
        self._local = threading.local()
        self._internal_sender = internal_sender

    def _begin_capture(self) -> tuple[list[dict], list[dict]]:
        to_client: list[dict] = []
        to_server: list[dict] = []
        self._local.to_client = to_client
        self._local.to_server = to_server
        return to_client, to_server

    def _write_client(self, msg: dict) -> None:
        buf = getattr(self._local, "to_client", None)
        if buf is not None:
            buf.append(msg)

    def _write_server(self, msg: dict | bytes) -> None:
        buf = getattr(self._local, "to_server", None)
        if buf is not None:
            if isinstance(msg, bytes):
                parsed, err = parse_message(msg)
                if err is None and isinstance(parsed, dict):
                    buf.append(parsed)
            else:
                buf.append(msg)

    def _refresh_tools(self, cursor: str | None = None) -> None:
        """Synchronously fetch tools/list from the HTTP upstream so pinning works on demand."""
        if self._internal_sender is None:
            self._refresh_failed = True
            self.tools_known.set()
            return
        prev_client = getattr(self._local, "to_client", None)
        prev_server = getattr(self._local, "to_server", None)
        try:
            self._begin_capture()
            super()._refresh_tools(cursor=cursor)
            reqs = list(self._local.to_server)
        finally:
            self._local.to_client = prev_client
            self._local.to_server = prev_server
        for req in reqs:
            try:
                replies = self._internal_sender(req)
            except Exception as exc:
                self._refresh_failed = True
                self.tools_known.set()
                self._event("tools_refresh_failed", reason=str(exc), owasp=["MCP03", "MCP08"])
                return
            for reply in replies:
                self._feed_server_isolated(reply)
            if not replies:
                self._refresh_failed = True
                self.tools_known.set()

    def _feed_server_isolated(self, msg: Any) -> None:
        prev_client = getattr(self._local, "to_client", None)
        prev_server = getattr(self._local, "to_server", None)
        try:
            self._begin_capture()
            self._from_server(msg)
        finally:
            self._local.to_client = prev_client
            self._local.to_server = prev_server

    def process_client(self, msg: Any) -> tuple[list[dict], list[dict]]:
        to_client, to_server = self._begin_capture()
        try:
            self._from_client(msg)
            return list(to_client), list(to_server)
        finally:
            self._local.to_client = None
            self._local.to_server = None

    def process_server(self, msg: Any) -> tuple[list[dict], list[dict]]:
        to_client, to_server = self._begin_capture()
        try:
            self._from_server(msg)
            return list(to_client), list(to_server)
        finally:
            self._local.to_client = None
            self._local.to_server = None


# ----------------------------------------------------------- HTTP server
@dataclasses.dataclass
class HttpProxyConfig:
    upstream_url: str
    listen_host: str = "127.0.0.1"
    listen_port: int = 8787
    allow_non_loopback: bool = False
    allow_private_upstream: bool = False
    allowed_origins: set[str] = dataclasses.field(default_factory=set)
    require_origin: bool = False
    allowed_hosts: set[str] = dataclasses.field(default_factory=set)
    strict_headers: bool = False
    upstream_auth_env: str | None = None
    max_redirects: int = 0
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_sse_bytes: int = DEFAULT_MAX_SSE_BYTES
    max_sse_event_bytes: int = DEFAULT_MAX_SSE_EVENT_BYTES
    upstream_timeout: float = DEFAULT_UPSTREAM_TIMEOUT
    proxy: ProxyConfig = dataclasses.field(default_factory=lambda: ProxyConfig(command=["http"]))


def parse_listen(value: str) -> tuple[str, int]:
    """Parse 'HOST:PORT' or '[IPv6]:PORT' into (host, port)."""
    s = value.strip()
    if s.startswith("["):
        if "]:" not in s:
            raise ValueError(f"invalid --listen address '{value}': expected [ipv6]:port")
        host, port_s = s[1:].split("]:", 1)
    elif ":" in s:
        host, port_s = s.rsplit(":", 1)
    else:
        raise ValueError(f"invalid --listen address '{value}': expected host:port")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise ValueError(f"invalid --listen port in '{value}'") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"invalid --listen port {port}")
    return host, port


def _resolve_upstream_auth(env_name: str | None) -> str | None:
    if not env_name:
        return None
    val = os.environ.get(env_name, "").strip()
    if not val:
        raise ValueError(f"environment variable '{env_name}' for --upstream-auth-env is empty")
    if not is_valid_ascii_header_value(val):
        raise ValueError(f"environment variable '{env_name}' contains invalid header characters")
    if " " not in val:
        return f"Bearer {val}"
    return val


def _read_bounded_body(rfile: Any, headers: Mapping[str, str], limit: int) -> bytes:
    """Read an HTTP request body with a strict byte cap (Content-Length or chunked)."""
    te = (_header_get(headers, "Transfer-Encoding") or "").lower()
    if "chunked" in te:
        out = bytearray()
        while True:
            size_line = rfile.readline(1024)
            if not size_line:
                break
            size_str = size_line.split(b";", 1)[0].strip()
            try:
                chunk_len = int(size_str, 16)
            except ValueError as exc:
                raise HttpProxyError("malformed chunked request body") from exc
            if chunk_len == 0:
                # Consume trailing CRLF / trailer headers
                while True:
                    trailer = rfile.readline(1024)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            if len(out) + chunk_len > limit:
                raise OversizedError(f"request body exceeded {limit} bytes")
            chunk = rfile.read(chunk_len)
            if len(chunk) != chunk_len:
                raise HttpProxyError("truncated chunked request body")
            out.extend(chunk)
            rfile.read(2)  # CRLF
        return bytes(out)

    cl_raw = _header_get(headers, "Content-Length")
    if cl_raw is None:
        return b""
    try:
        cl = int(cl_raw.strip())
    except ValueError as exc:
        raise HttpProxyError("invalid Content-Length header") from exc
    if cl < 0:
        raise HttpProxyError("negative Content-Length header")
    if cl > limit:
        raise OversizedError(f"request Content-Length {cl} exceeded {limit} bytes")
    data = rfile.read(cl)
    if len(data) > limit:
        raise OversizedError(f"request body exceeded {limit} bytes")
    return data


def _read_bounded_response(resp: http.client.HTTPResponse, limit: int) -> bytes:
    cl_raw = resp.getheader("Content-Length")
    if cl_raw is not None:
        try:
            cl = int(cl_raw.strip())
        except ValueError:
            cl = -1
        if cl > limit:
            raise OversizedError(f"upstream response Content-Length {cl} exceeded {limit} bytes")
    out = bytearray()
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        out.extend(chunk)
        if len(out) > limit:
            raise OversizedError(f"upstream response exceeded {limit} bytes")
    return bytes(out)


class HttpProxyServer:
    """Runnable Streamable HTTP security proxy server."""

    def __init__(
        self,
        cfg: HttpProxyConfig,
        *,
        ssl_context: ssl.SSLContext | None = None,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    ) -> None:
        if not cfg.allow_non_loopback and not is_loopback_host(cfg.listen_host):
            raise ValueError(
                f"refusing to bind non-loopback address '{cfg.listen_host}' "
                f"(pass --allow-non-loopback to override)"
            )
        upstream_auth = _resolve_upstream_auth(cfg.upstream_auth_env)
        self.cfg = cfg
        self.upstream = UpstreamClient(
            cfg.upstream_url,
            allow_private=cfg.allow_private_upstream,
            max_redirects=cfg.max_redirects,
            timeout=cfg.upstream_timeout,
            upstream_auth=upstream_auth,
            ssl_context=ssl_context,
            resolver=resolver,
        )
        self.relay = _HttpRelay(cfg.proxy, internal_sender=self._send_internal_rpc)
        self._last_session_id: str | None = None
        self._session_lock = threading.Lock()
        self.httpd = self._build_server()
        self.listen_host, self.listen_port = self.httpd.server_address[:2]

    def _build_server(self) -> ThreadingHTTPServer:
        parent = self

        class _Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def __init__(self, addr: tuple[str, int], handler: type[BaseHTTPRequestHandler]):
                if ":" in addr[0]:
                    self.address_family = socket.AF_INET6
                super().__init__(addr, handler)

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                if parent.cfg.proxy.verbose:
                    sys.stderr.write(f"{NOTICE} [http] {fmt % args}\n")
                    sys.stderr.flush()

            def do_POST(self) -> None:
                parent._handle_post(self)

            def do_GET(self) -> None:
                parent._handle_get(self)

            def do_DELETE(self) -> None:
                parent._handle_delete(self)

            def _unsupported(self) -> None:
                parent._send_json(
                    self,
                    405,
                    _rpc_error(None, -32600, f"{NOTICE} method {self.command} not allowed"),
                    extra_headers={"Allow": "POST, GET, DELETE"},
                )

            do_PUT = _unsupported
            do_PATCH = _unsupported
            do_HEAD = _unsupported
            do_OPTIONS = _unsupported

        return _Server((self.cfg.listen_host, self.cfg.listen_port), _Handler)

    def _send_internal_rpc(self, msg: dict) -> list[dict]:
        """Send an internal JSON-RPC request (e.g. tools/list refresh) to upstream."""
        body = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Mcp-Method": str(msg.get("method", "")),
        }
        with self._session_lock:
            sid = self._last_session_id
        if sid:
            headers["Mcp-Session-Id"] = sid
        up = self.upstream.open("POST", headers, body)
        try:
            ctype = (_header_get(up.headers, "Content-Type") or "").lower()
            if "text/event-stream" in ctype:
                out: list[dict] = []
                for ev in iter_sse_events(
                    up.response,
                    max_event_bytes=self.cfg.max_sse_event_bytes,
                    max_stream_bytes=self.cfg.max_sse_bytes,
                ):
                    parsed, err = parse_message(ev.data.encode("utf-8"))
                    if err or not isinstance(parsed, dict):
                        raise MalformedSSEError(f"invalid JSON-RPC in SSE refresh: {err}")
                    out.append(parsed)
                return out
            raw = _read_bounded_response(up.response, self.cfg.max_response_bytes)
            if not raw.strip():
                return []
            parsed, err = parse_message(raw)
            if err or not isinstance(parsed, dict):
                raise HttpProxyError(f"invalid JSON-RPC in upstream refresh: {err}")
            return [parsed]
        finally:
            up.close()

    def _send_json(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        payload: dict,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        try:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:
            raw = json.dumps(payload).encode("ascii")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(raw)))
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            if is_valid_ascii_header_value(v):
                handler.send_header(k, v)
        handler.end_headers()
        handler.wfile.write(raw)

    def _send_empty(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        handler.send_response(status)
        handler.send_header("Content-Length", "0")
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            if is_valid_ascii_header_value(v):
                handler.send_header(k, v)
        handler.end_headers()

    def _check_transport_headers(
        self,
        handler: BaseHTTPRequestHandler,
        headers: dict[str, str],
        *,
        strict_version: bool = False,
        raw_headers: Sequence[tuple[str, str]] | None = None,
    ) -> bool:
        """Validate duplicate singleton headers, Host, Origin and MCP-Protocol-Version."""
        raw = list(raw_headers) if raw_headers is not None else list(handler.headers.items())
        dup_findings = validate_duplicate_headers(raw)
        if dup_findings:
            self.relay._event(
                "http_request",
                dup_findings,
                method=handler.command,
                path=handler.path,
                status=400,
                decision="deny",
            )
            self._send_json(
                handler,
                400,
                _rpc_error(None, -32600, f"{NOTICE} {dup_findings[0].message}"),
            )
            return False

        f_host = validate_host(
            _header_get(headers, "Host"),
            self.cfg.allowed_hosts or None,
            self.listen_host,
            self.listen_port,
        )
        if f_host is not None:
            self.relay._event(
                "http_request",
                [f_host],
                method=handler.command,
                path=handler.path,
                status=403,
                decision="deny",
            )
            self._send_json(handler, 403, _rpc_error(None, -32600, f"{NOTICE} {f_host.message}"))
            return False

        f_origin = validate_origin(
            _header_get(headers, "Origin"),
            self.cfg.allowed_origins or None,
            require_origin=self.cfg.require_origin,
        )
        if f_origin is not None:
            self.relay._event(
                "http_request",
                [f_origin],
                method=handler.command,
                path=handler.path,
                status=403,
                decision="deny",
            )
            self._send_json(handler, 403, _rpc_error(None, -32600, f"{NOTICE} {f_origin.message}"))
            return False

        f_ver = validate_protocol_version(
            _header_get(headers, "MCP-Protocol-Version"),
            strict=strict_version,
        )
        if f_ver is not None:
            self.relay._event(
                "http_request",
                [f_ver],
                method=handler.command,
                path=handler.path,
                status=400,
                decision="deny",
            )
            self._send_json(
                handler,
                400,
                _rpc_error(None, HEADER_MISMATCH_CODE, f"{NOTICE} HeaderMismatch: {f_ver.message}"),
            )
            return False

        return True

    def _stream_sse_to_client(
        self,
        handler: BaseHTTPRequestHandler,
        up: UpstreamResponse,
        extra_headers: dict[str, str],
        pre_findings: list[Finding],
    ) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Connection", "close")
        for k, v in extra_headers.items():
            if is_valid_ascii_header_value(v):
                handler.send_header(k, v)
        handler.end_headers()
        handler.close_connection = True

        stream_findings = list(pre_findings)
        try:
            for ev in iter_sse_events(
                up.response,
                max_event_bytes=self.cfg.max_sse_event_bytes,
                max_stream_bytes=self.cfg.max_sse_bytes,
            ):
                parsed, err = parse_message(ev.data.encode("utf-8"))
                if err or not isinstance(parsed, dict):
                    raise MalformedSSEError(
                        f"malformed JSON-RPC in SSE data: {err or 'non-object'}"
                    )
                to_client, _to_server = self.relay.process_server(parsed)
                for msg in to_client:
                    frame = format_sse_event(msg, event_type=ev.event, event_id=ev.event_id)
                    handler.wfile.write(frame)
                    handler.wfile.flush()
        except OversizedError as exc:
            f = Finding("http.oversized", "high", str(exc), location="http")
            stream_findings.append(f)
            self.relay._event(
                "http_request",
                stream_findings,
                method=handler.command,
                path=handler.path,
                status=502,
                decision="deny",
            )
            return
        except MalformedSSEError as exc:
            f = Finding("http.malformed_sse", "high", str(exc), location="http")
            stream_findings.append(f)
            self.relay._event(
                "http_request",
                stream_findings,
                method=handler.command,
                path=handler.path,
                status=502,
                decision="deny",
            )
            return
        except BrokenPipeError:
            return

        self.relay._event(
            "http_request",
            stream_findings or None,
            method=handler.command,
            path=handler.path,
            status=200,
            decision="allow",
            **({"owasp": ["MCP08"]} if not (stream_findings or None) else {}),
        )

    def _handle_post(self, handler: BaseHTTPRequestHandler) -> None:
        headers = {k: v for k, v in handler.headers.items()}
        if not self._check_transport_headers(
            handler, headers, strict_version=self.cfg.strict_headers
        ):
            return

        try:
            raw = _read_bounded_body(handler.rfile, headers, self.cfg.max_request_bytes)
        except OversizedError as exc:
            f = Finding("http.oversized", "medium", str(exc), location="http")
            self.relay._event(
                "http_request",
                [f],
                method="POST",
                path=handler.path,
                status=413,
                decision="deny",
            )
            self._send_json(handler, 413, _rpc_error(None, -32600, f"{NOTICE} {exc}"))
            return
        except HttpProxyError as exc:
            self.relay._event(
                "http_request",
                method="POST",
                path=handler.path,
                status=400,
                decision="deny",
                owasp=["MCP08"],
            )
            self._send_json(handler, 400, _rpc_error(None, -32700, f"{NOTICE} {exc}"))
            return

        msg, err = parse_message(raw)
        if err or not isinstance(msg, dict):
            self.relay._event(
                "http_request",
                method="POST",
                path=handler.path,
                status=400,
                decision="deny",
                owasp=["MCP08"],
            )
            self._send_json(
                handler,
                400,
                _rpc_error(
                    None, -32700, f"{NOTICE} invalid JSON-RPC object: {err or 'non-object'}"
                ),
            )
            return

        f_hdr = validate_mcp_headers(headers, msg, strict=self.cfg.strict_headers)
        if f_hdr is not None:
            rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
            self.relay._event(
                "http_request",
                [f_hdr],
                method="POST",
                path=handler.path,
                status=400,
                decision="deny",
            )
            self._send_json(
                handler,
                400,
                _rpc_error(rid, HEADER_MISMATCH_CODE, f"{NOTICE} HeaderMismatch: {f_hdr.message}"),
            )
            return

        fwd_headers, strip_findings = strip_client_headers(headers)
        fwd_headers.setdefault("Content-Type", "application/json")
        fwd_headers.setdefault("Accept", "application/json, text/event-stream")
        sid_in = _header_get(fwd_headers, "Mcp-Session-Id")
        if sid_in:
            with self._session_lock:
                self._last_session_id = sid_in

        self.relay.set_request_identity(
            request_identity_fields(self.relay.cfg.identity, handler.headers)
        )
        try:
            return self._handle_post_body(handler, headers, msg, strip_findings, fwd_headers)
        finally:
            self.relay.set_request_identity(None)

    def _handle_post_body(
        self,
        handler: BaseHTTPRequestHandler,
        headers: dict,
        msg: dict,
        strip_findings: Any,
        fwd_headers: Any,
    ) -> None:
        to_client, to_server = self.relay.process_client(msg)
        if to_client and not to_server:
            # toolpin answered itself (blocked call, policy deny, confirmation, malformed)
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="POST",
                path=handler.path,
                status=200,
                decision="deny",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            self._send_json(handler, 200, to_client[0])
            return

        if not to_server:
            # Dropped invalid/un-ided request
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="POST",
                path=handler.path,
                status=400,
                decision="deny",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            self._send_json(handler, 400, _rpc_error(None, -32600, f"{NOTICE} request rejected"))
            return

        is_notification = "id" not in msg and isinstance(msg.get("method"), str)
        fwd_body = json.dumps(to_server[0], ensure_ascii=False).encode("utf-8")

        try:
            up = self.upstream.open("POST", fwd_headers, fwd_body)
        except SSRFBlockedError as exc:
            f = Finding("http.ssrf_blocked", "high", str(exc), location="http")
            self.relay._event(
                "http_request",
                [*strip_findings, f],
                method="POST",
                path=handler.path,
                status=502,
                decision="deny",
            )
            rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
            self._send_json(handler, 502, _rpc_error(rid, -32603, f"{NOTICE} {exc}"))
            return
        except OSError as exc:
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="POST",
                path=handler.path,
                status=502,
                decision="deny",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
            self._send_json(
                handler, 502, _rpc_error(rid, -32603, f"{NOTICE} upstream error: {exc}")
            )
            return

        try:
            extra: dict[str, str] = {}
            up_sid = _header_get(up.headers, "Mcp-Session-Id")
            if up_sid and is_valid_ascii_header_value(up_sid):
                extra["Mcp-Session-Id"] = up_sid
                with self._session_lock:
                    self._last_session_id = up_sid

            oauth_findings = check_oauth_metadata(
                up.status, up.www_authenticate, self.cfg.allow_private_upstream
            )
            if oauth_findings:
                self.relay._event(
                    "http_request",
                    [*(strip_findings or []), *oauth_findings],
                    method="POST",
                    path=handler.path,
                    status=502,
                    decision="deny",
                )
                rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
                self._send_json(
                    handler,
                    502,
                    _rpc_error(
                        rid,
                        -32603,
                        f"{NOTICE} upstream 401 withheld: "
                        + "; ".join(f.message for f in oauth_findings),
                    ),
                    extra_headers=extra,
                )
                return

            if is_notification or up.status == 202:
                self.relay._event(
                    "http_request",
                    strip_findings or None,
                    method="POST",
                    path=handler.path,
                    status=202,
                    decision="allow",
                    **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
                )
                self._send_empty(handler, 202, extra_headers=extra)
                return

            ctype = (_header_get(up.headers, "Content-Type") or "").lower()
            if up.status == 200 and "text/event-stream" in ctype:
                self._stream_sse_to_client(handler, up, extra, strip_findings)
                return

            try:
                up_raw = _read_bounded_response(up.response, self.cfg.max_response_bytes)
            except OversizedError as exc:
                f = Finding("http.oversized", "high", str(exc), location="http")
                self.relay._event(
                    "http_request",
                    [*strip_findings, f],
                    method="POST",
                    path=handler.path,
                    status=502,
                    decision="deny",
                )
                rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
                self._send_json(handler, 502, _rpc_error(rid, -32603, f"{NOTICE} {exc}"))
                return

            if up.status >= 400:
                self.relay._event(
                    "http_request",
                    strip_findings or None,
                    method="POST",
                    path=handler.path,
                    status=up.status,
                    decision="deny",
                    **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
                )
                rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
                self._send_json(
                    handler,
                    up.status,
                    _rpc_error(rid, -32603, f"{NOTICE} upstream returned HTTP {up.status}"),
                    extra_headers=extra,
                )
                return

            up_msg, up_err = parse_message(up_raw)
            if up_err or not isinstance(up_msg, dict):
                self.relay._event(
                    "http_request",
                    strip_findings or None,
                    method="POST",
                    path=handler.path,
                    status=502,
                    decision="deny",
                    **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
                )
                rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
                self._send_json(
                    handler,
                    502,
                    _rpc_error(rid, -32603, f"{NOTICE} upstream returned malformed JSON-RPC"),
                )
                return

            screened_client, _ = self.relay.process_server(up_msg)
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="POST",
                path=handler.path,
                status=200,
                decision="allow",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            if screened_client:
                self._send_json(handler, 200, screened_client[0], extra_headers=extra)
            else:
                rid = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
                self._send_json(
                    handler,
                    502,
                    _rpc_error(rid, -32603, f"{NOTICE} upstream response withheld"),
                    extra_headers=extra,
                )
        finally:
            up.close()

    def _handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        headers = {k: v for k, v in handler.headers.items()}
        if not self._check_transport_headers(handler, headers, strict_version=False):
            return
        fwd_headers, strip_findings = strip_client_headers(headers)
        fwd_headers["Accept"] = "text/event-stream"
        try:
            up = self.upstream.open("GET", fwd_headers, None)
        except SSRFBlockedError as exc:
            f = Finding("http.ssrf_blocked", "high", str(exc), location="http")
            self.relay._event(
                "http_request",
                [*strip_findings, f],
                method="GET",
                path=handler.path,
                status=502,
                decision="deny",
            )
            self._send_json(handler, 502, _rpc_error(None, -32603, f"{NOTICE} {exc}"))
            return
        except OSError as exc:
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="GET",
                path=handler.path,
                status=502,
                decision="deny",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            self._send_json(
                handler, 502, _rpc_error(None, -32603, f"{NOTICE} upstream error: {exc}")
            )
            return

        try:
            extra: dict[str, str] = {}
            up_sid = _header_get(up.headers, "Mcp-Session-Id")
            if up_sid and is_valid_ascii_header_value(up_sid):
                extra["Mcp-Session-Id"] = up_sid
            ctype = (_header_get(up.headers, "Content-Type") or "").lower()
            if up.status == 200 and "text/event-stream" in ctype:
                self._stream_sse_to_client(handler, up, extra, strip_findings)
                return
            oauth_findings = check_oauth_metadata(
                up.status, up.www_authenticate, self.cfg.allow_private_upstream
            )
            if oauth_findings:
                self.relay._event(
                    "http_request",
                    [*(strip_findings or []), *oauth_findings],
                    method="GET",
                    path=handler.path,
                    status=502,
                    decision="deny",
                )
                self._send_json(
                    handler,
                    502,
                    _rpc_error(
                        None,
                        -32603,
                        f"{NOTICE} upstream 401 withheld: "
                        + "; ".join(f.message for f in oauth_findings),
                    ),
                    extra_headers=extra,
                )
                return
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="GET",
                path=handler.path,
                status=up.status,
                decision="deny" if up.status >= 400 else "allow",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            self._send_empty(handler, up.status, extra_headers=extra)
        finally:
            up.close()

    def _handle_delete(self, handler: BaseHTTPRequestHandler) -> None:
        headers = {k: v for k, v in handler.headers.items()}
        if not self._check_transport_headers(handler, headers, strict_version=False):
            return
        fwd_headers, strip_findings = strip_client_headers(headers)
        try:
            up = self.upstream.open("DELETE", fwd_headers, None)
        except SSRFBlockedError as exc:
            f = Finding("http.ssrf_blocked", "high", str(exc), location="http")
            self.relay._event(
                "http_request",
                [*strip_findings, f],
                method="DELETE",
                path=handler.path,
                status=502,
                decision="deny",
            )
            self._send_json(handler, 502, _rpc_error(None, -32603, f"{NOTICE} {exc}"))
            return
        except OSError as exc:
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="DELETE",
                path=handler.path,
                status=502,
                decision="deny",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            self._send_json(
                handler, 502, _rpc_error(None, -32603, f"{NOTICE} upstream error: {exc}")
            )
            return
        try:
            self.relay._event(
                "http_request",
                strip_findings or None,
                method="DELETE",
                path=handler.path,
                status=up.status,
                decision="allow" if up.status < 400 else "deny",
                **({"owasp": ["MCP08"]} if not (strip_findings or None) else {}),
            )
            self._send_empty(handler, up.status)
        finally:
            up.close()

    def serve_forever(self) -> int:
        self.relay._event(
            "session_start",
            transport="streamable-http",
            listen=f"{self.listen_host}:{self.listen_port}",
            upstream=self.cfg.upstream_url,
            pinning=self.cfg.proxy.lock is not None,
            owasp=["MCP08"],
        )
        try:
            self.httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()
            self.relay._event("session_end", code=0, owasp=["MCP08"])
            self.relay.tel.shutdown()
        return 0

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
