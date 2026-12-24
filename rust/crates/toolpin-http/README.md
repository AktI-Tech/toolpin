# toolpin-http

Pure (no network I/O) HTTP security validation helpers for Streamable HTTP MCP proxies, compatible with [toolpin](https://github.com/AktI-Tech/toolpin) (`v0.5.0` conformance suite).

Built by **Akai Tek SI Lab** (AKT Tech Publishing).

- Repository: <https://github.com/AktI-Tech/toolpin>
- Documentation & site: <https://akti-tech.github.io/toolpin/>
- API docs: <https://docs.rs/toolpin-http>
- License: Apache-2.0

## What it provides

- `validate_duplicate_headers`: RFC 9110 §7.2 singleton header rejection (`Host`, `Origin`, `Content-Length`, `Transfer-Encoding`, `MCP-Protocol-Version`, `Mcp-Session-Id`, `Last-Event-Id`, `Authorization`) -> HTTP 400.
- `validate_host`, `validate_origin`, `validate_protocol_version`, and `validate_mcp_headers` (with RFC-2047-like `=?base64?...?=` sentinel decoding).
- `validate_ip` and `validate_upstream_url`: explicit Python 3.12+/IANA IPv4/IPv6 SSRF CIDR tables, IPv4-mapped/6to4/Teredo checks, and cloud metadata hostname blocking.
