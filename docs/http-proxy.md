# Streamable HTTP proxy (`toolpin http`)

`toolpin http` proxies MCP Streamable HTTP traffic (MCP 2025-11-25 and the 2026-07-28 draft)
while reusing the exact same `toolpin.proxy.Proxy` security engine as stdio `toolpin run`:
tool pinning, least-privilege policy, prompt-injection screening, secret/PII redaction,
session taint, interactive confirmations, tamper-evident audit logging, and optional
OpenTelemetry export.

Zero extra mandatory dependencies — built entirely on the Python standard library.

## Quick start

```bash
# Proxy a remote HTTPS MCP server on local loopback (127.0.0.1:8787)
toolpin http \
  --upstream https://mcp.example.com/mcp \
  --lock toolpin.lock \
  --policy policy.yaml \
  --audit audit.jsonl

# Local development server (explicit opt-in to allow loopback/private upstream)
toolpin http \
  --upstream http://127.0.0.1:8080/mcp \
  --allow-private-upstream \
  --no-lock
```

## Default security posture

| Control | Default | Override flag |
|---|---|---|
| Local bind interface | `127.0.0.1:8787` (loopback only) | `--listen HOST:PORT --allow-non-loopback` |
| `Origin` validation | Loopback origins only (`null` and external origins rejected with `403`) | `--allow-origin ORIGIN` (repeatable), `--require-origin` |
| `Host` validation | Matches listen interface (DNS-rebinding protection, `403`) | `--allow-host HOST` (repeatable) |
| `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` | Validated when present (RFC 9110 ASCII + `=?base64?...?=` decoding); mismatch returns HTTP `400` with JSON-RPC `-32020` (`HeaderMismatch`) | `--strict-headers` (require headers on POST) |
| Client credentials | `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key`, `*-Token`, `*-Secret` are **always stripped** and never forwarded upstream or logged | `--upstream-auth-env VAR` (separate upstream credential; never logged) |
| Upstream SSRF & DNS pinning | Resolves DNS once, validates **every** IP (blocks loopback, RFC 1918, CGNAT `100.64.0.0/10`, link-local & cloud metadata `169.254.169.254`, `metadata.google.internal`, IPv4-mapped IPv6 `::ffff:127.0.0.1`, 6to4, Teredo, non-http(s) schemes, URL userinfo), connects directly to the pinned IP with proper `Host` and TLS SNI | `--allow-private-upstream` (local dev/tests only) |
| Upstream redirects | Disabled (`--follow-redirects 0`, fail closed with `502`) | `--follow-redirects N` (re-validates every hop through the SSRF guard; strips `Authorization` on cross-origin redirect) |
| Size limits | 4 MiB request (`413`), 16 MiB JSON response (`502`), 64 MiB SSE stream / 4 MiB per SSE event | `--max-request-bytes`, `--max-response-bytes`, `--max-sse-bytes` |
| SSE framing | Every `data:` payload is parsed strictly as JSON-RPC and run through screening & redaction; malformed UTF-8, NUL bytes, or invalid JSON abort the stream fail-closed | — |

## Supported MCP Streamable HTTP operations

* `POST` — JSON-RPC requests (returns `application/json` or screened `text/event-stream`),
  notifications (returns `202 Accepted` with empty body), and `Mcp-Session-Id` propagation.
* `GET` — Standalone server-to-client SSE stream (2025-xx); notifications and
  server-initiated requests (`sampling/createMessage`, `elicitation/create`) are screened
  and redacted before reaching the client.
* `DELETE` — Session termination forwarded to upstream with sanitized headers.

## Findings and audit events

HTTP transport decisions are logged as `http_request` records in the hash-chained JSONL audit
log (schema: `schemas/audit-record.v1.schema.json`). Credential values are never written to
findings or audit logs.

See `docs/owasp-mapping.md` for the full OWASP Top 10, OpenCRE, ASVS 4.0.3 and CWE
references for the `http.*` rules, and `conformance/http-proxy.json` for language-neutral
conformance vectors.
