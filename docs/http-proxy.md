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

### Requests without an `Origin` header

`validate_origin` (`src/toolpin/http_proxy.py`) allows requests that carry no `Origin`
header by default. Browsers attach `Origin` to cross-origin requests, but non-browser MCP
clients (CLI tools, SDKs, and server-side callers) usually omit it, so rejecting a missing
`Origin` by default would break those clients. A present `Origin` is still validated: only
loopback origins are accepted unless `--allow-origin` is given, and invalid, `null`, or
non-loopback origins are rejected with HTTP `403` and finding `http.origin_denied`
(JSON-RPC `-32600`).

Because a missing `Origin` is accepted, `Origin` validation alone does not restrict callers
that simply leave the header out. This matters in browser-reachable or shared setups where
other local processes or users can reach the listener. In MCP Inspector,
[GHSA-wmjf-2m46-2352](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-wmjf-2m46-2352)
showed that origin validation which fails open for an absent `Origin` left the privileged
process-launch route reachable by direct non-browser clients once authentication was
disabled with `DANGEROUSLY_OMIT_AUTH`.

Pass `--require-origin` to reject requests without an `Origin` header; they are then denied
with HTTP `403` and `http.origin_denied` ("missing required Origin header"). Enable it when
every expected client is a browser or otherwise sends `Origin`, or when the proxy is
reachable from browsers or untrusted local processes and you want callers that omit
`Origin` refused. The side effect is that CLI and other non-browser clients that do not
send `Origin` are rejected unless they add the header, so leave the default in place when
such clients must connect. `--require-origin` only checks that an `Origin` header is
present and allowed; it is not authentication, so keep the proxy bound to loopback
(the default) unless you have a separate access-control layer in front of it.

## OAuth `resource_metadata` check

When the upstream answers a `POST` or `GET` request with HTTP `401`, `toolpin http` reads
every `resource_metadata` URL in the `WWW-Authenticate` headers and checks each one with
`validate_upstream_url` (`src/toolpin/http_proxy.py`). The URL must be `http` or `https` and
must not contain userinfo. By default, known metadata hostnames, `localhost`, and IP literals
in private, loopback, link-local or other non-public ranges are rejected, including
IPv4-mapped, 6to4, Teredo, NAT64, SIIT and IPv4-compatible IPv6 forms.

If any URL fails, toolpin records an `http_request` audit event with
`http.oauth_metadata_denied` and returns HTTP `502` with a `[toolpin]` JSON-RPC error
(`-32603`) and no `WWW-Authenticate` header. This check is on by default.
`--allow-private-upstream` relaxes the private-address, localhost and metadata-host checks
for these URLs as well.

### Limits

- **No DNS resolution.** Hostnames in `resource_metadata` URLs are not DNS-resolved.
  Unlike the upstream connection itself, this check only looks at the URL's scheme, literal
  IP addresses and known hostnames. A public-looking hostname that resolves to a private or
  metadata address passes, and DNS rebinding is not detected.
- **First hop only.** The client fetches the metadata, authorization-server metadata,
  registration and token endpoints directly from third-party hosts and follows redirects
  itself, outside toolpin. Clients can also discover OAuth metadata through well-known URLs
  without a `resource_metadata` parameter. Only `401` responses to `POST` and `GET` are
  checked; other status codes and `DELETE` responses are not. Full OAuth egress protection
  requires a client-side guard or a general outbound egress proxy in front of the client.
- **Safe challenges are unchanged.** If every advertised URL passes, or there is no
  `resource_metadata` parameter, the response keeps its existing behavior: `toolpin http`
  does not forward `WWW-Authenticate` to the client.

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
