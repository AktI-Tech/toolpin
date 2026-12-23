# Security self-review

Reviewed by Akai Tek SI Lab on 17 December 2026 against the README threat model, at the
commit that adds this file. This is a self-review, not an independent audit; an external
review is still needed before anyone relies on toolpin.

## Scope and method

- Walked each trust boundary in the threat model: client to toolpin, toolpin to server,
  server to toolpin, toolpin to client, and toolpin to the audit log.
- Read `proxy.py`, `policy.py`, `screen.py`, `redact.py` and `audit.py` for fail-open paths.
- Wrote a seeded mutation fuzzer for the JSON-RPC relay (`tests/test_relay_fuzz.py`). It
  mutates valid client and server messages (value swaps and deletions, byte flips, truncation,
  inserted bytes, deep nesting, batches, BOM and invalid UTF-8) and checks four invariants:
  1. the relay loops never raise;
  2. everything toolpin writes is strict, valid JSON-RPC;
  3. every `tools/call` that reaches the server has a valid id, an object `params` with a
     string `name`, object `arguments`, and passes the policy;
  4. a planted secret never reaches the client as a whole token (outside the opaque
     `requestState`), and responses to ids nobody asked for are never forwarded.
- CI runs 600 cases per direction on every push. Locally we ran 19 seeds with 50,000 cases per
  direction (about 1.9 million messages) after the fixes, with no failures. Re-run with
  `TOOLPIN_FUZZ_SEED=<n> TOOLPIN_FUZZ_ITERATIONS=50000 pytest tests/test_relay_fuzz.py`.
- Checked git history for real credentials (provider token patterns and private key headers).
  The only hit is AWS's documented example key `AKIAIOSFODNN7EXAMPLE` in demo and test code.

## Findings (all fixed on main)

| # | Finding | Impact | Fix |
|---|---|---|---|
| 1 | Invalid UTF-8 or very deeply nested JSON crashed the client loop or the server reader thread | One message from either side stopped the relay (denial of service) | Strict parsing; bad input is answered (client) or dropped (server) and logged |
| 2 | Unparseable client lines were forwarded to the server unchanged | A server with a lenient parser could run a `tools/call` that toolpin never checked (policy and pin bypass) | Never forward what toolpin could not parse; reply with -32700 |
| 3 | `tools/call` without an id (a "notification") was forwarded unchecked | Policy and pin bypass on servers that execute it anyway | Requests without an id are dropped and logged (`relay.request_without_id`) |
| 4 | Non-object `params` or `arguments` crashed the client loop | Denial of service | Refused with `relay.malformed_call` |
| 5 | Invalid or toolpin-internal ids from the client were accepted | Crash, or spoofing toolpin's internal tool refresh | Refused with -32600 |
| 6 | Responses to unknown ids were forwarded unscreened | A server could plant an unscreened "result" that a client matches to a later request | Dropped (`relay.unsolicited_response`) |
| 7 | JSON-RPC error messages were not screened or redacted | Injection and secret leaks through errors (benchmark A24, A25) | Errors are rebuilt (code, message, data), screened and redacted |
| 8 | Unknown members of results, content items and the response envelope, and notification params, were passed through unredacted | Secret leaks through non-standard fields | Envelope rebuilt with standard members only; other members redacted (binary `data`/`blob` excepted) |
| 9 | Secrets glued to a non-ASCII letter or a leading `_` escaped redaction (Unicode `\b`) | Redaction bypass | ASCII word boundaries; prefix-distinctive token formats matched without boundaries |
| 10 | Lone surrogates in server output made toolpin drop the message | A notification silently lost | Escaped instead |
| 11 | No size limit on a JSON-RPC line | Memory exhaustion | 16 MiB default limit (`--max-message-bytes`) |
| 12 | Server-initiated sampling and elicitation requests were relayed unscreened | Injection through sampling; phishing for secrets through form elicitation | Screened; credential-seeking forms rejected by default; per-kind deny |

## Stage 2 review (17 December 2026)

New attack surface in Stage 2 and how it is handled:

| # | Surface | Risk | Handling |
|---|---|---|---|
| 13 | MRTR `requestState` from the client | the spec says it is attacker-controlled; a forged or replayed confirmation would let a call through | toolpin's own tokens are HMAC-SHA256 under a per-process random key, bound to session, tool and argument digest, expire after 600 s and are single-use (conformance vectors `modern-confirm-forged-token`, `modern-confirm-token-bound-to-call`); the server's own `requestState` passes through untouched |
| 14 | toolpin's internal request ids (tool refresh, legacy confirmation) | a client or server could forge an answer to toolpin's own request | internal ids are refused from the client; server responses must match the current internal id (`forged-internal-response-dropped`, `legacy-client-cannot-use-internal-ids`) |
| 15 | `server/discover` result and per-result `serverInfo` | instructions injection; a server swapping identity mid-session | discover instructions are screened and pinned; identity changes are drift (`pin.server_identity_changed`) |
| 16 | `subscriptions/listen` | a long-lived request would trip `--request-timeout`; list-changed notifications announce rug pulls | long-lived requests are exempt from the watchdog; list-changed triggers a re-check |
| 17 | Confirmation prompts | a server could make toolpin show phishing text | the confirmation form is built by toolpin only (a boolean `approve` field), never from server text |
| 18 | Tool refresh failure | an error during toolpin's own `tools/list` could leave calls unchecked | fails closed (`modern-refresh-error-fails-closed`) |
| 19 | OpenTelemetry export | leaking arguments, results or secrets to a collector | off by default; arguments and results are never exported; the file mode is offline |
| 20 | Policy regexes | ReDoS or different meaning in the Rust port | non-portable syntax is warned about; see formats.md |

Residual: session taint is name-based and per server (see the FinBot adapter README); a
legacy client without elicitation cannot confirm, so it gets refusals.

## Threat model walk-through

- **Rug pull / tool drift:** pinning, runtime re-check on `list_changed`, and the internal tool
  refresh before the first call are unchanged and still covered by benchmark A22 and A23.
  Annotations are part of the pinned fingerprint, so a server cannot relax an annotation rule
  later without causing drift.
- **Least privilege:** argument checks now run only on well-formed calls; anything else is
  refused (fail closed). Annotation rules can only add limits.
- **Injection:** screening now also covers error messages and server-initiated requests.
  Rule-based limits are unchanged (benchmark H01 to H03).
- **Secrets and PII:** see findings 7 to 9. Opaque `requestState` and base64 payloads are not
  inspected, by design.
- **Audit log:** `audit verify --expect-head` closes the documented tail-truncation gap when
  the head hash is stored somewhere the attacker can't write.

## Residual risks and follow-ups

- toolpin is still not a sandbox: a malicious server process can attack the machine directly.
- Annotations are server-controlled; a lying server avoids annotation rules (but not explicit
  policy entries).
- Nightly coverage-guided fuzzing (Atheris + stdlib coverage-guided fallback across 11
  targets) is implemented in Stage 3; a property-based protocol state model remains future work.
- Batches: MCP removed JSON-RPC batching in 2025-06-18. toolpin still splits batches and checks
  each item; a future release may reject batches outright.
- Independent review: needs a person at AKT and, later, OWASP reviewers.


## Streamable HTTP proxy review (Stage 3)

`toolpin http` reuses `Proxy` via thread-local capture buffers (`_HttpRelay`) rather than
duplicating pinning, policy, screening, redaction or taint checks. Transport-layer threats
addressed:

- **DNS rebinding & CSRF:** loopback-only bind by default (`--allow-non-loopback` opt-in);
  strict `Host` and `Origin` validation (`403`; `null` origin always rejected).
- **Header/body smuggling:** `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` (with
  `=?base64?...?=` decoding) are verified against the JSON-RPC body; mismatches return HTTP
  `400` with JSON-RPC `-32020` (`HeaderMismatch`).
- **Confused deputy / credential forwarding:** client `Authorization`, `Cookie`,
  `Proxy-Authorization`, API-key and `*-Token`/`*-Secret` headers are stripped before
  forwarding upstream and never logged; optional upstream credentials come from a separate
  `--upstream-auth-env` variable and are stripped on cross-origin redirects.
- **SSRF & DNS rebinding on upstream:** DNS is resolved once, every returned IP is validated
  (blocking loopback, RFC 1918, CGNAT, link-local/cloud metadata, IPv4-mapped IPv6, 6to4 and
  Teredo), and the socket connects directly to the pinned IP with proper `Host` and TLS SNI.
  Redirects are disabled by default (`--follow-redirects 0`) and re-validated hop-by-hop when
  enabled.
- **Resource exhaustion & SSE smuggling:** bounded request, JSON response and SSE stream/event
  sizes; malformed UTF-8, NUL bytes or invalid JSON-RPC in SSE abort fail-closed.

## Lockfile signing, server provenance and release SBOM review (Stage 3)

- **Fail-closed verification:** `toolpin verify-lock`, `toolpin run --require-signature`,
  `toolpin http --require-signature` and `toolpin verify --require-signature` all fail closed
  if the lockfile or sidecar bundle is missing, malformed, tampered with, signed by an
  unexpected identity/issuer, lacks `--cert-identity` / `--cert-identity-regexp`, or if the
  optional `toolpin[signing]` extra is not installed.
- **Canonical digest binding:** Sigstore signs the deterministic UTF-8 canonical JSON of the
  parsed lockfile; any change to a tool hash, catalog entry, server info or provenance breaks
  verification.
- **Secret-free provenance:** `toolpin.provenance` never inspects environment variables or
  records arbitrary CLI flags, and strips URL userinfo, query strings and fragments before
  writing `upstream_url` or `source_repository` to `toolpin.lock`.
- **Pinned release SBOM workflow:** `.github/workflows/sbom.yml` pins every GitHub Action to
  a verified 40-character commit SHA and produces a reproducible CycloneDX 1.5 JSON SBOM,
  SHA-256 checksums, and GitHub build-provenance and SBOM attestations without altering PyPI
  publish triggers.


## Optional local injection classifier review (Stage 3)

- **Opt-in and offline:** `--classifier local` is off by default, uses only the Python
  standard library, makes zero network calls, and never loads `pickle` or executable code.
- **Fail-closed model parsing:** `LinearInjectionClassifier.from_json_file` enforces a 16 MiB
  size cap, catches malformed or deeply nested JSON (`RecursionError`), and validates every
  format, feature, limit, threshold, and weight field fail-closed (CLI exit code `2`).
- **Bounded CPU / DoS protection:** raw text is capped before normalization and evaluated in
  fixed sliding windows (`chunk_chars = 1024`, `chunk_overlap = 256`, `max_chars = 16384`),
  preventing both multi-megabyte CPU exhaustion and attack dilution inside long tool outputs.
- **Honest caveats:** on the 82-item disjoint synthetic benchmark (`docs/classifier.md`), the
  classifier lifts recall from 12.2% (regex-only) to 90.2% on paraphrased and non-English
  cases at 0.125 ms p50, with a 4.9% FPR on hard negatives and missed short 2-character
  Chinese compounds. It is defense-in-depth, not a replacement for pinning, policy, taint, or
  confirmation.

## Stage 4 Piece 3 security hardening

- **Duplicate `Host` / `Origin` / singleton header rejection (RFC 9110 §7.2):**
  `http_proxy.py` previously collapsed `handler.headers.items()` into a `dict`, silently
  keeping the last duplicate header. Raw header pairs are now inspected by
  `validate_duplicate_headers()` before collapsing, rejecting duplicate `Host`
  (`http.duplicate_host`), duplicate `Origin` (`http.duplicate_origin`), and duplicate
  singleton transport/auth headers (`Content-Length`, `Transfer-Encoding`,
  `MCP-Protocol-Version`, `Mcp-Session-Id`, `Last-Event-Id`, `Authorization`;
  `http.duplicate_header`) with HTTP **400** across POST, GET, and DELETE.
- **Cross-server tainted argument redaction:** opt-in `cross_server.redact_matched_args: true`
  scrubs cross-server tainted tokens/substrings from audit-logged `arguments` so canary/secret
  values from peer servers never appear in the audit log while keeping default behavior
  backward-compatible.
- **Sandboxed launch profiles:** fail closed by default when `bwrap`/`firejail` or Linux
  namespaces are unavailable (`sandbox.unavailable`) and never claim `sandboxed: true` without
  an active wrapper.
- **Signed audit head receipts:** HMAC-SHA256 signing keys are read from an env var or file and
  never written to receipts or audit logs.
