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
- The fuzzer is mutation-based and stdlib-only. A coverage-guided run (for example Atheris)
  and a property-based model of the protocol state are on the roadmap.
- Batches: MCP removed JSON-RPC batching in 2025-06-18. toolpin still splits batches and checks
  each item; a future release may reject batches outright.
- Independent review: needs a person at AKT and, later, OWASP reviewers.
