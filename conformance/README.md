# Conformance suite

Language-neutral test vectors for toolpin. The Python tests load them
(`tests/test_conformance.py`, `tests/test_screen.py`, `tests/test_redact.py`,
`tests/test_relay_fuzz.py`), and the planned Rust port ([docs/rust-port.md](../docs/rust-port.md))
must pass the same files before it can replace the Python engine. Nothing here depends on
Python: every file is plain JSON (UTF-8, no comments), and every expected value is data.

Each file has a `schema` field (`toolpin-conformance-<kind>/<version>`). A change that
breaks existing vectors bumps the version. The JSON Schema for relay vectors is
[schemas/conformance-relay.v1.schema.json](../schemas/conformance-relay.v1.schema.json).

| File | What it checks |
|---|---|
| `relay/*.json` | the proxy relay: messages in, messages out, audit events |
| `screen.json` | prompt-injection screen rules for a text and location |
| `redact.json` | secret and PII redaction (`parts` are joined; secrets are split so secret scanners do not flag the file) |
| `policy.json` | policy decisions for tool calls |
| `policy-invalid.json` | policies that must be rejected, with an error substring |
| `canonical.json` | canonical JSON text and SHA-256 (see [docs/formats.md](../docs/formats.md)) |
| `fuzz-seeds.json` | seed messages for the relay mutation fuzzer (`$SECRET` and `$INJECTION` placeholders) |
| `references.json` | OpenCRE, OWASP ASVS 4.0.3 and CWE references for each rule key (schema: `schemas/conformance-references.v1.schema.json`) |
| `client-config.json` | Stage 4 client-config scanner: parsing, server-entry fingerprints, static checks, pin comparison (schema of output: `schemas/client-config-scan.v1.schema.json`) |
| `pinning.json` | Stage 4 per-tool pinning: key-order invariance, sibling-only changes, instructions and annotation flips |
| `policy-diff.json` | Stage 4 `toolpin policy diff`: structural changes, replayed calls classified as loosened, tightened or unchanged, invalid inputs |
| `multi-server.json` | Stage 4 multi-server sessions: collector descriptions, fingerprint pieces and cross-server flow actions |
| `http-proxy.json` | Streamable HTTP proxy vectors: Origin, Host, duplicate `Host`/`Origin`/singleton headers (RFC 9110 §7.2), MCP headers, credential stripping, SSRF, SSE framing |
| `a2a.json` | Stage 4 A2A Agent Card validation, SSRF/URL checks, plaintext secret detection, injection/collector screening, and canonical SHA-256 pinning (schema: `schemas/a2a-card-pin.v1.schema.json`) |
| `sandbox.json` | Stage 4 declarative sandbox launch profiles: path/backend validation, env scrubbing, and sensitive env-passthrough warnings |
| `audit-head.json` | Stage 4 optional HMAC-SHA256 signed audit head receipts binding `head_hash`, record count, and `policy_sha256` (schema: `schemas/audit-head.v1.schema.json`) |
| `advisory.json` | Stage 4 offline advisory / `MAL-*` lockfile scanner vectors and positive-control canary (`MAL-0000-CANARY`) |

## Relay vectors

A vector sets up one proxy session and plays `steps` in order.

- `policy`: a policy document (the same shape as the YAML file).
- `lock`: `null`, or `{server, instructions, tools, prompts?, resources?, resourceTemplates?}`;
  the harness builds a v1 lockfile from it.
- `config`: optional `refresh_timeout` (seconds), `peer_tools`, `confirmed_tools`.
- `spec`: links to the specification sections the vector exercises.

A step is exactly one of:

- `{"client": <JSON-RPC message>}`: the client sends this to the proxy;
- `{"client_raw": "<text>"}`: raw bytes from the client (for framing and encoding cases);
- `{"server": <JSON-RPC message>}`: the server sends this to the proxy;
- `{"expire_confirmations": true}`: every pending confirmation times out now.

After each step the harness collects what the proxy wrote to the client, to the server and
to the audit log, and checks `expect`:

- `client`, `server`: lists of message patterns, matched in order and with the same length
  (an empty list means nothing was sent);
- `rules`: finding rules that must appear in the new audit records; `no_rules`: rules that
  must not;
- `events`: audit `event` names that must appear;
- `capture`: `{name: {from: "client"|"server", index, path}}` saves a value (for example a
  request id the proxy chose, or a confirmation token) for later steps, which refer to it
  as the string `"$capture:name"`.

Patterns:

- an object matches when every listed key matches (extra keys are allowed);
- a list matches element by element and must have the same length;
- a string starting with `re:` is a regular-expression search (use the portable subset in
  docs/formats.md: no look-around or back-references);
- `{"$absent": true}` as a value means the key must be missing;
- anything else must be equal.

## Running another implementation

The unit files are simple enough to load from any language. For a black-box check of a
built proxy, the benchmark and the test environment accept `TOOLPIN_CMD`:

```bash
TOOLPIN_CMD="target/release/toolpin" python benchmark/run_benchmark.py
TOOLPIN_CMD="target/release/toolpin" python testenv/run.py --quick
```

## Adding vectors

Add a file (or a case) and run `pytest tests/test_conformance.py`. Keep vectors small: one
behaviour per relay file, and say in `title` what must happen.
