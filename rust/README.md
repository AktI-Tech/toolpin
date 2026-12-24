# toolpin Rust workspace (Stage 5 groundwork)

Built by **Akai Tek SI Lab** (AKT Tech Publishing) under the Apache-2.0 license.
See [`docs/rust-port.md`](../docs/rust-port.md) for the Stage 5 rewrite plan and [`docs/formats.md`](../docs/formats.md) for the wire and file formats.

## Versioning

The workspace is versioned at **`0.5.0`** to align directly with Python `toolpin 0.5.0` and the `v0.5.0` language-neutral conformance suite under `conformance/`. All internal path dependencies carry explicit `version = "0.5.0"` alongside `path = "..."` so each crate can be published to `crates.io` in dependency order.

## Crates & `crates.io` publish order

All crates enforce `#![forbid(unsafe_code)]` via `[workspace.lints.rust]`.

| Crate | Publishable | Role |
|---|---|---|
| `toolpin-canonical` | Yes (`0.5.0`) | Canonical JSON, SHA-256 digests, per-tool MCP fingerprinting |
| `toolpin-findings` | Yes (`0.5.0`) | `Finding`/`Severity` types and OpenCRE / OWASP ASVS 4.0.3 / CWE reference lookup |
| `toolpin-lock` | Yes (`0.5.0`) | Lockfile v1 parsing (incl. optional Stage 4 `definition` snapshots), Sigstore canonical digests, OIDC identity matching, URL sanitization, provenance diffing |
| `toolpin-audit` | Yes (`0.5.0`) | Hash-chained JSONL audit record types (incl. Stage 4 `policy_sha256` and optional identity fields via `extra`), canonical line writer, chain verifier |
| `toolpin-http` | Yes (`0.5.0`) | Pure Streamable HTTP guards: duplicate singleton headers (RFC 9110 §7.2 -> HTTP 400), Host/Origin/MCP headers, explicit Python 3.12+/IANA SSRF CIDR tables |
| `toolpin-conformance` | **No** (`publish = false`) | Integration test harness loading repo-root `conformance/*.json` files |

Publish order to `crates.io` (once `rust/` is pushed to `AktI-Tech/toolpin` and `crates.io` credentials are configured):

1. `toolpin-canonical` and `toolpin-findings` (no internal dependencies)
2. `toolpin-lock` and `toolpin-audit` (depend on `toolpin-canonical` / `toolpin-findings`)
3. `toolpin-http` (depends on `toolpin-findings`)

Do **not** publish `toolpin-conformance` (`publish = false`; its tests read `conformance/` outside the crate directory).

## Stage 4 (`v0.5.0`) conformance parity

| Conformance suite | Status in Rust | Coverage details |
|---|---|---|
| `conformance/canonical.json` | **Implemented** | 9/9 cases (`toolpin-canonical`) |
| `conformance/references.json` | **Implemented** | 126/126 rule keys (`toolpin-findings`) |
| `conformance/lockfile-signing.json` | **Implemented** | 16/16 cases: canonical digest (1), identity match (6), URL sanitize (3), provenance diff (6) (`toolpin-lock`) |
| `conformance/http-proxy.json` | **Implemented (pure checks)** | 73/73 pure cases: `origin_cases` (9), `host_cases` (6), `protocol_version_cases` (6), `mcp_header_cases` (6), `ssrf_ip_cases` (31, explicit Python 3.12+ CIDR tables), `ssrf_url_cases` (7), `duplicate_header_cases` (8, RFC 9110 §7.2 HTTP 400). Live network `probe_cases` (6) are deferred to the Stage 5 HTTP proxy/CLI crate. |
| `conformance/pinning.json` | **Partial** | 3/3 `fingerprint_cases` implemented (`toolpin-canonical`); 5 `drift_cases` (field-level diff & annotation-weakening) deferred to Stage 5. |
| `conformance/screen.json`, `redact.json`, `policy.json`, `policy-invalid.json`, `fuzz-seeds.json`, `relay/*.json` (25 files) | **Deferred (Stage 5)** | Schema-readability checked only; screener, redactor, policy engine, and relay crates are not ported yet. |
| `conformance/classifier.json`, `client-config.json`, `policy-diff.json`, `multi-server.json`, `a2a.json`, `sandbox.json`, `audit-head.json`, `advisory.json` | **Deferred (Stage 5)** | Schema-readability checked only; Stage 4 modules (`classifier`, `client_config`, `policydiff`, `multi_server`, `a2a`, `sandbox`, `audit_head`, `advisory`) are not ported yet. |

## Upstream `rmcp` PR #1650 note (`validate_mcp_headers`)

`modelcontextprotocol/rust-sdk` (`rmcp`) `main` merged PR `#1650`, which accepts JSON-RPC notifications without an `Mcp-Method` header. `toolpin-http::validate_mcp_headers` intentionally remains aligned with `toolpin v0.5.0` Python (`src/toolpin/http_proxy.py`) and `conformance/http-proxy.json` — in `strict = true` mode, any JSON-RPC object with a `method` field requires a matching `Mcp-Method` header. Rust will not silently diverge from Python; if `toolpin` relaxes strict `Mcp-Method` enforcement for notifications in a future release, Python, `conformance/http-proxy.json`, and `toolpin-http` should be updated together.

## Running checks

```bash
cargo test --manifest-path rust/Cargo.toml --workspace
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo fmt --manifest-path rust/Cargo.toml --check
```
