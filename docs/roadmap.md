# Roadmap

toolpin's plan, in stages. Each item names the OWASP risk or open standard it answers and how
we will check that it works. Effort: **S** up to a day, **M** a few days, **L** one to three
weeks. Built by Akai Tek SI Lab.

## Stage 1: done on main (unreleased)
- Fail-closed JSON-RPC relay with fuzz tests (MCP08, LLM10, ASI08). See
  [security-review.md](security-review.md).
- Screening of server-initiated sampling and elicitation requests, in both the 2025-11-25
  request form and the 2026-07-28 `input_required` form. Form elicitations that ask for
  secrets are rejected, as the MCP specification forbids them (MCP01, MCP06, ASI01, ASI03,
  ASI09, LLM01, LLM02).
- Screening and redaction of JSON-RPC error messages (MCP06, MCP01).
- Annotation-aware policy: `destructive` and `open_world` tools can require confirmation or be
  denied. Annotations only ever add limits (MCP02, ASI02, ASI09, LLM06).
- SARIF output for `scan` and `verify`; `audit verify --expect-head` (MCP08).
- Repository hardening: SHA-pinned actions, OpenSSF Scorecard, Dependabot, private
  vulnerability reporting, branch protection.

## Stage 2: done on main (unreleased)
- **MCP 2026-07-28 (stateless) support** alongside 2025-11-25 and older: `server/discover`
  is screened and pinned, per-result server identity is checked (a changed `serverInfo` is
  drift), `subscriptions/listen` list-changed notifications trigger a re-check, and every
  request toolpin sends itself carries the required `_meta`. `--protocol auto` probes a
  server as the spec's stdio backward-compatibility rules describe (MCP03, MCP04, MCP09).
- **Interactive confirmation** for `confirm` tools, annotation rules and session taint: a
  yes/no elicitation for 2025 clients, an `input_required` result with an HMAC-protected,
  single-use `requestState` for 2026-07-28 clients, refusal for clients that cannot ask.
  Decisions are in the audit log (ASI09, LLM06, MCP02).
- **Session taint rules**: after flagged untrusted content enters a session, calls to tools
  that can send data out (default name patterns plus `egress: true`) need confirmation or
  are denied (ASI01, ASI02, MCP10).
- **Prompt and resource pinning** in the lockfile; changed prompts and resources are hidden
  and refused, new resources are allowed by default (`pinning.new_resources`) (MCP03, MCP10).
- **OpenTelemetry export**, off by default: `--otel file` writes spans as JSONL offline;
  `--otel otlp` needs the `toolpin[otel]` extra and an endpoint. Spans follow the
  OpenTelemetry MCP semantic conventions and continue a `traceparent` from `_meta`; tool
  arguments and results are never exported (MCP08).
- **Independent target**: an offline adapter for the OWASP FinBot CTF MCP servers
  ([benchmark/finbot/](../benchmark/finbot/)). FinBot's scored challenges need its LLM
  agents and Redis, so the README lists exactly what is not covered.
- **Ready for the Rust port**: versioned JSON Schemas in [schemas/](../schemas/), a
  language-neutral conformance suite in [conformance/](../conformance/), `TOOLPIN_CMD` in
  the benchmark and test environment, and documented formats ([formats.md](formats.md)).

Moved to later stages: nightly coverage-guided fuzzing (Stage 3), taint that follows data
across servers (Stage 4, multi-server mode).

## Stage 3: done, released as 0.4.0
- **OpenCRE, OWASP ASVS 4.0.3 and CWE references** on every finding in JSON, audit logs,
  SARIF, and text output, with `conformance/references.json` and `toolpin owasp`.
- **Nightly coverage-guided fuzzing** (`fuzz/fuzz_toolpin.py`, stdlib coverage-guided
  fallback `fuzz/run_fallback.py`, and `.github/workflows/fuzz-nightly.yml`) across 11
  targets (relay parsing, both relay directions, screening, redaction, policy, canonical JSON,
  HTTP headers, HTTP SSRF, HTTP SSE, and the local classifier). See [fuzzing.md](fuzzing.md).
- **Streamable HTTP proxy** (`toolpin http`) reusing `Proxy` with loopback-only bind by
  default, `Origin`/`Host` checks, `MCP-Protocol-Version` and `Mcp-Method`/`Mcp-Name`
  consistency (`-32020 HeaderMismatch`), client credential stripping, DNS-pinned SSRF
  validation, and bounded SSE framing (MCP07, MCP01, MCP05). See [http-proxy.md](http-proxy.md).
- **Signed lockfiles, server provenance and release SBOM workflow**: Sigstore keyless signing
  and verification (`toolpin sign`, `toolpin verify-lock`, `--require-signature`), secret-free
  server package provenance in `toolpin.lock` (`--require-provenance`), and a SHA-pinned
  CycloneDX 1.5 SBOM + attestation workflow (`.github/workflows/sbom.yml`) (MCP04, ASI04,
  LLM03). See [signing.md](signing.md).
- **Optional local injection classifier** (`--classifier local`, off by default): offline,
  zero-dependency sparse linear JSON model (`toolpin-classifier-v1`), measured on
  paraphrased and non-English held-out cases with benign hard negatives (LLM01, MCP06). See
  [classifier.md](classifier.md).

## Stage 4: done, released as 0.5.0
- **Client-config scanner and multi-server mode**: find every configured server (MCP09) and
  detect cross-server tool shadowing (MCP03).
- **Shared session state across servers**, so session taint follows data from one server's
  output to another server's sink (found by the FinBot adapter).
- **A2A support** *(done in Stage 4)*: validate, screen, and canonical-SHA-256-pin Agent Cards (`toolpin a2a check|pin|diff`, `conformance/a2a.json`) (ASI07).
- **Sandboxed launch profiles** *(done in Stage 4)*: declarative env-scrubbed launch profiles with optional `bwrap`/`firejail` wrapping and fail-closed reporting (`toolpin sandbox check`, `conformance/sandbox.json`) (MCP05, ASI05).
- Local OWASP Threat Model Library draft (`docs/owasp-threat-model-draft.md`, held until PR #58 merges), optional signed audit head receipts (`toolpin audit head --sign`), and offline `MAL-*` advisory scanner with `MAL-0000-CANARY` positive control *(done in Stage 4)*.

## Stage 5: Rust rewrite (after Stage 4, L)
Rewrite toolpin in Rust once the features are settled. Full plan: [rust-port.md](rust-port.md).
- **Goals:** one static binary per platform, memory safety without a garbage collector,
  lower and steadier latency (target under 0.1 ms p50 added per call), and no behaviour change.
- **Layout:** a Cargo workspace with one crate per Python module (`toolpin-canonical`,
  `-screen`, `-redact`, `-policy`, `-lock`, `-audit`, `-sarif`, `-mcp`, `-confirm`, `-otel`,
  `-proxy`, `-cli`).
- **Main crates** (checked on crates.io, 17 Dec 2026): serde/serde_json, tokio, clap, regex,
  unicode-normalization, sha2 and hmac, saphyr for YAML (serde_yaml is deprecated),
  jsonschema, opentelemetry (optional feature), proptest, insta and cargo-fuzz for testing,
  maturin for packaging.
- **Migration:** the Python build passes the conformance suite first; port bottom-up; run
  both builds side by side on the same inputs (`toolpin-diff`, benchmark and test
  environment via `TOOLPIN_CMD`); two weeks of shadow mode; switch the default with a
  `TOOLPIN_IMPL=python` fallback for one minor version.
- **Packaging:** maturin wheels with the binary (recommended) rather than a thin Python
  wrapper that downloads it, so installs stay offline-friendly under the same PyPI name.
- **Compatibility:** the CLI, policy, lockfile v1 hashes, audit-log chain and SARIF output
  stay the same.
- **Effort:** about 8 to 10 weeks for one engineer. Main risks: regex and Unicode
  differences and canonical-JSON hashing, covered by the conformance vectors.

Suggestions are welcome: open a feature request issue.
