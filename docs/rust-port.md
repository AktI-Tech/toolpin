# Stage 5: Rust rewrite (plan)

toolpin will be rewritten in Rust once Stages 2 to 4 are done. This page is the plan. The
roadmap has the short version; this page has the detail. Built by Akai Tek SI Lab.

## Goals
- **One static binary** per platform (Linux musl, macOS, Windows). No Python runtime is
  needed to put toolpin in front of a server, so it is easy to drop into client configs,
  containers and CI.
- **Memory safety without a garbage collector.** toolpin parses hostile input on both sides
  of the relay. Safe Rust (no `unsafe` in toolpin's own crates) removes classes of bugs
  that Python mostly avoids too, but it also removes the interpreter and its C extensions
  from the trusted base.
- **Lower and steadier latency.** The Python relay adds about 0.5 ms (p50) per call in the
  test environment. The Rust target is under 0.1 ms p50 and a flat p99 under load, with
  bounded memory per session.
- **No behaviour change for users.** Same PyPI name, same CLI, same policy, lockfile,
  audit-log and SARIF formats. A user who upgrades should not notice anything except speed.

## What we do now (Stage 2) so the port is cheap
1. **Versioned JSON Schemas** for every file format, in [`schemas/`](../schemas): lockfile,
   policy, audit record, SARIF profile, the OpenTelemetry span file and the relay vectors. The Python
   tests validate real output against them, so the schemas cannot drift from the code.
2. **A language-neutral conformance suite** in [`conformance/`](../conformance): screening,
   redaction, policy, canonical-JSON hashing and whole relay transcripts (client and server
   messages in, expected messages and audit rules out), plus the fuzz seeds. The test
   environment's scenario catalogue is data too (`testenv/scenarios.json`). The Python tests load these files; the Rust tests will
   load the same files.
3. **Black-box harnesses.** `benchmark/run_benchmark.py` and `testenv/run.py` start
   toolpin through `TOOLPIN_CMD` (default `python -m toolpin`), so they can drive the Rust
   binary unchanged.
4. **No Python-only tricks in formats.** See [formats.md](formats.md): canonical JSON is
   defined byte for byte, policy regexes must stay in the subset that both Python `re` and
   Rust `regex` accept, YAML 1.1 surprises (`off` read as false) are handled and
   documented, and the MRTR `requestState` token is a documented HMAC format rather than a
   pickled object.

## Crate layout (one crate per Python module)
A Cargo workspace. Each crate mirrors a Python module, so porting can go module by module
and each crate is tested against the same conformance files.

| Rust crate | Python module | Notes |
|---|---|---|
| `toolpin-canonical` | `canonical.py` | canonical JSON and SHA-256 fingerprints; must match the vectors byte for byte |
| `toolpin-findings` | `findings.py`, `owasp.py` | `Finding`, severities, OWASP rule map |
| `toolpin-screen` | `screen.py` | injection rules, Unicode folding, invisible characters, image defanging |
| `toolpin-redact` | `redact.py` | secret and PII patterns, entropy, Luhn |
| `toolpin-policy` | `policy.py` | YAML/JSON policy, argument rules, rate limits, annotations, taint |
| `toolpin-lock` | `lockfile.py` | lockfile v1 read/write, drift, approve |
| `toolpin-audit` | `audit.py` | hash-chained JSONL, verify, head |
| `toolpin-sarif` | `sarif.py` | SARIF 2.1.0 writer |
| `toolpin-mcp` | `mcpclient.py`, `serverreq.py` | JSON-RPC types, both protocol eras, discover probe, MRTR types |
| `toolpin-confirm` | `confirm.py` | confirmation state machine and the `requestState` HMAC token |
| `toolpin-otel` | `otel.py` | optional, behind a Cargo feature; JSONL span file and OTLP |
| `toolpin-proxy` | `proxy.py` | the relay (tokio), pipeline, pending table, watchdog |
| `toolpin-cli` | `cli.py` | the `toolpin` binary (clap) |
| `toolpin-references` | `references.py` | OpenCRE, ASVS 4.0.3 and CWE lookup tables (`conformance/references.json`) |
| `toolpin-classifier` | `classifier.py` | optional local linear classifier (`schemas/classifier-model.v1.schema.json`, `conformance/classifier.json`) |
| `toolpin-http` | `http_proxy.py` | Streamable HTTP proxy, SSRF DNS pinning, header & SSE guards (`conformance/http-proxy.json`) |
| `toolpin-signing` | `signing.py`, `provenance.py` | Sigstore bundle verification and server provenance (`conformance/lockfile-signing.json`) |
| `toolpin-py` | (packaging) | maturin/PyO3 shim, only if we choose option B below |

## Crates we expect to use
Checked on crates.io on 17 Dec 2026 (latest version, last release). We only take crates
that are widely used and released in the last year, and we prefer pure Rust.

| Need | Crate | Version / last release | Why this one |
|---|---|---|---|
| JSON | `serde`, `serde_json` | 1.0.230 (8 Dec 2026), 1.0.157 (7 Dec 2026) | standard; `preserve_order` off, `float_roundtrip` on |
| Async I/O | `tokio` | 1.54.2 (11 Dec 2026) | child process, stdio and timers; only the features we need |
| YAML (policy) | `saphyr` (pure Rust) | 0.4.1 (25 Nov 2026) | maintained, YAML 1.2. `yaml-rust2` 0.13.2 (21 Nov 2026) is the fallback. Not `serde_yaml` (deprecated, 0.9.34+deprecated, 2024) and not `serde_yml` (RUSTSEC-2025-0068: unsound and unmaintained) |
| Hashing | `sha2` (RustCrypto) | 0.11.3 (30 Nov 2026) | lockfile fingerprints and the audit chain |
| HMAC | `hmac` (RustCrypto) | 0.13.0 (29 Mar 2026) | MRTR `requestState` token |
| Regex | `regex` | 1.13.2 (19 Nov 2026) | linear time, no catastrophic backtracking |
| Regex (look-around) | `fancy-regex` | 0.21.0 (3 Dec 2026) | only for the five built-in patterns that use look-around today; the plan is to rewrite them so `regex` alone is enough |
| Unicode | `unicode-normalization`, `unicode-security` | 0.1.26 (16 Oct 2026), 0.1.3 (2 Nov 2026) | NFKC folding, confusables, mixed-script checks |
| Base64, URLs | `base64`, `url` | 0.23.1 (4 Aug 2026), 2.5.9 (20 Nov 2026) | encoded-instruction screening, host allowlists (WHATWG URL parsing) |
| CLI | `clap` | 4.6.10 (24 Nov 2026) | same flags as today |
| Errors | `thiserror` | 2.0.21 (23 Sep 2026) | typed errors in library crates |
| Schemas (tests) | `jsonschema` | 0.66.1 (14 Dec 2026) | validates output against `schemas/` in tests |
| Telemetry (optional) | `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` | 0.33.1 (9 Oct 2026) | behind the `otel` feature, off by default; `tracing` 0.1.45 for internal logs |
| Testing | `proptest`, `insta` | 1.12.0 (10 Oct 2026), 1.49.0 (3 Oct 2026) | property tests; snapshot tests for SARIF and audit output |
| Fuzzing | `cargo-fuzz` (libFuzzer) | 0.13.2 (9 Jun 2026) | coverage-guided fuzzing of the relay, seeded from `conformance/fuzz-seeds.json` |
| Packaging | `maturin` 1.16.0 (29 Oct 2026); `pyo3` 0.30.1 only if needed | | builds the wheels (see below) |

Every dependency will be pinned in `Cargo.lock`, checked with `cargo audit` 0.23.0 (RustSec) and
`cargo deny` 0.22.3 in CI, and listed in a CycloneDX SBOM with each release.

## Migration strategy
1. **Conformance first.** Before any Rust code, the Python implementation passes the whole
   conformance suite (done in Stage 2 and kept up to date in Stages 3 and 4). Every bug fix
   from then on adds a vector.
2. **Port bottom-up.** canonical → findings/owasp → redact → screen → policy → lock → audit →
   sarif → mcp → confirm → proxy → cli. Each crate is done when its slice of the conformance
   suite passes.
3. **Side-by-side runs.** A `toolpin-diff` harness runs the Python and Rust builds on the same
   input and compares their output: the relay transcripts, the benchmark, the test
   environment (through `TOOLPIN_CMD`) and a corpus of recorded real sessions with secrets
   removed. CI fails on any difference that is not on an allowlist. Timestamps and random
   ids are masked.
4. **Shadow mode in our own use.** For two weeks before the switch, our own client configs
   run the Rust build with the Python build mirrored on the side, and we compare audit logs
   (event types, rules, decisions) every night.
5. **Switch the default, keep the fallback.** One release ships both; `TOOLPIN_IMPL=python`
   selects the old engine for one minor version, then the Python engine is removed.

### Packaging: two options

| | A. Python package as a thin wrapper | B. Binary shipped in maturin wheels |
|---|---|---|
| What ships | the Rust binary on GitHub Releases (and maybe Homebrew, cargo-binstall); the PyPI package becomes a small launcher that downloads or finds the binary | platform wheels (`bin` bindings) that contain the binary; `pip install toolpin` puts `toolpin` on PATH |
| Network at install | launcher must fetch a binary (bad for offline and air-gapped users, and a supply-chain step to secure) | none beyond PyPI itself |
| Platforms | any platform with a release binary | the platforms we build wheels for; we keep a pure-Python sdist fallback for one minor version |
| Attestations | separate signing for the binaries | PyPI Trusted Publishing and attestations cover the wheels, as today |
| Python API | none | optional PyO3 module later, if someone needs `import toolpin` |
| Effort | S for the wrapper, M for secure download and verification | M: maturin-action matrix (manylinux, musllinux, macOS universal2, Windows) |

**Recommendation: option B (maturin wheels with `bindings = "bin"`)**, plus the same
binaries on GitHub Releases. It keeps installs offline-friendly, keeps the PyPI name and our
current attestation set-up, and needs no download step that could be attacked. Option A
stays possible for users who do not want Python at all.

### What stays compatible
- PyPI name `toolpin` and the `toolpin` command with the same subcommands, flags, exit
  codes and messages that scripts may match (`[toolpin]` notices, `DRIFT`, `OK:`).
- Policy files (YAML and JSON), validated by `schemas/policy.v1.schema.json`.
- Lockfile v1 (`schemas/lockfile.v1.schema.json`), including the exact hash of each tool, so
  existing locks keep verifying.
- Audit log records and the hash chain (`schemas/audit-record.v1.schema.json`), so a log
  started by the Python build can be continued and verified by the Rust build.
- SARIF profile (`schemas/sarif-profile.v1.schema.json`), including the fingerprint format.
- Environment variables (`TOOLPIN_CONFIRM`, `TOOLPIN_OTEL*`, `TOOLPIN_CMD` for harnesses).

## Risks
| Risk | Mitigation |
|---|---|
| Regex differences (Python `re` back-tracking and look-around vs Rust `regex`) change what is detected | rewrite the five look-around patterns; screen/redact vectors; side-by-side diff on recorded sessions; policy regexes limited to the common subset (warned about today) |
| Canonical JSON differences (float formatting, key order, escapes) change tool hashes and break every existing lock | byte-exact spec in formats.md and hash vectors, including floats and non-ASCII keys |
| YAML 1.1 vs 1.2 (`off`, `yes`, `on`) | the policy loader accepts both spellings for mode fields; schema documents it; JSON policy accepted too |
| Unicode tables differ between Python and Rust versions (NFKC, confusables) | pin Unicode version in both; vectors for folding; record the Unicode version in the audit `session_start` |
| Async rewrite changes ordering of messages (relay must keep per-direction order) | transcript vectors check order; property test that order is preserved |
| Two engines to maintain during the switch | time-boxed: one minor version with both, then remove Python |
| Contributors who only know Python | keep harnesses, benchmark and test environment in Python (they are black-box) |

## Rough effort
One engineer, after Stage 4. About **8 to 10 weeks** in total (L, several sprints):

| Work | Estimate |
|---|---|
| Workspace, CI (fmt, clippy, test, audit, deny), canonical + findings + owasp | 1 week |
| redact + screen with regex parity, Unicode folding | 2 weeks |
| policy (YAML/JSON, taint, annotations), lock, audit, sarif | 1 week |
| mcp types, both eras, confirm token, proxy relay on tokio | 2 weeks |
| cli parity, OTel feature | 0.5 week |
| maturin wheels, release signing, SBOM, docs | 1 week |
| side-by-side diffing, shadow mode, fixes | 1 to 2 weeks |

## Stage 4 → Stage 5 rebase checklist (`toolpin-rust`)

When rebasing `/workspace/toolpin-rust` onto the completed Stage 4 conformance suite:

1. **Explicit Python 3.12+ SSRF CIDR tables:** `toolpin-http` must mirror the explicit
   IPv4/IPv6 CIDR blocklists added in Stage 4 Piece 1 (loopback, RFC 1918, CGNAT
   `100.64.0.0/10`, link-local/metadata `169.254.0.0/16`, IPv6 ULA/link-local/mapped) rather
   than relying on version-dependent `is_global` helpers.
2. **Duplicate `Host` / `Origin` / singleton header rejection:** `toolpin-http` must inspect
   raw repeated headers (e.g. `HeaderMap::get_all`) before validation and pass every vector in
   `conformance/http-proxy.json`'s `duplicate_header_cases` (returning HTTP **400** per
   RFC 9110 §7.2 for duplicate `Host`, duplicate `Origin`, and duplicate `Content-Length` /
   `Transfer-Encoding` / `MCP-Protocol-Version` / `Mcp-Session-Id` / `Last-Event-Id` /
   `Authorization`).
3. **New Stage 4 conformance files:** load and pass `conformance/client-config.json`,
   `conformance/pinning.json`, `conformance/policy-diff.json`, `conformance/multi-server.json`,
   `conformance/a2a.json`, `conformance/sandbox.json`, `conformance/audit-head.json`, and
   `conformance/advisory.json`.
