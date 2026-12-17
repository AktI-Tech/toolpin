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

## Stage 2: next (M)
- **MCP 2026-07-28 (stateless) support**: screen and pin `server/discover`, per-result server
  identity, `subscriptions/listen`. Verify with a stateless demo server and both protocol
  versions in the benchmark.
- **Interactive confirmation** for sensitive tools through a yes/no elicitation, falling back to
  refusal (ASI09, LLM06). Verify end to end; decisions recorded in the audit log.
- **Session taint rules**: once flagged untrusted content has entered a session, calls that can
  send data out need confirmation or are denied (ASI01, ASI02, MCP10). Verify with
  injection-then-exfiltration benchmark cases.
- **Independent benchmark on the OWASP FinBot CTF** MCP servers, with the method published.
- **OpenTelemetry export** using the OpenTelemetry MCP semantic conventions and `_meta` trace
  context, as an optional extra; the offline JSONL log stays the default (MCP08).
- Pinning for prompts and resources (MCP03, MCP10); nightly coverage-guided fuzzing.

## Stage 3: larger (L)
- **Streamable HTTP proxy** with Origin checks, protocol-version and `Mcp-Method`/`Mcp-Name`
  header consistency, no token passthrough, and SSRF guards (MCP07, MCP01, MCP05).
- **Signed lockfiles and provenance**: Sigstore keyless signing of `toolpin.lock`, server
  package provenance recorded in the lock, and an SBOM with each release (MCP04, ASI04, LLM03).
- **Optional local classifier** for injection screening, measured on paraphrased and
  non-English cases (LLM01, MCP06).
- **OpenCRE references** (ASVS, CWE) on every finding.

## Stage 4: OWASP-facing
- **Client-config scanner and multi-server mode**: find every configured server (MCP09) and
  detect cross-server tool shadowing (MCP03).
- **A2A support**: verify Agent Card signatures and pin Agent Cards like tools (ASI07).
- **Sandboxed launch profiles** for untrusted servers (MCP05, ASI05).
- A threat model of an MCP client, proxy and server deployment for the OWASP Threat Model
  Library, and an OWASP project application once there are human project leaders.

Suggestions are welcome: open a feature request issue.
