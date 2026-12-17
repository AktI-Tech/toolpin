# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

## [Unreleased]

### Security
- The JSON-RPC relay now fails closed. A new fuzz test (`tests/test_relay_fuzz.py`) found these,
  and they are fixed:
  - invalid UTF-8, JSON nested over 100 levels, `NaN`/`Infinity` and over-long lines (default
    limit 16 MiB, `--max-message-bytes`) crashed a relay thread or were forwarded raw. They are
    now answered with a JSON-RPC error (client side) or dropped (server side), and logged;
  - unparseable client input was forwarded raw, so a lenient server parser could run a
    `tools/call` that skipped pinning and policy;
  - a `tools/call` sent as a notification (no id) skipped all checks and was forwarded;
  - non-object `params`/`arguments` and invalid ids crashed the client loop; they are now refused;
  - server responses to ids nobody asked for were forwarded unscreened; they are now dropped;
  - JSON-RPC error messages, unknown result and content members, and notification data were
    not redacted or screened. Responses are now rebuilt with only the standard members;
  - redaction missed secrets glued to a non-ASCII letter or a leading `_` (Unicode word
    boundaries). Secret and PII patterns now use ASCII boundaries, and token formats with a
    distinctive prefix (AWS, GitHub, GitLab, Slack, Stripe, Google) match without boundaries;
  - lone surrogates in server output made toolpin drop the message; they are now escaped.
- Security self-review against the threat model: `docs/security-review.md`.

### Added
- Screening of server-initiated requests (`sampling/createMessage`, `elicitation/create`,
  `roots/list`), both as server-to-client requests (2025-11-25) and as `input_required` results
  (2026-07-28 multi round-trip requests). Form elicitations that ask for passwords, API keys,
  tokens or card data are rejected by default (`server_requests.sensitive_forms`). Each kind can
  be denied (`server_requests.sampling|elicitation|roots: deny`), and injected text is flagged
  or blocked (`screening.server_requests`). New rules `elicit.sensitive_form` and
  `server_request.denied`.
- Annotation-aware policy: `annotations.destructive` and `annotations.open_world` (allow,
  confirm or deny) for tools without an explicit policy entry, using the MCP annotation
  defaults. Denied tools are also hidden from `tools/list`. New rule `policy.annotation_denied`.
- `toolpin scan --sarif FILE` and `toolpin verify --sarif FILE` write SARIF 2.1.0 for code scanning.
- `toolpin audit verify --expect-head HASH` detects tail truncation and full rewrites.
- Benchmark cases A24 to A30 (injection and secrets in error messages, credential-seeking
  elicitation, injected sampling, a destructive tool called without confirmation), plus benign
  elicitation and annotation checks. Now 33 attack cases (31 caught) and 24 benign checks
  (1 false positive).
- OpenSSF Scorecard workflow and badge, Dependabot configuration, issue and pull request
  templates, and a Code of Conduct (Contributor Covenant 2.1).
- GitHub Pages site in `site/`, deployed by `.github/workflows/pages.yml`:
  <https://akti-tech.github.io/toolpin/>.
- PyPI release workflow `.github/workflows/publish.yml` using trusted publishing. The publish
  action also uploads PyPI publish attestations (present for 0.1.0).

### Changed
- All GitHub Actions are pinned to full commit SHAs, and checkouts no longer keep credentials.
- README and the sample drift-check Action install from PyPI.

## [0.1.0] - 2026-12-17

### Added
- stdio JSON-RPC proxy (`toolpin run`) between an MCP client and server.
- Tool pinning: `toolpin lock`, `approve`, `verify` (CI exit codes), runtime blocking of new or
  changed tools, and a re-check on `notifications/tools/list_changed`.
- YAML policy: allow/deny, default-deny, path-prefix, host-allowlist, regex, max-length and
  unknown-argument rules, rate limits, and `confirm` tools.
- Rule-based injection screening of descriptions, instructions and results (hidden Unicode,
  tag-character decoding, instruction phrases with homoglyph folding, encoded instructions,
  image-link exfiltration), with flag, quarantine and block modes.
- Secret and PII redaction for results and audit logs.
- Hash-chained JSONL audit log with `toolpin audit verify` and `head`.
- OWASP MCP Top 10 / ASI Top 10 / LLM Top 10 tags on every finding and event.
- Demo malicious and benign servers, a benchmark script, and a sample GitHub Action.
