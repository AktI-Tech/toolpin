# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

## [Unreleased]

### Added
- GitHub Pages site in `site/`, deployed by `.github/workflows/pages.yml`:
  <https://akti-tech.github.io/toolpin/>.
- PyPI release workflow `.github/workflows/publish.yml` using trusted publishing. It runs when
  a release is published.

### Changed
- README install instructions and the sample drift-check Action now install from
  `git+https://github.com/AktI-Tech/toolpin` until the package is on PyPI.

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
