# toolpin-canonical

Canonical JSON serialization, SHA-256 digests, and MCP tool fingerprinting compatible with [toolpin](https://github.com/AktI-Tech/toolpin) (`v0.5.0` conformance suite).

Built by **Akai Tek SI Lab** (AKT Tech Publishing).

- Repository: <https://github.com/AktI-Tech/toolpin>
- Documentation & site: <https://akti-tech.github.io/toolpin/>
- API docs: <https://docs.rs/toolpin-canonical>
- License: Apache-2.0

## What it provides

- Deterministic canonical JSON matching Python `toolpin.canonical.canonical_json` (including integer/float distinction and Python-compatible float formatting).
- SHA-256 hex digest helpers (`sha256_hex`, `sha256_hex_bytes`).
- Per-tool MCP definition fingerprinting (`tool_fingerprint`, `sha256:<hex>`).
