# toolpin-lock

MCP lockfile v1 parsing, canonical Sigstore signing digests, OIDC identity policy matching, URL sanitization, and server package provenance diffing for [toolpin](https://github.com/AktI-Tech/toolpin) (`v0.5.0` conformance suite).

Built by **Akai Tek SI Lab** (AKT Tech Publishing).

- Repository: <https://github.com/AktI-Tech/toolpin>
- Documentation & site: <https://akti-tech.github.io/toolpin/>
- API docs: <https://docs.rs/toolpin-lock>
- License: Apache-2.0

## What it provides

- Typed `Lockfile` v1 parsing (including optional Stage 3 `provenance` and optional Stage 4 `ToolEntry.definition` snapshots).
- Canonical digest computation (`lockfile_canonical_bytes`, `lockfile_digest`).
- Sigstore certificate identity/issuer matching (`match_identity`) and secret-free URL sanitization (`sanitize_url`).
- Server package provenance drift checks (`compare_provenance`).
