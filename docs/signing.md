# Signed lockfiles, server provenance and release SBOMs (Stage 3)

Stage 3 adds supply-chain controls covering OWASP **MCP04**, **ASI04** and **LLM03**:

1. **Keyless Sigstore signing and verification** of `toolpin.lock` via a sidecar bundle
   (`toolpin.lock.sigstore.json`), keeping `toolpin.lock` backward-compatible with v1 unsigned
   lockfiles.
2. **Server package provenance** recorded inside `toolpin.lock` (optional, secret-free) and
   checked for drift on `verify`, `run` and `http`.
3. **Release SBOM workflow** (`.github/workflows/sbom.yml`) generating a reproducible
   CycloneDX 1.5 JSON SBOM, SHA-256 checksums, and GitHub artifact build-provenance and SBOM
   attestations.

## Optional dependency

The base `toolpin` install stays small and offline-first (only `PyYAML`). Install the optional
`signing` extra when you want live Sigstore keyless signing or verification:

```bash
pip install 'toolpin[signing]'
```

If `--require-signature` is passed when `sigstore` is not installed, `toolpin` fails closed
with `pin.signature_invalid` and an install hint.

## Signing and verifying `toolpin.lock`

`toolpin` signs the UTF-8 **canonical JSON** (`toolpin.canonical.canonical_json`) of the
parsed lockfile and writes the Sigstore bundle to `<lock>.sigstore.json` (or `--bundle FILE`):

```bash
# Sign using ambient CI OIDC (e.g. GitHub Actions) or interactive OAuth
toolpin sign --lock toolpin.lock

# Verify standalone (requires --cert-identity or --cert-identity-regexp; fail-closed)
toolpin verify-lock --lock toolpin.lock \
  --cert-identity release@example.com \
  --cert-oidc-issuer https://accounts.google.com

# Enforce on stdio or Streamable HTTP proxy startup (fails closed before launching)
toolpin run --lock toolpin.lock --require-signature \
  --cert-identity-regexp '^https://github\.com/AktI-Tech/toolpin/' \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  -- python3 server.py

toolpin http --upstream https://mcp.example.com/mcp \
  --lock toolpin.lock --require-signature \
  --cert-identity release@example.com \
  --cert-oidc-issuer https://accounts.google.com
```

### What is verified offline vs. with live Sigstore

- **Offline (unit tests & `conformance/lockfile-signing.json`):** canonical JSON digest
  binding, tamper detection, sidecar bundle loading, fail-closed policy enforcement when no
  identity is pinned, exact/regexp certificate identity and OIDC issuer matching, CLI fail-closed
  behavior on `run`/`http`/`verify`/`verify-lock`, SARIF and hash-chained `lock_verification`
  audit records. All automated tests run offline with an injected `SigningBackend`.
- **Live Sigstore (requires `toolpin[signing]` and network access to Fulcio/Rekor/TUF, or
  `--offline` with a cached Sigstore TUF trusted root):** OIDC token acquisition, Fulcio
  short-lived certificate issuance, Rekor transparency log inclusion proof verification, and
  X.509 certificate chain validation.

## Server package provenance

When you run `toolpin lock -- <server command>`, `toolpin` automatically records an optional
`provenance` object in `toolpin.lock` (disable with `--no-provenance`):

- **PyPI runners** (`uvx`, `uv tool run`, `pipx run`): ecosystem `pypi`, runner, package name
  and version (e.g. `pkg==1.2.3`), resolved runner binary path and SHA-256.
- **npm runners** (`npx`, `bunx`, `npm exec`, `pnpm dlx`): ecosystem `npm`, runner, package
  name (including scoped `@scope/pkg`) and version.
- **Local interpreters & binaries** (`python3`, `node`, direct binaries): ecosystem `local`,
  resolved executable SHA-256, and local script path + SHA-256 (or Python `-m` module name).
- **Streamable HTTP upstreams** (`--upstream-url` on `lock`, or `--upstream` on `http`):
  ecosystem `http`, sanitized URL with **userinfo, query string and fragment stripped** so
  credentials or API keys in URLs are never written to `toolpin.lock`.
- **Optional metadata**: `--source-repo URL` and `--attestation REF` (e.g. SLSA or PEP 740 URI).

Environment variables and arbitrary CLI flags are never recorded. Existing v1 lockfiles without
`provenance` continue to work unless `--require-provenance` is passed.

On `toolpin verify`, any drift in pinned provenance emits `pin.provenance_changed` and exits 1.
On `toolpin run` and `toolpin http`, provenance drift logs a warning and an audit record by
default, and refuses to start (exit 2) when `--require-provenance` is set.

## Finding rules

| Rule | Trigger | OWASP | OpenCRE / ASVS 4.0.3 / CWE |
|---|---|---|---|
| `pin.signature_missing` | Sidecar bundle or lockfile missing under `--require-signature` | MCP04, ASI04, LLM03 | 307-507 / V10.3.2 / CWE-353 |
| `pin.signature_invalid` | Tampered lockfile, corrupt bundle, invalid signature, or `sigstore` missing | MCP04, ASI04, LLM03 | 307-507, 426-842 / V10.3.2 / CWE-347 |
| `pin.signature_identity_mismatch` | Valid signature from unexpected certificate SAN or OIDC issuer | MCP04, ASI04, LLM03 | 307-507, 715-223 / V10.3.2, V14.2.4 / CWE-345, CWE-347 |
| `pin.provenance_changed` | Server package version, script/binary SHA-256, or upstream URL changed | MCP04, ASI04, LLM03 | 307-507, 715-223 / V10.3.2, V14.2.4 / CWE-345, CWE-829 |
| `pin.provenance_missing` | Lockfile lacks `provenance` under `--require-provenance` | MCP04, ASI04, LLM03 | 307-507, 715-223 / V10.3.2, V14.2.4 / CWE-345, CWE-353 |

## Release SBOM workflow

`.github/workflows/sbom.yml` runs on every published GitHub release (and via `workflow_dispatch`).
It builds the wheel and sdist, generates a reproducible **CycloneDX 1.5 JSON** SBOM
(`toolpin.cdx.json`) and `SHA256SUMS.txt`, attests both build provenance
(`actions/attest-build-provenance`) and the SBOM (`actions/attest-sbom`), and uploads the
artifacts. Every GitHub Action in the workflow is pinned to a full 40-character commit SHA.
