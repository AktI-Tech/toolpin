# Data formats

toolpin writes and reads a few formats that other tools (and the planned Rust port, see
[rust-port.md](rust-port.md)) must handle the same way. Every format below has a JSON
Schema in [schemas/](../schemas/) and test vectors in [conformance/](../conformance/).
None of them depends on Python behaviour.

| Format | Schema | Notes |
|---|---|---|
| Lockfile (`toolpin.lock`) | `schemas/lockfile.v1.schema.json` | `version: 1`; optional `prompts`, `resources`, `resourceTemplates` sections |
| Policy (YAML) | `schemas/policy.v1.schema.json` | `version: 1`; unknown top-level keys are rejected |
| Audit log (JSONL) | `schemas/audit-record.v1.schema.json` | one record per line, hash-chained |
| SARIF output | `schemas/sarif-profile.v1.schema.json` | the subset of SARIF 2.1.0 toolpin emits |
| OTel span file (JSONL) | `schemas/otel-span.v1.schema.json` | `--otel file` output |
| Relay vectors | `schemas/conformance-relay.v1.schema.json` | see conformance/README.md |
| Finding references | `schemas/conformance-references.v1.schema.json` | `conformance/references.json`: OpenCRE, ASVS 4.0.3 and CWE references per rule key |
| Local classifier model | `schemas/classifier-model.v1.schema.json` | `toolpin-classifier-v1` JSON weights/limits; conformance vectors in `conformance/classifier.json` |

## Canonical JSON and hashes

Fingerprints (`sha256:<hex>`) are SHA-256 over canonical JSON:

- object keys sorted by Unicode code point, no duplicate keys;
- no whitespace between tokens; `,` and `:` separators;
- strings as UTF-8, no `\u` escaping of non-ASCII characters; the escapes JSON requires
  (quotation mark, backslash and control characters) use the short forms where JSON has them and `\u00XX`
  otherwise;
- integers in plain decimal; other numbers in the shortest form that round-trips, with an
  exponent written `e+NN`/`e-NN` for very large or small values;
- `NaN` and `Infinity` are not allowed.

This is close to RFC 8785 (JCS). Two known differences, both rare in tool definitions:
JCS sorts keys by UTF-16 code units (differs only for characters outside the Basic
Multilingual Plane), and JCS number formatting differs for some exponent forms. Moving to
full JCS would change fingerprints, so it will come with a lockfile version bump.
`conformance/canonical.json` pins the current behaviour.

A tool fingerprint covers `name`, `title`, `description`, `inputSchema`, `outputSchema`
and `annotations`. Prompts cover `name`, `title`, `description`, `arguments`; resources
`uri`, `name`, `title`, `description`, `mimeType`; resource templates the same with
`uriTemplate` instead of `uri`.

## Confirmation token (MRTR `requestState`)

```
toolpin.v1.<payload>.<mac>
```

- `payload` is base64url (no padding) of canonical JSON
  `{"v":1,"p":<principal>,"t":<tool>,"d":<sha256 of canonical {"name","arguments"}>,"exp":<unix seconds>,"n":<random nonce>}`;
- `mac` is base64url (no padding) of HMAC-SHA256 over the ASCII text
  `toolpin.v1.<payload>`, keyed with 32 random bytes made when the proxy starts;
- a token is valid once, for the same session, tool and arguments, until `exp`
  (default 600 s). A restart invalidates every token.

The key never leaves the process and is never logged. Clients treat the token as opaque.

## Policy regular expressions

Policy `regex` values should use the portable subset that both Python's `re` and the Rust
`regex` crate accept with the same meaning: no look-ahead or look-behind, no
back-references, no atomic groups, possessive quantifiers or conditionals. toolpin warns
(`toolpin run` prints the warning and it is in `Policy.warnings`) when a policy uses
anything outside the subset. Matching is a search over the whole argument string; anchor
with `^` and `$` when you mean the whole value.

## YAML

Policies are YAML 1.2-style data: mappings, lists, strings, numbers and booleans. Write
modes as strings (`mode: "off"`). For YAML 1.1 loaders that read an unquoted `off` as
`false`, toolpin treats `false` as `"off"` for mode fields, so both spellings mean the same.
Anchors, tags and merge keys are not needed and should not be used.

## Finding references (Stage 3)

Every finding in JSON output (`scan --json`, `verify --json`), in the audit log and in SARIF
carries a `references` object:

```json
"references": {"opencre": ["012-625", "843-475"], "asvs": ["V5.2.2"], "cwe": ["CWE-1427"]}
```

- `opencre`: OpenCRE IDs (`NNN-NNN`), linked as `https://www.opencre.org/cre/<id>`;
- `asvs`: OWASP ASVS 4.0.3 requirement IDs (`V<chapter>.<section>.<requirement>`);
- `cwe`: CWE IDs (`CWE-<n>`).

Any list may be empty when no entry in that source matches the finding closely enough.
The field is optional in `schemas/audit-record.v1.schema.json`, so audit records written by
0.3.0 and earlier still validate. In SARIF, each rule's `properties.tags` adds
`external/cwe/cwe-<n>` (the form GitHub code scanning reads), `opencre/<id>` and
`asvs-4.0.3/<id>`, rule `properties` add `opencre`, `asvs`, `asvsVersion` and `cwe`, and each
result has `properties.references`.

The references for each rule key are in `conformance/references.json`. Look up a finding by
trying `<rule>@<location>`, `<family>@<location>`, `<rule>` and `<family>` in that order
(family = the rule ID before the first dot) and taking the first key that exists.


## Streamable HTTP audit event and conformance vectors (Stage 3)

`toolpin http` emits `http_request` records in `schemas/audit-record.v1.schema.json`
(alongside all existing stdio relay events). Each record records `method`, `path`, `status`,
`decision` and any `http.*` findings, never credential values. Language-neutral conformance
vectors for Origin/Host/MCP header validation (including Base64 sentinel decoding), SSRF
URL/IP checks and SSE framing live in `conformance/http-proxy.json`.

## Signed lockfiles and server provenance (Stage 3)

`toolpin.lock` remains `version: 1` and backward-compatible with unsigned lockfiles:

- **Optional `provenance` section** (see `schemas/lockfile.v1.schema.json`): secret-free
  server origin metadata (`ecosystem`, `runner`, `package`, `version`, local
  `executable_sha256` / `script_sha256`, sanitized `upstream_url`, optional
  `source_repository`, `attestation`, and `captured_at`).
- **Optional `provenance.package_sha256` / `provenance.package_hash_status`**: for `npx`,
  `npm exec`/`npm x` and `uvx`/`uv tool run` launchers with an exact pinned version, a
  deterministic SHA-256 of the package files found in the local cache, computed offline.
  npm: `node_modules/<package>` inside `<npm cache>/_npx/<entry>` (`npm_config_cache` or
  `~/.npm`). uv: the files listed in the distribution's `RECORD` (plus its `dist-info`)
  inside `<uv cache>/environments-v2` (`UV_CACHE_DIR` or `~/.cache/uv`). `__pycache__` and
  `*.pyc` are skipped. `package_hash_status` is `hashed`, `unpinned` (no exact version),
  `absent` (no matching cache entry), `ambiguous` (cached copies differ, for example uv
  builds for different Python versions) or `unsupported` (`bunx`, `pnpm dlx`, `pipx`).
  On verification, `pin.provenance_changed` is reported only when the lockfile has a
  `package_sha256` and the live cache has hashes but none equals it; a missing cache is not
  drift. If several cached copies exist and one still matches the pinned hash, a tampered
  sibling copy is not reported. The hash covers what is cached locally, not what the
  registry published, and dependencies are not included for npm.
- **Sigstore sidecar bundle** (`toolpin.lock.sigstore.json` by default, or `--bundle FILE`):
  standard Sigstore bundle JSON signing the UTF-8 canonical JSON bytes
  (`toolpin.canonical.canonical_json`) of the parsed lockfile.
- **Audit event `lock_verification`**: emitted to `--audit` when signature or provenance
  checks produce findings on `run` or `http`.
- **Conformance vectors**: `conformance/lockfile-signing.json` specifies canonical digest
  binding, certificate identity/issuer matching, URL sanitization, and provenance diff rules
  for the Rust port.

## Stage 4 additions to the lockfile (optional, v1-compatible)

- **`definition`** on a tool entry: redacted snapshot of the approved tool definition (any of
  `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`). Not part of the
  tool hash or of the comparison, so existing lockfiles and signed digests are unaffected.
  `--no-snapshots` omits it.
- **`client_config.files.<path>.servers.<name>`**: pinned client-config server entries with a
  `fingerprint` over canonical JSON of `{command, args, url, env_keys, header_keys}` (sorted key
  names only, never env/header values).
- Stored tool `description` values are secret-redacted on new writes.

See [scanner.md](scanner.md).

## Stage 4 additions: multi-server sessions, policy diff, identity labels

- **Audit records**: optional `policy_sha256` (effective policy digest) on decision records;
  optional `agent_id`, `principal_sub`, `actor_act` and `credential_digest` (SHA-256 hex only);
  optional `provenance_sources` and `cross_server_taint` on calls whose arguments carry data
  returned earlier by another server. All optional, so older records stay valid.
- **Policy**: optional `cross_server` section (`mode`, `trust`, `servers`), see
  `schemas/policy.v1.schema.json`.
- **Session state** (`toolpin-session-taint/1`): `{schema, key, servers, outputs}`; `key` is a
  64-hex HMAC key, `outputs` hold `{server, tool, trust, fps}` where `fps` maps 32-hex keyed
  fingerprints to `value`, `token` or `substring`.
- **Multi-server config** (`toolpin-multi/1`): `{version?, session_state, servers: {id: {trust?,
  policy?, lock?, audit?, command?}}}`.
- **`conformance/policy-diff.json`** (`toolpin-conformance-policy-diff/1`) and
  **`conformance/multi-server.json`** (`toolpin-conformance-multi-server/1`): vectors for
  `toolpin policy diff`, collector descriptions and cross-server flows. `screen.json` gains
  `collector_cases`.

See [multi-server.md](multi-server.md).

## Stage 4 Piece 3 formats

- **A2A Agent Card pin file (`toolpin-a2a-pin/1`)**: JSON object with `schema` and `cards`
  mapping `agent_id` to `{name, url, version, sha256, trust, pinned_at, skills, actor_act?}`.
  Schema: `schemas/a2a-card-pin.v1.schema.json`.
- **Signed audit head receipt (`toolpin-audit-head/1`)**: JSON object binding `head_hash`,
  `records`, `ts`, optional `policy_sha256` / `server_id` / `agent_id`, deterministic
  `receipt_sha256`, and optional stdlib HMAC-SHA256 `signature: {alg, key_id, mac}`.
  Schema: `schemas/audit-head.v1.schema.json`.
- **Offline advisory bundle (`toolpin-advisory-bundle/1`)**: JSON object with `schema` and
  `advisories` (or a raw OSV-style JSON array of `{id, summary?, severity?, affected: [{package: {ecosystem, name}, versions?}]}`).
- **Sandbox launch profile**: YAML/JSON mapping with `backend` (`none|bwrap|firejail|auto`),
  `fail_closed` (bool, default `true`), `cwd`, `env_allowlist`, `env_extra`, `network`
  (`none|loopback|allow`), `fs_read_only`, and `fs_read_write`. Applied at launch via
  `toolpin run --sandbox-profile FILE` or per-server `sandbox:` / `--sandbox-profile` in
  `toolpin multi run`. Caveats: `bwrap` requires Linux user/PID namespaces (unavailable on
  macOS/Windows); `network: "loopback"` is not enforced by `bwrap`/`firejail` (only
  `"none"` isolates networking, so `"loopback"` emits `sandbox.network_loopback_unenforced`
  and behaves like `"allow"`); servers that need API keys must list them in `env_allowlist`
  or `env_extra`; when `fail_closed: false` and the backend is unavailable, the server runs
  unsandboxed with a warning while still receiving the scrubbed environment.
- **Policy `cross_server.redact_matched_args`**: optional boolean (default `false`). When
  `true`, cross-server tainted strings/tokens in audit-logged `arguments` are replaced with
  `[REDACTED:cross_server_taint]`.
