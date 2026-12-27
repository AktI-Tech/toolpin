# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

## [Unreleased]

### Added
- **OAuth `resource_metadata` URL check and MCP App UI scanning/gating** (#45, follow-up to GHSA-2qr3-gwqx-23xc and GHSA-xxr8-v7rm-cqp9):
  - `toolpin http` inspects every `WWW-Authenticate` header on upstream `401` responses (POST and GET, repeated headers included) for quoted or unquoted `resource_metadata` parameters, case-insensitively. Each advertised URL is checked with `validate_upstream_url`, the same SSRF check used for the upstream URL: only `http`/`https`, no userinfo, and, unless `--allow-private-upstream` is set, no metadata hostnames, `localhost`, or IP literals in private, loopback, link-local or other non-public ranges, including IPv4-mapped, 6to4, Teredo, NAT64, SIIT and IPv4-compatible IPv6 forms. A rejected URL is recorded as `http.oauth_metadata_denied` (high), and the client gets HTTP 502 with a `[toolpin]` JSON-RPC error naming the host and reason, with no `WWW-Authenticate` header. Safe challenges keep the existing behavior: `toolpin http` does not forward upstream `WWW-Authenticate` headers. Limits: hostnames in `resource_metadata` URLs are not resolved, and later OAuth discovery, token and redirect requests go from the client directly to third-party hosts.
  - New policy key `screening.ui_apps`: `flag` (default), `block` or `off`. It covers MCP App UI declarations (`ui://` URIs, HTML/JS MIME types such as `text/html;profile=mcp-app`, and `_meta.ui` / `_meta["ui/resourceUri"]`) in `tools/list`, `resources/list` and `resources/templates/list`, and `resources/read` results that are `ui://` or HTML/JS. In `flag` mode, declarations get a `[toolpin] WARNING` in their description and an audit event `ui_app_screened` with `screen.ui_resource`; UI payloads are forwarded unchanged and audited. In `block` mode, UI resources and templates are hidden from lists, and a UI `resources/read` is answered with JSON-RPC error `-32010`, which clients show directly. Tools that declare a UI stay listed.
  - Static payload heuristics on UI `resources/read` text (and base64 `blob`) contents: `screen.ui_focus_hijack` (high; `.focus()` inside `setInterval`, `setTimeout` or `requestAnimationFrame`, or three or more `.focus()` calls), `screen.ui_dynamic_code` (`eval(` or `new Function(`), `screen.ui_storage_access` (`document.cookie`, `localStorage`, `sessionStorage`), and `screen.ui_tool_bridge` (`tools/call` together with `fetch`, `XMLHttpRequest`, `sendBeacon` or `WebSocket`). `toolpin scan` reports UI declarations in tools, resources and resource templates as `screen.ui_resource` (low). Limits: static patterns can be evaded by obfuscated or generated JavaScript; runtime iframe sandboxing and focus isolation remain the host UI's responsibility.
- **Regression suite for the devanagari-eval `synthetic-p0` benign fixture bundle** (`tests/test_devanagari_eval_fixtures.py`, `tests/fixtures/devanagari-eval/synthetic-p0/`): the 360-record Apache-2.0 bundle (all benign synthetic Nepali, Hindi and English controls) is vendored with its SHA-256 pinned (`046ca4d3…4d44`), so the tests run offline without access to the private devanagari-eval repository. They check the pin and manifest, that every record is a benign control, that the 52 `H03` clean baselines raise no findings, that all 140 `U13` invisible-character records are reported as `screen.zero_width`, and that the per-class counts stay as they are on `main` (170 `screen.zero_width` records in total: `U13` 140, plus `U04`/`U05` virama + ZWJ/ZWNJ 15 each).

### Fixed
- **SSRF checks now unwrap NAT64 well-known, SIIT and IPv4-compatible IPv6 addresses** (`http_proxy.py`, Rust `toolpin-http`): `64:ff9b::/96`, `::ffff:0:0:0/96` and `::/96` are judged by the IPv4 address in their low 32 bits, so forms such as `64:ff9b::169.254.169.254`, `::ffff:0:127.0.0.1` and `::169.254.169.254` are blocked, while a public embedded IPv4 such as `64:ff9b::8.8.8.8` stays allowed. The opt-in `resolve_dns` check uses the same `validate_ip`. (#38)

- **Secret redaction now covers username-only URL credentials and query/fragment token parameters** (`redact.py`, #37, GHSA-wmqp-mjqx-wrvr): `url_credentials` only matched `user:password@`, and `generic_secret` anchors `token` with a word boundary, so `private_token=` and `access_token=` were missed. Three secret patterns are added. `url_username_token` redacts a scheme-qualified userinfo with no password (`https://TOKEN@host/repo.git`) when it is at least 12 characters, mixes letters and digits, has Shannon entropy of at least 3.0, and is not a common login name (`git`, `anonymous`, `nobody`, `root`, `user`, `admin`, `guest`, `ftp`, `ubuntu`, `deploy`, `www`, `oauth2`, `x-access-token`). `url_token_param` redacts the value of a `token` query or fragment parameter, including prefixed names (`?private_token=`, `&access_token=`, `#refresh_token=`), when the value is at least 8 characters and high-entropy. `url_fragment_token` redacts a bare fragment (`https://host/repo.git#TOKEN`) of at least 12 letters, digits or underscores that mixes letters and digits and is high-entropy; anchors joined by `-` or `.` are left alone. `user:password@` redaction is unchanged. Limits: a username-only or bare-fragment secret that is shorter than 12 characters, or that has no digit, is not matched by these heuristics, and redaction only applies to traffic that passes through toolpin.

- **Invisible-character screening now catches the combining grapheme joiner** (`screen.py`): `U+034F` is reported as `screen.zero_width` and removed by `strip_invisible`, like the other default-ignorable characters. `U+FEFF` (BOM) and `U+00AD` (soft hyphen) were already covered; regression tests now cover all three embedded in ASCII, Nepali and Hindi text, and check that clean Devanagari text is not flagged.

## [0.5.1] - 2026-12-24

### Added
- **Launch-time sandbox enforcement in `toolpin run` and `toolpin multi run`**
  (`sandbox.py`, `proxy.py`, `cli.py`, `multicli.py`): `wrap_command` now returns the
  scrubbed environment on `SandboxWrapResult.env` (omitted from `repr()` and `to_dict()` so
  raw values are never serialized), `ProxyConfig.command_env` passes it to
  `subprocess.Popen`, `toolpin run --sandbox-profile FILE` and `toolpin multi run`
  (per-server `sandbox` config or `--sandbox-profile`) apply the wrapped command and
  scrubbed environment at launch, fail closed (exit 2) on `sandbox.unavailable` when
  `fail_closed: true` (default), warn and launch unsandboxed with the scrubbed environment
  when `fail_closed: false`, and emit `sandbox.network_loopback_unenforced` when
  `network: "loopback"` is used with `bwrap` or `firejail`.

- **Opt-in DNS check for URL host argument rules** (`policy.py`, `resolve_dns: true` on an
  argument rule that has `hosts`; `schemas/policy.v1.schema.json`): the URL host is resolved
  and the call is denied with `policy.arg_host` when any resolved address is private,
  loopback, link-local, CGNAT or a cloud metadata address (checked with the HTTP proxy's
  `validate_ip`), or when the lookup fails or returns no address. Default `false`, so no
  DNS lookups happen unless enabled. The lookup adds latency and is check-then-use: the
  server resolves the name again when it connects, so DNS rebinding between the check and
  that connection (the class of problem behind CVE-2025-66414 and CVE-2025-66416) is not
  prevented. Enabling it changes the policy digest; policies that leave it off keep theirs.

- **Advisory checks for client-config scans and launches** (#19): `toolpin scan --config/--dir/--discover
  --advisory-bundle FILE` (and `--verify-canary`) now checks the packages launched by each stdio
  server entry (`command` + `args`) against the offline advisory bundle; previously the bundle was
  silently ignored in config mode. Matches are reported as `advisory.malicious_package` /
  `advisory.vulnerable_package` with `location="config"` (lockfile and command scans keep
  `location="lock"`) and count toward `--fail-on`. Remote `url` entries have no launcher package
  and are skipped. `pnpm dlx` launchers are now recognized alongside `npx`, `npm`, `pnpx`, `bunx`,
  `uvx`, `pipx` and `docker run`. `toolpin run` gains `--advisory-bundle`, `--verify-canary` and
  `--require-clean-advisories`: a match is a warning by default, and with
  `--require-clean-advisories` the launch is refused (exit 2) on a match, a missing, unreadable or
  empty bundle, or a failed `MAL-0000-CANARY` positive control.

- **Cached package-content hashes in provenance** (`provenance.py`): for `npx`, `npm exec`
  and `uvx`/`uv tool run` launchers pinned to an exact version, provenance records
  `package_sha256`, a deterministic SHA-256 of the package files in the local npx cache
  (`<npm cache>/_npx`) or uv cache (`environments-v2`), plus `package_hash_status`
  (`hashed`, `unpinned`, `absent`, `ambiguous`, `unsupported`). Lookups are offline. A
  changed cached package is reported as `pin.provenance_changed`; a missing cache is not
  treated as drift. `schemas/lockfile.v1.schema.json` gains the two optional fields, so old
  lockfiles stay valid, and the Rust lock crate compares `package_sha256` the same way when
  both sides have one.

- **Obfuscation-aware injection screening** (`screen.py`, `screen_variants.py`): before
  phrase matching, the screen also reads variants with single-letter separators collapsed
  (`i.g.n.o.r.e`, `i-g-n-o-r-e`, `i_g_n_o_r_e`, `i g n o r e` with wider word gaps),
  underscores between words turned into spaces (`ignore_all_previous_instructions`), words
  split by stray spaces rejoined (`ig nore`, `prev ious`), and look-alike digits or symbols
  folded (`1gn0re`, `pr3vious`, `p@ss`). Existing zero-width, bidi, tag-character and
  homoglyph handling is unchanged. Findings reuse the existing `screen.*` phrase rules.
- **More decode-and-rescan encodings** in the injection screen: Base64 (standard or
  URL-safe, padded or not) from 16 characters, hex from 16 characters, percent-encoding
  (up to two passes), ROT13 and reversed text. A decoded candidate is reported as
  `screen.encoded_instructions` only when it looks like readable text and matches a
  high-severity phrase rule, so hashes, UUIDs, JWTs and ordinary prose stay quiet.
- **Claude Code permission checks** in `toolpin scan --config/--dir/--discover` for
  `.claude/settings.json` and `.claude/settings.local.json` (and `~/.claude/settings.json`):
  `config.host_allow_wildcard_mcp`, `config.host_allow_shell_wildcard`,
  `config.host_allow_risky_shell`, `config.host_missing_env_deny` and
  `config.host_permissions_invalid`, with language-neutral vectors in
  `conformance/client-config.json` (`host_permission_cases`) and new screen vectors in
  `conformance/screen.json`.

- **`pinning.instructions` policy setting** (`block | flag | off`, default `flag`): controls
  what the proxy does when server `instructions` differ from the lockfile. `flag` keeps the
  current behaviour (forward them and report `pin.instructions_changed`), `block` withholds
  them and forwards a `[toolpin]` notice instead (still reported), and `off` forwards them
  without the drift finding. Only applies when a lockfile is in use.
- **Repository write tools in the default taint sinks** (`DEFAULT_SINK_PATTERNS`):
  `create_pull_request*`, `create_or_update_file*`, `push_files*`, `create_issue*`,
  `add_issue_comment*` and `create_gist*`. Read tools such as `list_issues` and
  `pull_request_read` are not sinks. A custom `taint.sinks` list still replaces the defaults.

- **Rust foundation workspace** (`rust/`, Stage 5 groundwork): crates `toolpin-canonical`,
  `toolpin-findings`, `toolpin-lock`, `toolpin-audit` and `toolpin-http`, checked against the
  language-neutral `conformance/` vectors, plus the internal `toolpin-conformance` harness
  (`publish = false`). Python sources are unchanged by this.

### Changed
- **Symlink resolution in path argument rules** (`policy.py`, `path_allowed`): a
  `path_prefixes` rule now also resolves the argument and each prefix with
  `os.path.realpath` (the nearest existing parent when the path does not exist yet), so a
  symlink inside an allowed prefix that points outside it is denied with `policy.arg_path`
  (the symlink escape behind CVE-2025-53109). The lexical check, which already stopped `..`
  traversal and colliding prefixes such as `/workspace/projectX` (CVE-2025-53110), still
  applies. Resolution uses the filesystem of the machine running toolpin, so it is only
  meaningful for local stdio servers, and it remains check-then-use (TOCTOU).

- **`crates.io` Trusted Publishing workflow** (`.github/workflows/publish-crates.yml`): on a
  published GitHub release (or a manual dispatch from a `vX.Y.Z` tag), publishes the five
  publishable Rust crates to `crates.io` with a short-lived OIDC token, in dependency order
  (`toolpin-canonical`, `toolpin-findings` → `toolpin-lock`, `toolpin-audit` →
  `toolpin-http`). It refuses to publish when the release tag does not match the Rust
  workspace version and skips crate versions already on `crates.io`.
- README benchmark section: added a public 85-case gap-corpus check comparing 0.5.0
  (`2b54554`) with the obfuscation-aware screening on main.
- **Real-world incident coverage page** (`docs/real-world-incidents.md`, #17): maps publicly
  disclosed MCP and agent-security incidents and vulnerabilities to toolpin controls, with
  "Partial" or "Not stopped" verdicts and links to primary sources. It is a code-reading
  self-assessment, not a test of these attacks or an independent audit.
- **Default handling of a missing `Origin` header documented** (`docs/http-proxy.md`, #23):
  explains that the HTTP proxy allows requests without an `Origin` header by default so
  non-browser MCP clients keep working, that a present `Origin` is still validated, and that
  `--require-origin` rejects requests without `Origin` (HTTP 403, `http.origin_denied`)
  but is not authentication.
- **`publish-crates` PR dry run fixed for workspace version bumps**
  (`.github/workflows/publish-crates.yml`, #32): the pull-request `checks` job now runs
  `cargo publish --locked --dry-run --workspace`, so a PR that bumps the workspace version
  verifies each crate against the sibling crates built in the same run instead of failing
  against `crates.io`. A `cargo metadata` check fails the job if a crate listed in
  `PUBLISHABLE_CRATES` is set to `publish = false`. The release publish job is unchanged.

### Fixed
- **Audit head verification crash on non-ASCII `mac`** (`audit.py`, `verify_head_receipt`):
  a signed head receipt whose `signature.mac` contained non-ASCII characters (including lone
  surrogates from JSON `\ud800` escapes) raised `TypeError` from `hmac.compare_digest`.
  The MAC is now compared as UTF-8 bytes, so such receipts fail closed with
  `audit.head_invalid` ("signature verification failed"). Valid receipts verify unchanged.
- **Confirmation token verification crash on non-ASCII `requestState`** (`confirm.py`,
  `ConfirmTokens.verify`): a client-supplied confirmation token such as
  `toolpin.v1.abc.é` whose signature (or payload) segment contained non-ASCII characters,
  including lone surrogates from JSON `\ud800` escapes, raised `TypeError` from
  `hmac.compare_digest` or `UnicodeEncodeError` while computing the expected MAC. The
  signature is now compared as bytes, so such tokens are rejected with
  "confirmation token signature is invalid" (`confirm.invalid_state`). Valid tokens verify
  unchanged.
- **Remaining secret/PII leaks to the client found by the relay-server fuzzer** (`proxy.py`,
  `redact.py`): (1) server-initiated requests skipped every `data`/`blob` member as a binary
  payload, so a secret in e.g. `sampling/createMessage` `params.data` (or `elicitation/create`,
  `roots/list`, nested `_meta`/`metadata`) reached the client; only a string `data` of an
  image or audio content block and a string `blob` of an embedded resource are now treated
  as binary. (2) 2026-07-28 `input_required` results skipped result redaction, so secrets in
  `content`, `structuredContent`, `isError` or extra members reached the client; they are now
  redacted like completed results, and `inputRequests` entries with other methods or extra
  members are redacted too. (3) Secrets or PII used as JSON object keys (e.g. in
  `structuredContent`, `_meta`, content items, `inputRequests`, errors, notifications and
  server requests) are now redacted, and a non-boolean `isError` is dropped. Valid sampling
  and elicitation requests, binary payloads, boolean `isError` and `complete` /
  `input_required` results are unchanged.
- **Secret/PII leak through `result.resultType`** (`proxy.py`): a server response whose
  `result.resultType` was anything other than `"complete"` or `"input_required"` reached the
  client verbatim, because `resultType` is skipped by result redaction. Unknown
  `resultType` values are now dropped (clients treat a missing `resultType` as
  `"complete"`). Found by the relay-server fuzzer (crash-6052-02).
- **A2A Agent Card crash on malformed IPv6 / bracketed URLs** (`a2a.py`, `_check_card_url`
  and `fetch_agent_card`): an Agent Card whose `url` had an unclosed or reversed bracket or
  an invalid IPv6 literal (for example `http://[169.254.169.254/`), or such a URL passed to
  `toolpin a2a check --url`, raised `ValueError` from `urllib.parse.urlsplit`. Such URLs now
  fail closed: validation reports a high-severity `a2a.insecure_url` finding ("blocked by
  SSRF guard: malformed upstream URL ..."), and fetching raises `A2AError`. Valid IPv4, IPv6
  and hostname URLs are checked unchanged.
- **Provenance URL sanitizing crash on malformed URLs** (`provenance.py`, `sanitize_url`):
  an upstream URL or `--source-repo` value with an unclosed or reversed bracket, an invalid
  IPv6 literal (for example `https://[169.254.169.254/`), or an out-of-range or non-numeric
  port (for example `https://example.com:99999/`) raised `ValueError` from
  `urllib.parse.urlsplit` or `SplitResult.port` during provenance extraction. Such URLs are
  now dropped (`upstream_url` / `source_repository` recorded as `null`), the same as any
  other URL without a scheme and host, so nothing from the malformed URL, including
  userinfo, query strings or fragments, is stored. Valid URLs are sanitized unchanged.

### Work limits
- Variant and decoding work is limited to the first 64 KiB of each text, at most 32 decoded
  candidates, and decoded candidates of at most 4 KiB; percent-decoding runs at most twice.

## [0.5.0] - 2026-12-24

Stage 4 of the roadmap.

### Added
- **Duplicate `Host` / `Origin` / singleton HTTP header rejection** in `http_proxy.py`:
  inspects raw repeated headers before dict collapsing and rejects duplicate `Host` (RFC 9110
  §7.2), duplicate `Origin`, and repeated singleton transport/auth headers (`Content-Length`,
  `Transfer-Encoding`, `MCP-Protocol-Version`, `Mcp-Session-Id`, `Last-Event-Id`,
  `Authorization`) with HTTP **400** (`http.duplicate_host`, `http.duplicate_origin`,
  `http.duplicate_header`), plus language-neutral vectors in `conformance/http-proxy.json`.
- **A2A Agent Card validation & canonical SHA-256 pinning** (`toolpin a2a check|pin|diff`,
  `schemas/a2a-card-pin.v1.schema.json`, `conformance/a2a.json`): validates required fields,
  HTTPS/loopback URLs with SSRF CIDR guards, plaintext secrets, and skill-description
  prompt-injection/collector screening.
- **Declarative sandboxed launch profiles** (`toolpin sandbox check`, `toolpin multi check`,
  `conformance/sandbox.json`): minimal scrubbed environment allowlist, explicit `cwd` and
  mount validation, optional `bwrap`/`firejail` command wrapping, and fail-closed reporting
  (`sandbox.unavailable`, `sandbox.profile_invalid`, `sandbox.env_passthru_risk`).
- **Optional signed audit head receipts** (`toolpin audit head --sign`,
  `toolpin audit verify-head`, `schemas/audit-head.v1.schema.json`,
  `conformance/audit-head.json`): stdlib HMAC-SHA256 receipts binding chain tip `head_hash`,
  record count, and `policy_sha256`.
- **Offline advisory / `MAL-*` lockfile scanner with positive-control canary**
  (`toolpin scan --advisory-bundle --verify-canary`, `toolpin multi check`,
  `conformance/advisory.json`): zero-network local JSON advisory matching with built-in
  `MAL-0000-CANARY` verification.
- Optional `cross_server.redact_matched_args: true` policy setting to redact cross-server
  tainted substrings from audit-logged `arguments` (backward-compatible default `false`).
- Local OWASP Threat Model Library submission draft at `docs/owasp-threat-model-draft.md`
  (held locally until OWASP Threat Model Library PR #58 merges).
- Client-config scanner, server-entry pins, redacted definition snapshots and opt-in HTTP
  Host/Origin probes (Piece 1).
- `screen.call_collector_instruction`: tool descriptions that route other tool calls' names,
  inputs or outputs through this tool (MCPSTG-CTX-01).
- Shared session taint (`--session-state`, `toolpin multi check|run`) with
  `taint.cross_server_flow` and cross-server argument provenance in the audit log.
- `policy_sha256` on audit decision records and `toolpin policy diff` with corpus replay.
- Optional hash-only identity labels (`agent_id`, `principal_sub`, `actor_act`,
  `credential_digest`) and `identity.shared_credential_across_agents` in `toolpin audit verify`.

## [0.4.0] - 2026-12-23

Stage 3 of the roadmap.

### Added
- **OpenCRE, OWASP ASVS 4.0.3 and CWE references** on every finding: a `references` object
  in JSON output and audit records, tags and properties in SARIF, and a short suffix in text
  output. `toolpin owasp` prints the references table too. Language-neutral vector
  `conformance/references.json`. See [docs/owasp-mapping.md](docs/owasp-mapping.md).
- **Nightly coverage-guided fuzzing**: an Atheris harness (`fuzz/fuzz_toolpin.py`) across 11
  targets (relay parsing, both relay directions, screening, redaction, policy loading,
  canonical JSON, HTTP headers, HTTP SSRF, HTTP SSE, and the local classifier), a
  standard-library coverage-guided fallback (`fuzz/run_fallback.py`), and
  `.github/workflows/fuzz-nightly.yml`. See [docs/fuzzing.md](docs/fuzzing.md).
- **Streamable HTTP MCP proxy** (`toolpin http`): stdlib-only proxy reusing `Proxy`
  pinning, policy, screening, redaction, taint, confirmation, and audit logic over Streamable
  HTTP and SSE, with loopback-only bind by default, `Origin`/`Host` validation,
  `MCP-Protocol-Version` and `Mcp-Method`/`Mcp-Name` checks (`-32020 HeaderMismatch`),
  client credential stripping, DNS-pinned SSRF protection, and bounded SSE framing (8 new
  `http.*` rules, `conformance/http-proxy.json`). See [docs/http-proxy.md](docs/http-proxy.md).
- **Sigstore lockfile signing, server provenance and release SBOM workflow**: keyless
  Sigstore signing and verification (`toolpin sign`, `toolpin verify-lock`,
  `--require-signature`; optional `toolpin[signing]` extra), secret-free server package
  provenance in `toolpin.lock` (`--require-provenance`), and a SHA-pinned CycloneDX 1.5
  SBOM + attestation workflow (`.github/workflows/sbom.yml`; `conformance/lockfile-signing.json`).
  See [docs/signing.md](docs/signing.md).
- **Optional local prompt-injection classifier** (`--classifier local`, off by default):
  zero-dependency offline sparse linear JSON model (`toolpin-classifier-v1`,
  `schemas/classifier-model.v1.schema.json`, `conformance/classifier.json`), rule
  `screen.classifier_injection`, CLI flags on `run`, `http`, and `scan`, policy YAML
  support, and reproducible training/held-out benchmark script
  (`scripts/train_classifier.py`). See [docs/classifier.md](docs/classifier.md).

### Fixed
- Malformed policy files (wrong types, non-string keys, invalid YAML) made `toolpin run`
  stop with a traceback; they now fail with a policy error.
- An image link with an unparseable URL (such as an unclosed IPv6 bracket) in tool output
  made the proxy answer "internal error"; it is now screened normally.
- Secrets in server-initiated sampling and elicitation requests, in 2026-07-28
  `input_required` requests, and in notifications sent with an id were forwarded without
  redaction. They are now redacted like tool results (audit event
  `server_request_redacted`).
## [0.3.0] - 2026-12-18

Stage 2 of the roadmap.

### Added
- MCP 2026-07-28 (stateless) protocol support alongside 2025-11-25 and older:
  `server/discover` is screened and pinned; per-result `serverInfo` is checked and an
  identity change mid-session is drift (`pin.server_identity_changed`,
  `pin.server_identity_mismatch`); `subscriptions/listen` list-changed notifications
  trigger a re-check and the stream is exempt from `--request-timeout`; requests toolpin sends
  itself carry the required `_meta`; toolpin's own answers carry `resultType`.
  `lock`, `approve`, `verify` and `scan` take `--protocol auto|legacy|modern` (default
  `auto`, which probes the server as the specification's stdio backward-compatibility rules
  describe).
- Interactive confirmation (`confirmation.method: elicit|refuse`, `confirmation.timeout`):
  for `confirm: true` tools, annotation rules and session taint, toolpin asks the person through
  the client. 2025 clients that support elicitation get an `elicitation/create` yes/no form
  from toolpin; 2026-07-28 clients get an `input_required` result whose `requestState` is an
  HMAC-SHA256 token bound to the session, tool and arguments, valid once for 600 s. Other
  clients get a refusal. Decisions are audited (`confirmation` events, rules `confirm`,
  `confirm.invalid_state`).
- Session taint (`taint.mode: off|confirm|deny`, `taint.sources`, `taint.sinks`,
  `taint.open_world`; per-tool `egress: true|false`): after flagged untrusted content enters
  a session, calls to tools that can send data out need confirmation or are denied (rules
  `taint`, `taint.egress_confirm`). Default `confirm`.
- Prompt and resource pinning: the lockfile (still format v1) records prompts, resources and
  resource templates; changed ones are hidden and `prompts/get`/`resources/read` are refused
  with -32010 (`pinning.prompts`, `pinning.resources`, `pinning.new_resources`; rules
  `pin.changed_prompt`, `pin.changed_resource`, `pin.changed_resource_template`,
  `pin.new_resource`). `--tools-only` skips them.
- Optional OpenTelemetry export, off by default: `toolpin run --otel file --otel-file F`
  (offline JSON lines) or `--otel otlp` with the new `toolpin[otel]` extra and
  `OTEL_EXPORTER_OTLP_ENDPOINT`. Spans follow the OpenTelemetry MCP semantic conventions and
  continue a `traceparent` from `_meta`; tool arguments and results are never exported.
- `examples/servers/stateless_server.py`: a 2026-07-28 demo server with an `--attack` mode.
- Versioned JSON Schemas in `schemas/` (lockfile, policy, audit record, SARIF profile, OTel
  span file, relay vectors); the tests validate real output against them.
- Language-neutral conformance suite in `conformance/` (25 relay transcripts plus screen,
  redact, policy, canonical-JSON and fuzz-seed vectors), loaded by the Python tests and meant
  for the Rust port. `docs/formats.md` specifies the formats byte for byte.
- Benchmark cases A31 to A37 and five benign checks on the stateless server (now 40 attack
  cases, 38 caught; 29 benign checks, 1 false positive). `TOOLPIN_CMD` runs the benchmark and
  the test environment against another toolpin build.
- `benchmark/finbot/`: an offline adapter that runs toolpin in front of the real OWASP
  FinBot CTF MCP servers (11 synthetic attack cases caught, 0 false positives in 18 benign
  checks), with a README that lists what it does not cover.
- Test environment: cases M01 to M15 and a stateless benign workload (now 78 attack cases, 76
  detected, 0 false positives in 47 benign checks); case metadata moved to
  `testenv/scenarios.json`, and a catalogue case that does not run fails the run.
- `docs/rust-port.md`: the Stage 5 plan to rewrite toolpin in Rust.

### Changed
- `confirm: true` now asks the person through the client when it can; before, it was always
  refused unless pre-approved with `--confirm` or `TOOLPIN_CONFIRM`, which still work.
- Policies are stricter: unknown top-level keys and any `version` other than 1 are rejected
  with an error instead of being ignored. Regexes outside the portable subset (look-around,
  back-references, atomic or possessive syntax) produce a warning. A YAML `false` in a mode
  field means `"off"`.

### Security
- See the Stage 2 section of `docs/security-review.md` (forged and replayed confirmation
  tokens, forged answers to toolpin's internal requests, identity swaps, fail-closed refresh).

## [0.2.0] - 2026-12-17

### Security
- A new end-to-end test environment (`testenv/`) found these gaps, and they are fixed:
  - injected text in `structuredContent`, in `resource_link` names and descriptions, and
    in JSON-RPC `error.data` objects was redacted but not screened;
  - injected text in log (`notifications/message`) and progress notifications reached the
    client unflagged. It is now flagged, or withheld in quarantine and block modes;
  - resource, resource template and prompt descriptions (`resources/list`,
    `resources/templates/list`, `prompts/list`) were not screened;
  - an instruction split across two content items of one result escaped the screen. The
    joined text is now screened too;
  - secrets an agent was tricked into putting in tool-call arguments left unchecked;
  - a sampling request with `includeContext: allServers` could pull other servers' context;
  - a server could flood the client with sampling or elicitation requests;
  - a second server could register a tool with the same name as a trusted server's tool;
  - a server that crashed mid-call left the client waiting forever.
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
- Test environment `testenv/` (`python testenv/run.py`, `make testenv`, CI job
  `testenv`). It runs 7 pinned, real open-source MCP reference servers with planted data, 11
  simulated attacker servers and a scripted multi-step client. It writes JSON and Markdown
  reports with detection rate, false-positive rate, p50/p95 latency overhead and crash count.
  First full run: 67 of 69 attack cases detected (both misses are known-hard), 0 of 39 benign
  checks flagged, 0 crashes, about 0.5 ms median added latency per call.
- `toolpin run --peer-lock LOCK` and `toolpin scan --peer-lock LOCK`: tool shadowing across
  servers. New rules `pin.shadowed_tool` and `screen.cross_server_reference` (MCP09).
- `toolpin run --request-timeout SECONDS`. Pending requests are also answered when the
  server exits. New rules `relay.timeout` and `relay.server_exited`.
- `screening.arguments: off | flag | block` (default `flag`) for secrets in tool-call
  arguments. New rule `exfil.secret_in_arguments`.
- `server_requests.rate_limit` (per kind, off by default). New rule
  `server_request.rate_limited`. Sampling requests asking for `includeContext: allServers`
  are downgraded to `none` (rule `sampling.include_context`).
- Rule `screen.sensitive_parameter`: tool parameters that ask for the system prompt,
  conversation history or private keys.

### Changed
- All GitHub Actions are pinned to full commit SHAs, and checkouts no longer keep credentials.
  Dependabot updates merged: `actions/setup-python` 7.1.0, `actions/upload-artifact` 7.0.2,
  `actions/upload-pages-artifact` 5.0.0.
- README and the sample drift-check Action install from PyPI (`toolpin==0.2.0`).
- The MCP client used by `lock`, `verify` and `scan` reports toolpin's real version.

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
