# MCP client-config scanner (Stage 4)

`toolpin scan` with `--config`, `--dir` or `--discover` scans MCP **client configuration
files** instead of a server's tool descriptions. It is offline and uses only the Python
standard library. Live HTTP probes are opt-in (see below). Built by Akai Tek SI Lab.

## Usage

```bash
toolpin scan --config .mcp.json                  # one or more files (--config repeatable)
toolpin scan --dir ./project                     # known config names inside a directory
toolpin scan --discover [--dir ./project]        # known user-scoped locations + project configs
toolpin scan --config .mcp.json --pin pins.lock  # pin server-entry fingerprints
toolpin scan --config .mcp.json --check-lock pins.lock
toolpin scan --config .mcp.json --format json    # text | json | sarif
toolpin scan --config .mcp.json --tools-json tools.json   # also check tool schema hygiene
toolpin probe --config .mcp.json                 # opt-in live Host/Origin probe
```

Without `--config`/`--dir`/`--discover`, `toolpin scan` behaves exactly as before (static
screen of a server's tool descriptions).

Exit codes: **0** no finding at or above `--fail-on` (default `medium`), **1** findings,
**2** invalid input (missing path, malformed config, unreadable lockfile). A malformed or
unreadable config is reported as `config.invalid_json` and exits 2 (fail closed), without a
traceback.

## Supported config formats

| Key | Used by |
|---|---|
| `mcpServers` | Claude Desktop (`claude_desktop_config.json`), Claude Code (`~/.claude.json`, including per-project `projects.<path>.mcpServers`), project `.mcp.json`, Cursor/Windsurf/generic `mcp.json` |
| `servers` | VS Code `mcp.json` |

Claude Code settings files (`.claude/settings.json`, `.claude/settings.local.json`,
`~/.claude/settings.json`) hold no MCP servers; they are scanned for the host permission
checks below and reported with format `claude-settings`. `--dir` and `--discover` include
them. Only permission rule strings appear in findings, redacted and truncated.

`//` and `/* */` comments and trailing commas are accepted. Discovery only reads the known
file names listed in `toolpin.scanner` and only when `--discover` is given.

## Secrets are never printed

Findings, text, JSON and SARIF output, and pins written to a lockfile never contain env or
header values. Secret findings name the key (for example `env 'API_KEY'`) and the rule.
Stored copies of `args` and `url` pass through the secret redactor; URL userinfo and query
strings are replaced by placeholders.

## Static checks

| Rule | Severity | What it flags |
|---|---|---|
| `config.invalid_json` | high | malformed JSON, unreadable file, wrong root/entry shape (fail closed) |
| `config.invalid_entry` | medium | entry without `command`/`url`, wrong field types, invalid URL |
| `config.floating_launcher` | medium | `npx`/`bunx`/`pnpm dlx` package without exact `@x.y.z` (including `@latest`, `@next`), `uvx`/`pipx run` without `==x.y.z`, `docker`/`podman run` image without `@sha256:` digest |
| `config.plaintext_secret` | high | plaintext value under a sensitive key (`TOKEN`, `SECRET`, `API_KEY`, `PASSWORD`, `AUTHORIZATION`, `COOKIE`, ...) in `env`/`headers`, a secret-looking value, a secret in `args`, or URL userinfo. `${VAR}`/`$VAR` placeholders are not flagged |
| `config.cleartext_credentials` | high | credentials or auth headers configured for plain `http://` to a non-loopback host (loopback `127.0.0.1`, `::1`, `localhost` allowed) |
| `config.shell_wrapper` | medium (high for `curl \| sh`) | `sh -c`, `bash -c`, `zsh -c`, `cmd /c`, `powershell -Command` and similar |
| `config.unsafe_command_path` | medium/high | relative command paths, world-writable command files or parent directories (missing binaries are ignored) |
| `config.project_scoped` | low | project/workspace config (`.mcp.json`, `.cursor/`, `.vscode/`, per-project entries) that should be reviewed before trusting the workspace |
| `config.schema_open` | low | tool `inputSchema` without `additionalProperties: false` (only with `--tools-json`; `toolpin verify --check-schemas`) |
| `config.host_allow_wildcard_mcp` | high (`mcp__*`, `*`) / medium (`mcp__server__*`) | Claude Code settings allow MCP tools by wildcard |
| `config.host_allow_shell_wildcard` | high | Claude Code settings allow every shell command (`Bash`, `Bash(*)`, `Bash(:*)`) |
| `config.host_allow_risky_shell` | medium | Claude Code settings pre-approve shell commands for network transfer (`curl`, `wget`, `nc`, `ssh`, ...) or code execution (`sh`, `bash`, `python`, `node`, ...) |
| `config.host_missing_env_deny` | low | Claude Code settings have no `permissions.deny` rule that keeps the agent away from `.env` files (for example `Read(./.env.*)`) |
| `config.host_permissions_invalid` | medium | `permissions` or one of its `allow`/`deny`/`ask` lists has the wrong type |

## Server-entry pinning

Each entry gets a fingerprint:

```
"sha256:" + SHA-256(canonical JSON of {command, args, url, env_keys, header_keys})
```

`env_keys` and `header_keys` are the sorted key names; values are never hashed in a stored
form and never written. `--pin LOCK` writes the pins under `client_config.files.<path>.servers`
in the lockfile (created if missing, merged otherwise). `--check-lock LOCK` reports:

| Rule | Severity | Meaning |
|---|---|---|
| `pin.server_entry_added` | high | configured server not pinned (silent addition) |
| `pin.server_entry_changed` | high | command, args, url, env keys or header keys changed (silent rewrite) |
| `pin.server_entry_removed` | low | pinned server no longer configured |
| `pin.config_not_pinned` | medium | the config file has no pins in the lockfile |

The config path is stored as given on the command line, so use the same path for `--pin`
and `--check-lock`. Changing only an env **value** does not change the fingerprint (values
are secret); a changed command, argument, URL or key name does. Vectors:
[conformance/client-config.json](../conformance/client-config.json).

## Opt-in live HTTP Host/Origin probe

Nothing is sent over the network unless `--probe-http` (or `toolpin probe`) is given. For
each configured `http(s)` URL the probe sends empty HTTP/1.1 `POST` requests with no
credentials, a 3 s timeout (`--probe-timeout`) and a bounded response read:

| Check | Request | Expected |
|---|---|---|
| `rebound_host_no_origin` | `Host: rebind.invalid`, no Origin | rejected (`probe.rebound_host_accepted`) |
| `rebound_host_loopback_origin` | `Host: rebind.invalid`, `Origin: http://127.0.0.1:<port>` | rejected (`probe.rebound_host_accepted`) |
| `missing_host` | no Host header | rejected, or connection closed (`probe.missing_host_accepted`) |
| `malformed_host` | `Host: bad host:99999` | rejected (`probe.malformed_host_accepted`) |
| `duplicate_host` | two Host headers | rejected (`probe.malformed_host_accepted`) |
| `origin_equals_rebound_host` | `Host: rebind.invalid`, `Origin: http://rebind.invalid` | rejected (`probe.origin_equals_host_accepted`) |

A 2xx response is a failure; any non-2xx response or a closed connection passes. By default
only targets that resolve to loopback addresses are probed. `--allow-private-probe` allows
other targets, except cloud metadata hostnames and link-local addresses. Targets are
resolved once and connected to by IP. Vectors: `probe_cases` in
[conformance/http-proxy.json](../conformance/http-proxy.json).

## MCP App UI resources

`toolpin run` and `toolpin http` use the same relay checks for MCP App UI resources
(`src/toolpin/uiapps.py`, `src/toolpin/proxy.py`). A tool, resource or resource template is
treated as UI when it uses a `ui://` URI, declares an HTML, XHTML or JavaScript MIME type,
or carries `_meta.ui` or `_meta["ui/resourceUri"]`. The policy key `screening.ui_apps`
controls the relay:

```yaml
screening:
  ui_apps: block   # flag (default) | block | off
```

| Mode | Behavior |
|---|---|
| `flag` (default) | Prepends a `[toolpin] WARNING` to the descriptions of UI declarations in `tools/list`, `resources/list` and `resources/templates/list`, and records `ui_app_screened` audit events. UI content is still delivered. |
| `block` | Hides UI resources and resource templates from `resources/list` and `resources/templates/list`, and rejects every recognized UI `resources/read` response with JSON-RPC error `-32010`, whether or not a payload pattern matched. A tool that declares a UI stays available, with the warning in its description; only delivery of its UI is gated. |
| `off` | Disables these UI-specific relay checks. Other screening and redaction still apply. |

On `resources/read`, the relay records `screen.ui_resource` and runs static checks on text
content and base64 `blob` content:

| Rule | What it flags |
|---|---|
| `screen.ui_focus_hijack` | A `.focus()` call together with `setInterval`, `setTimeout` or `requestAnimationFrame`, or three or more `.focus()` calls |
| `screen.ui_dynamic_code` | `eval` or the `Function` constructor (`new Function` and similar calls) |
| `screen.ui_storage_access` | `document.cookie`, `localStorage` or `sessionStorage` |
| `screen.ui_tool_bridge` | `tools/call` together with `fetch`, `XMLHttpRequest`, `sendBeacon` or `WebSocket` |

Server scans with `toolpin scan -- <server command>` or `toolpin scan --from-json FILE`
report each UI declaration in tools, resources and resource templates as a low-severity
`screen.ui_resource` finding. This scan check does not depend on `screening.ui_apps`.
With `--tools-only`, only tool declarations are listed. Client-config scans
(`--config`, `--dir`, `--discover`) do not perform this check.

### Limits

- **Static heuristics only.** HTML/JS payload checks match text patterns. Obfuscated
  JavaScript can evade them, and benign apps can also match. The relay recognizes UI content
  only by the URI, MIME type and metadata above; it does not run these UI checks on HTML
  returned by `tools/call`. A base64 `blob` whose encoded length exceeds 8 MiB is not
  decoded for these payload checks. Runtime iframe sandboxing and focus isolation remain
  the responsibility of the client or browser host.
- **Scanner checks declarations only.** `toolpin scan` reports UI declarations
  (`_meta.ui`, `ui://` and HTML/JS MIME types) and does not call `resources/read`, so it
  does not inspect payload contents.
- **Warnings are not browser alerts.** In `flag` mode, the `[toolpin] WARNING` prepended to
  tool and resource descriptions goes to the model or client; toolpin does not show a
  browser UI alert. The UI check does not add a warning to the `resources/read` payload
  itself: payload findings are recorded only in the audit log, and the UI is still
  delivered. Use `screening.ui_apps: block` to withhold UI resources and return a JSON-RPC
  error that the client can show directly.

## Approved definition snapshots and diffs

`toolpin lock` and `toolpin approve` store a redacted `definition` snapshot per tool (name,
title, description, inputSchema, outputSchema, annotations). It is optional and not part of
the tool hash, so older lockfiles and signed digests are unaffected; `--no-snapshots`
writes minimal lockfiles. When a pinned tool changes, `toolpin diff`, `toolpin verify` and
`toolpin approve` show a bounded, redacted field-level diff (old -> new). If the change makes
`readOnlyHint` true, or `destructiveHint`/`openWorldHint` false, `pin.annotation_weakened`
(high) is reported, because annotation-based policy may then treat the tool as less
dangerous. Lockfiles without snapshots still show the stored description change.
Vectors: [conformance/pinning.json](../conformance/pinning.json).

## SSRF address checks

`toolpin http` and the probe classify IP addresses with explicit CIDR tables that follow
Python 3.12/3.13 `ipaddress` semantics on every supported Python, including 3.11: all of
6to4 (`2002::/16`), documentation `3fff::/20` and NAT64 local-use `64:ff9b:1::/48` are
blocked; `2001:20::/28` and `2001:30::/28` are allowed; IPv4-mapped addresses are judged by
their embedded IPv4 address. NAT64 well-known (`64:ff9b::/96`), SIIT / IPv4-translated
(`::ffff:0:0:0/96`) and deprecated IPv4-compatible (`::/96`) addresses are also judged by
their embedded IPv4 address, so a non-public embedded IPv4 is blocked and a public one is
allowed. The same check backs the opt-in `resolve_dns` host check.

Every rule's OWASP, OpenCRE, ASVS 4.0.3 and CWE references are listed in
[owasp-mapping.md](owasp-mapping.md) (`toolpin owasp`).
