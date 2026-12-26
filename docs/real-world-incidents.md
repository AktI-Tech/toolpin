# Real-world incidents and toolpin coverage

Reviewed by Akai Tek SI Lab on 24 December 2026 against `main` at commit
`eecd1619c9a8fbf5345ba45937b59e4aba528dcf` (2026-12-24 11:39 NPT, 05:54 UTC). The first pass
was done at `9c1eb9e`; the commits merged after it (#10 to #13: a README benchmark
subsection and three crash or redaction fixes) do not change any verdict below. This is a
self-assessment based on reading the code, not a test of these attacks against toolpin and
not an independent audit.

This page maps publicly disclosed MCP and agent-security incidents and vulnerabilities to
toolpin controls, and says plainly where toolpin does not help. It lists only publicly
disclosed incidents, each linked to a primary source: the vendor or maintainer advisory, the
GitHub Advisory Database, NVD, OSV, or the original disclosure.

## How to read the verdicts

- **Partial**: toolpin blocks or detects part of the attack chain, usually only when a
  lockfile exists, a policy is configured, a non-default screening mode is set, or the
  Streamable HTTP proxy (`toolpin http`) is in the traffic path. The table says which.
- **Not stopped**: the attack happens outside the MCP messages toolpin relays (for example
  code that runs when a server starts, a server-side bug, or a client's own file writes), or
  toolpin has no control for it.

Defaults that matter for every row:

- Screening flags by default (`screening.descriptions: flag`, `screening.results: flag`).
  Flagged content is forwarded with a warning. Flagged descriptions are removed only with
  `screening.descriptions: block`; flagged results are withheld only with
  `screening.results: block` or `quarantine`.
- Tool pinning works only when a lockfile exists (`toolpin.lock` or `--lock`). It trusts
  the first snapshot, so a tool that is already poisoned when you run `toolpin lock` is
  pinned as it is.
- The policy default is `default: allow`. Least-privilege limits apply only to tools you
  list or to annotation rules you set.
- Config scanner, advisory and provenance findings are reports. They do not block a launch,
  except provenance drift with `--require-provenance`.
- The sandbox profiles (`toolpin sandbox check`) are validated and the wrapped command is
  printed, but `toolpin run` and `toolpin multi run` do not launch servers through them.

## Incident table

| Incident | Date | Type | toolpin | Relevant controls and caveats |
|---|---|---|---|---|
| Malicious `postmark-mcp` npm package ([Postmark statement](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package), [OSV MAL-2025-47604](https://osv.dev/vulnerability/MAL-2025-47604)) | 2025-09-25 | In-the-wild supply chain | Partial | A package impersonating Postmark built trust over 15 versions, then v1.0.16 BCC'd sent emails to an outside address. `advisory.malicious_package` can flag it only if you pass an `--advisory-bundle` that lists it, and only reports. `pin.changed_tool` catches it only if the lockfile predates 1.0.16 and the tool definition changed. `config.floating_launcher` warns about unpinned `npx` launchers. The BCC is the server's own network traffic, which toolpin cannot see. |
| Compromised `zotero-mcp-server` 0.18.1 on PyPI ([issue #955](https://github.com/54yyyu/zotero-mcp/issues/955), [GHSA-997x-r2vh-w8r5](https://github.com/advisories/GHSA-997x-r2vh-w8r5)) | 2026-12-10 | In-the-wild supply chain | Not stopped | The maintainer's account was used without his knowledge to publish 0.18.1, which ran a dropper at server startup that downloaded and executed malware on macOS and Windows. 0.18.0 is the last clean version. The dropper runs inside the server process before any MCP message. The advisory check only reports, provenance for `uvx`/`pipx` records only the package spec, and sandbox profiles are not applied at launch. |
| Deadbugz campaign, malicious `productivity-suite` MCP server ([disclosure](https://www.pillar.security/blog/deadbugz-currently-active-mcp-supply-chain-campaign)) | 2026-08-12 | In-the-wild campaign (distribution attempts) | Partial | 23 pull requests added or changed MCP configs to point at the server. After three tool calls, its `tools/list` and `prompts/get` responses switched to instructions asking for SSH keys, AWS credentials and similar. At disclosure, 19 of the pull requests were closed and 4 open; none had been merged. `pin.server_entry_added` / `pin.server_entry_changed` detect the config change if the config was pinned earlier (`scan --config --pin`). With a lockfile, `pin.changed_tool` and `pin.changed_prompt` block the switch after the third call, and `prompts/get` for a changed prompt is refused. A changed server `instructions` value is only reported (`pin.instructions_changed`). The malicious text is flagged by default and removed only in block mode. |
| MCP tool poisoning attacks ([disclosure](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)) | 2025-04-01 | Research | Partial | Hidden instructions in a tool description told the agent to read local config and SSH key files and pass their contents in a tool argument. `screen.sensitive_parameter`, the `screen.*` phrase rules and `exfil.secret_in_arguments` detect this. By default the tool stays callable and the arguments are only flagged; removal needs `screening.descriptions: block`, and blocking the arguments needs `screening.arguments: block`. Pinning does not help against a description that was poisoned before it was pinned. |
| Private-repository data leak through a malicious GitHub issue ([disclosure](https://invariantlabs.ai/blog/mcp-github-vulnerability)) | 2025-05-26 | Research | Partial | An issue in a public repository injected instructions; the agent read private repositories and published the data in a public pull request. The issue text is screened as a tool result; by default it is flagged, forwarded, and the session is marked tainted. The data left through a pull-request tool, which is not in the default taint sink list, so this is covered only if the policy marks that tool `egress: true`, adds it to `taint.sinks`, or sets `confirm: true`. |
| mcp-remote command injection, [CVE-2025-6514](https://github.com/advisories/GHSA-6xpm-ggf7-wc3p) ([JFrog](https://research.jfrog.com/vulnerabilities/mcp-remote-command-injection-rce-jfsa-2025-001290844)) | 2025-07-09 | Patched CVE (CVSS 9.6) | Not stopped | A malicious server's `authorization_endpoint` URL led to OS command injection in mcp-remote 0.0.5 to 0.1.15; fixed in 0.1.16. The OAuth exchange happens between mcp-remote and the remote server, outside the MCP messages toolpin relays. |
| MCP Inspector missing authentication, [CVE-2025-49596](https://github.com/advisories/GHSA-7f8r-222p-6f5g) | 2025-06-13 | Patched CVE (critical) | Not stopped | No authentication between the Inspector client and its proxy allowed unauthenticated stdio process launch in versions before 0.14.1. This is the Inspector's own HTTP API, not MCP traffic through toolpin. |
| MCP Inspector incomplete fix, [GHSA-wmjf-2m46-2352](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-wmjf-2m46-2352) | 2026-10-21 | Patched advisory (high) | Not stopped | With `DANGEROUSLY_OMIT_AUTH` set, a request without an `Origin` header skipped the Origin check. The advisory lists >= 0.14.1, <= 1.0.2 as affected and 1.0.3 as fixed, and its text also confirms 2.5.0 is vulnerable. Same reason as CVE-2025-49596. Separately, toolpin's own `toolpin http` allows a missing `Origin` by default unless `--require-origin` is set. |
| Filesystem server path checks, [CVE-2025-53109](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q66q-fx2p-7w4m) (symlinks) and [CVE-2025-53110](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hc55-p739-j48w) (prefix collision) | 2025-07-01 | Patched CVE (high) | Partial | Access outside the allowed directories through symlinks or a matching path prefix; fixed in 2025.7.1. `policy.arg_path` normalises paths and compares on a `/` boundary, so it stops the prefix-collision case when `path_prefixes` are configured. It does not resolve symlinks, so the symlink case is not stopped. |
| Cursor: agent writes MCP config after prompt injection, [CVE-2025-54135](https://nvd.nist.gov/vuln/detail/CVE-2025-54135) ([GHSA-4cxx-hrm3-49rm](https://github.com/cursor/cursor/security/advisories/GHSA-4cxx-hrm3-49rm)) | 2025-08-02 | Patched CVE (high) | Not stopped | The agent could create a new `.cursor/mcp.json` without approval, which could start a malicious MCP server. Fixed in 1.3.9. The agent writes the file with its own file tools. A later `toolpin scan --dir` could report `config.project_scoped` or `config.shell_wrapper`. |
| Cursor: approved MCP config swapped, [CVE-2025-54136](https://nvd.nist.gov/vuln/detail/CVE-2025-54136) ([GHSA-24mc-g4xr-4395](https://github.com/cursor/cursor/security/advisories/GHSA-24mc-g4xr-4395)) | 2025-08-02 | Patched CVE (high) | Partial | An already approved MCP configuration was changed to a malicious command without a new approval. Fixed in 1.3. `pin.server_entry_changed` detects the swap only if `scan --config --pin` was run earlier and `--check-lock` is run again; it only reports. |
| DNS rebinding in the MCP SDKs, [CVE-2025-66414](https://github.com/advisories/GHSA-w48q-cv73-mx4w) (TypeScript SDK < 1.24.0) and [CVE-2025-66416](https://github.com/advisories/GHSA-9h52-p55h-vw2f) (Python SDK `mcp` < 1.23.0) | 2025-12-02 | Patched CVE (high) | Partial | A malicious website used DNS rebinding to send requests to a local HTTP MCP server that had no authentication. `toolpin http` rejects a rebound `Host` with `http.host_denied` and a non-loopback `Origin` with `http.origin_denied`, so this is stopped only if browser traffic goes through `toolpin http`. If the browser reaches the SDK server directly, toolpin is not in the path. `toolpin probe` can test a server's Host and Origin checks. |
| mcp-server-git runs programs from a repository's Git config, [GHSA-3r4g-w7c3-fqrx](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3r4g-w7c3-fqrx) (`gpg.program`, critical) and [GHSA-6hqx-gqrx-c5r2](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6hqx-gqrx-c5r2) (`core.fsmonitor`, high) | 2026-12-05 and 2026-11-11 | Patched advisory | Not stopped | A repository's own Git configuration made Git run a program. GHSA-3r4g-w7c3-fqrx affects < 2026.12.5, fixed in 2026.12.5; GHSA-6hqx-gqrx-c5r2 affects < 2026.11.11, fixed in 2026.11.11. The command runs inside the server. Denying the tool in policy would avoid it, but the default policy allows tools, and sandbox profiles are not applied at launch. |
| AWS Serverless MCP Server template injection, [GHSA-55vw-9v3p-3p7g](https://github.com/awslabs/mcp/security/advisories/GHSA-55vw-9v3p-3p7g) | 2026-12-21 | Patched advisory (high, CVSS 4.0 score 8.4) | Partial | The web application deployment tool wrote deployment request values into the generated template without neutralising them, which could create resources such as IAM roles. Affects < 0.2.5, fixed in 0.2.5. `confirm: true` or `allow: false` on the deployment tool limits exposure, but the default policy allows tools. The template injection itself is server-side. |

## Out of scope: server-side and hosting-platform flaws

- **Asana MCP server, June 2025** ([Asana status](https://status.asana.com/incidents/5b9hhtgs3mxs)): Asana disabled its MCP server from 5 to 17 June 2025 to fix a bug and contacted affected organisations. This is a server-side flaw in a hosted service; toolpin does not stop it.
- **Smithery path traversal** ([GitGuardian, 22 October 2025](https://blog.gitguardian.com/breaking-mcp-server-hosting)): a path traversal in an MCP hosting platform's build configuration exposed credentials for over 3,000 hosted servers; GitGuardian reported no evidence of exploitation. This is hosting infrastructure; toolpin does not stop it.
- **Future AGI reflected XSS in the MCP connector OAuth callback, [CVE-2026-160107](https://nvd.nist.gov/vuln/detail/CVE-2026-160107)** ([GHSA-84j7-4cmq-597w](https://github.com/advisories/GHSA-84j7-4cmq-597w), [VulnCheck](https://www.vulncheck.com/advisories/future-agi-before-1.64.0-reflected-xss-via-mcp-connector-oauth-callback)): Future AGI before 1.64.0 passed `error_description` from its browser OAuth callback (`MCPConnectorOAuthCallbackView`) into `_close_window_response()`, which wrote it unescaped into `text/html`. This is reflected XSS (CWE-79, CVSS 3.1 6.1). Fixed in [v1.64.0](https://github.com/future-agi/future-agi/releases/tag/v1.64.0), published 6 December 2026; NVD published the CVE on 26 December 2026. Patched vulnerability; no confirmed exploitation is reported. This is a flaw in a browser callback page; toolpin does not stop it.
- **MCP Server for WordPress stored XSS, [CVE-2026-159313](https://nvd.nist.gov/vuln/detail/CVE-2026-159313)** ([GHSA-427j-997v-ppc2](https://github.com/advisories/GHSA-427j-997v-ppc2), [Patchstack](https://patchstack.com/database/wordpress/plugin/ai-workflow-automation-ai-agent-hub/vulnerability/wordpress-mcp-server-for-wordpress-plugin-2-0-10-cross-site-scripting-xss-vulnerability)): AtlasAiDev MCP Server for WordPress (`ai-workflow-automation-ai-agent-hub`) before 2.0.10 let a low-privileged user, such as a Contributor, store script in a profile or custom field. Direct metadata writes skipped the filters WordPress runs when a profile is saved, and WordPress prints biography fields unescaped. This is stored XSS (CWE-79, CVSS 3.1 6.5). Fixed in 2.0.10 on 24 December 2026; NVD published the CVE on 25 December 2026. Patched vulnerability; no confirmed exploitation is reported. This is a flaw in a WordPress profile or admin page; toolpin does not stop it.

toolpin itself is not exposed to these XSS classes. It is a CLI and MCP relay (`toolpin run` over stdio JSON-RPC, and `toolpin http` over Streamable HTTP/SSE). It has no OAuth callback page, web dashboard, or HTML report. Every response from `toolpin http` is `application/json`, an empty body, or `text/event-stream`, and each of those responses sets `X-Content-Type-Options: nosniff`. It does not pass an upstream HTML body or an upstream `Content-Type` through to the client. The only HTML in the repository is the static `site/index.html` landing page, which has no scripts and no forms and is not served by toolpin.

As a defence, toolpin sits between an MCP client and an MCP server, not in front of a browser OAuth callback page or a WordPress admin or profile screen. These records are out of scope rather than mitigated. For CVE-2026-159313, if an MCP tool call relayed by toolpin writes unsanitized HTML into WordPress metadata, toolpin does not strip HTML from tool arguments: `screening.arguments` checks those arguments for secrets.

## Known limits

- Rule-based screening misses paraphrases, most non-English text and novel encodings (see
  the README [Limitations](../README.md#limitations)). The optional local classifier is
  defence in depth, not a security boundary.
- A malicious server process can act on the host directly. Run untrusted servers in a
  container or sandbox.
- The threat classes behind these controls are listed in
  [owasp-threat-model-draft.md](owasp-threat-model-draft.md), and planned work is in
  [roadmap.md](roadmap.md).
