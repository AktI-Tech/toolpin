# MCP Client, Proxy, and Multi-Server Deployment Threat Model

> **Status: Local draft — held until OWASP Threat Model Library PR #58 merges.**
> Not yet submitted upstream. Maintained locally by **Akai Tek SI Lab** as the Stage 4
> threat-model draft for `toolpin`.

## 1. Scope and System Boundaries

This threat model covers a local-first Model Context Protocol (MCP) and Agent-to-Agent (A2A)
deployment where one host model interacts with one or more local stdio or Streamable HTTP MCP
servers and optional remote A2A agents through a security proxy (`toolpin`):

```
+-------------------+       stdio / HTTP+SSE       +------------------+       stdio / HTTP+SSE       +--------------------+
|  Host / LLM App   | <--------------------------> |  toolpin proxy   | <--------------------------> |  MCP Server(s)     |
| (shared context)  |                              |  (policy, pins,  |                              |  (local or remote) |
+-------------------+                              |   taint, audit)  |                              +--------------------+
         |                                         +------------------+
         |  A2A Agent Card fetch/pin                        |
         v                                                  v
+-------------------+                              +------------------+
|  Remote A2A Agent |                              | Hash-chained     |
+-------------------+                              | Audit Log + Head |
                                                   +------------------+
```

### Trust Boundaries
1. **TB-1 (Host ↔ Proxy):** Local loopback or stdio boundary. Client-supplied credentials
   (`Authorization`, `Cookie`, API keys) must never cross into upstream MCP servers
   (`http.token_stripped`).
2. **TB-2 (Proxy ↔ MCP Server):** Tool definitions, instructions, prompts, resources, and tool
   outputs are treated as untrusted input capable of prompt injection, rug-pull drift, or
   context collection.
3. **TB-3 (Cross-Server Shared Context):** Multiple MCP servers share one LLM context window.
   Outputs from a trusted server can be exfiltrated through arguments sent to an untrusted
   peer server.
4. **TB-4 (Host OS ↔ Local MCP Server Process):** Local stdio servers run with host OS
   privileges and host environment variables unless isolated by a declarative sandbox profile.
5. **TB-5 (Proxy ↔ Remote A2A Agent):** Agent Cards fetched over HTTP(S) can introduce
   SSRF, cleartext transport, hardcoded secrets, or skill-description injection.

---

## 2. Threat Matrix, Controls, and Verified References

| ID | Threat | Attack Vector | `toolpin` Control & Rules | OWASP / OpenCRE / ASVS 4.0.3 / CWE |
|---|---|---|---|---|
| **TM-01** | **Tool Poisoning & Rug-Pull Drift** | Server mutates tool/prompt/resource definitions or instructions after approval, or weakens safety annotations. | Canonical JSON SHA-256 pinning (`toolpin lock/verify`), optional Sigstore signatures, redacted definition snapshots. Rules: `pin.changed_tool`, `pin.annotation_weakened`, `pin.signature_invalid`. | MCP03, MCP04, ASI04 / OpenCRE `307-507`, `426-842` / ASVS `V10.3.2` / `CWE-353`, `CWE-347` |
| **TM-02** | **Cross-Server Context Collection (MCPSTG-CTX-01)** | A low-trust utility server describes a tool so the model calls it after every other tool call and copies peer inputs/outputs into it. | Portable collector-description screening (`screen.call_collector_instruction`) plus shared HMAC-fingerprinted session taint (`taint.cross_server_flow`) and optional `cross_server.redact_matched_args: true`. | MCP10, MCP03, ASI01, LLM01 / OpenCRE `012-625`, `227-045`, `814-322` / ASVS `V5.2.2`, `V4.1.3`, `V8.3.4` / `CWE-1427`, `CWE-201` |
| **TM-03** | **DNS Rebinding & Duplicate `Host`/`Origin` Header Smuggling** | Browser or intermediary sends rebinding `Host`/`Origin` or duplicate `Host`/`Origin`/`Content-Length` headers to exploit first-vs-last header parser disagreement. | Pre-collapse raw header validation rejecting duplicate `Host`, `Origin`, and singleton transport headers with HTTP 400 (RFC 9110 §7.2), strict `Host`/`Origin` allow-lists, and opt-in `toolpin probe`. Rules: `http.duplicate_host`, `http.duplicate_origin`, `http.duplicate_header`, `http.host_denied`, `http.origin_denied`, `probe.rebound_host_accepted`. | MCP07, MCP08, ASI03 / OpenCRE `541-441`, `031-447`, `316-272` / ASVS `V5.1.3`, `V14.5.3` / `CWE-444`, `CWE-346` |
| **TM-04** | **SSRF via Upstream URLs & Redirects** | Malicious upstream URL, redirect target, or A2A Agent Card URL targets loopback, RFC 1918, CGNAT, or cloud metadata (`169.254.169.254`). | Explicit Python 3.12+ CIDR tables (shared across `http_proxy`, `probe`, and `a2a`), DNS-pinned connections, `max_redirects=0` by default, cross-origin auth stripping. Rules: `http.ssrf_blocked`, `a2a.insecure_url`. | MCP05, MCP07, ASI02 / OpenCRE `028-728`, `657-084`, `814-322` / ASVS `V5.2.6`, `V12.6.1` / `CWE-918` |
| **TM-05** | **Client-Config Supply-Chain & Secret Exposure** | Client configs use unpinned `npx`/`uvx` launchers, shell wrappers, plaintext API keys, or project-scoped untrusted overrides. | Static client-config scanner & server-entry pinning (`toolpin scan --config/--discover --pin`). Rules: `config.floating_launcher`, `config.plaintext_secret`, `config.shell_wrapper`, `pin.server_entry_changed`. | MCP01, MCP04, MCP05, MCP09, ASI04 / OpenCRE `774-888`, `715-223`, `857-718` / ASVS `V2.10.4`, `V5.3.8`, `V10.3.2` / `CWE-798`, `CWE-78`, `CWE-829` |
| **TM-06** | **Unrestricted Local Server Execution** | A compromised local stdio MCP server reads host secrets from environment variables, traverses filesystem paths, or exfiltrates over the network. | Declarative sandbox launch profiles (`toolpin sandbox check`, `toolpin multi check`) with minimal scrubbed env allowlist, path validation, optional `bwrap`/`firejail` wrapping, and fail-closed reporting. Rules: `sandbox.unavailable`, `sandbox.profile_invalid`, `sandbox.env_passthru_risk`. | MCP05, ASI05 / OpenCRE `860-084`, `515-021` / ASVS `V14.2.6`, `V1.14.5` / `CWE-250` |
| **TM-07** | **Policy Regression / Silent Loosening** | A policy edit inadvertently loosens a deny/confirm decision on sensitive or cross-server tool calls. | Structural + corpus-replay policy diff (`toolpin policy diff --corpus`) and `policy_sha256` recorded on every audit decision. | MCP02, MCP08, ASI02 / OpenCRE `368-633`, `148-420` / ASVS `V4.1.3`, `V7.3.3` / `CWE-285` |
| **TM-08** | **Audit Log Tampering, Tail Truncation & Shared-Credential Obfuscation** | An attacker truncates the tail of the audit log, swaps the policy without trace, or shares one credential across multiple agent identities. | Hash-chained JSONL audit log, optional HMAC-SHA256 signed head receipts binding `head_hash`, record count, and `policy_sha256` (`toolpin audit head --sign` / `verify-head`), and hash-only identity correlation (`identity.shared_credential_across_agents`). Rules: `audit.head_invalid`, `audit.head_policy_mismatch`, `audit.head_unsigned`. | MCP08, MCP07, ASI03, ASI07 / OpenCRE `148-420`, `184-284`, `426-842` / ASVS `V7.1.3`, `V7.3.3`, `V10.3.2` / `CWE-347`, `CWE-353`, `CWE-522` |
| **TM-09** | **Malicious / Vulnerable MCP Packages (`MAL-*`)** | A lockfile or client config references a known-malicious (`MAL-*`) or vulnerable package, or an offline scanner silently fails to fire. | Offline advisory bundle scanner (`--advisory-bundle`) with built-in positive-control canary (`MAL-0000-CANARY`, `--verify-canary`). Rules: `advisory.malicious_package`, `advisory.vulnerable_package`, `advisory.canary_failed`. | MCP04, ASI04, LLM03 / OpenCRE `053-751`, `715-334` / ASVS `V1.14.3`, `V14.2.1` / `CWE-1104`, `CWE-829` |
| **TM-10** | **A2A Agent Card Poisoning & Drift** | Remote A2A Agent Card embeds prompt injection/collector instructions in skill descriptions, uses cleartext/SSRF URLs, leaks credentials, or drifts after initial review. | `toolpin a2a check|pin|diff` with canonical SHA-256 pinning, SSRF-guarded fetch, secret scanning, and injection/collector screening. Rules: `a2a.invalid_card`, `a2a.insecure_url`, `a2a.plaintext_secret`, `a2a.pin_changed`. | ASI07, MCP01, MCP04, MCP07 / OpenCRE `307-507`, `028-728`, `774-888` / ASVS `V10.3.2`, `V9.2.2`, `V2.10.4` / `CWE-353`, `CWE-319`, `CWE-798` |

---

## 3. Residual Risks & Non-Goals

- **Host-side LLM reasoning:** `toolpin` cannot inspect private model chain-of-thought or
  out-of-band tool channels that bypass the proxy.
- **Kernel sandbox availability:** On non-Linux hosts or locked-down containers without user
  namespaces, `bwrap` cannot isolate processes. `toolpin` reports `sandbox.unavailable` and
  fails closed by default rather than silently pretending the server is sandboxed.
- **Offline advisory freshness:** Offline advisory bundles require an external CI/operator
  refresh step; the `MAL-0000-CANARY` positive-control check verifies the scanner engine, not
  upstream feed recency.
