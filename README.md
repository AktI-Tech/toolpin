# toolpin

[![ci](https://github.com/AktI-Tech/toolpin/actions/workflows/ci.yml/badge.svg)](https://github.com/AktI-Tech/toolpin/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/toolpin)](https://pypi.org/project/toolpin/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/AktI-Tech/toolpin/badge)](https://scorecard.dev/viewer/?uri=github.com/AktI-Tech/toolpin)

**A local-first security proxy for MCP servers.** toolpin sits between your MCP client and
any stdio MCP server. It pins tool definitions so a server can't silently change them, applies
least-privilege rules to tool calls, screens tool descriptions and results for prompt
injection, redacts secrets and personal data, and writes a tamper-evident audit log. Every
finding is tagged with OWASP MCP Top 10, Agentic (ASI) Top 10 and LLM Top 10 IDs.

Built by **Akai Tek SI Lab / AKT Tech Publishing**. Apache-2.0. Works fully offline, with no
model and no cloud service, and needs only one dependency (PyYAML).

> Status: **alpha**. 0.2.0 is on PyPI (see [CHANGELOG.md](CHANGELOG.md)). The screening is
> rule-based and will miss attacks; read [Limitations](#limitations) before relying on it.

## Quick start

~~~bash
pip install toolpin
# or, from a checkout: pip install .

# 1. Pin the server's current tools (commit toolpin.lock to git after reviewing it)
toolpin scan -- python my_mcp_server.py
toolpin lock -- python my_mcp_server.py

# 2. Run the server through toolpin
toolpin run --lock toolpin.lock --policy policy.yaml --audit audit.jsonl \
  -- python my_mcp_server.py
~~~

In your MCP client config, replace the server command with toolpin:

~~~json
{
  "mcpServers": {
    "files": {
      "command": "toolpin",
      "args": ["run", "--lock", "/abs/path/toolpin.lock", "--policy", "/abs/path/policy.yaml",
               "--audit", "/abs/path/audit.jsonl", "--",
               "python", "/abs/path/my_mcp_server.py"]
    }
  }
}
~~~

Try it on the bundled demo servers:

~~~bash
toolpin scan -- python examples/servers/malicious_server.py
python benchmark/run_benchmark.py
~~~

## What it does

| Stage | What happens | OWASP |
|---|---|---|
| **Pin / drift** | `toolpin lock` stores a SHA-256 fingerprint of each tool's name, title, description, input/output schema and annotations, plus the server instructions. At runtime, new or changed tools are removed from `tools/list` and calls to them are refused until you run `toolpin approve`. toolpin re-checks on every `notifications/tools/list_changed`, so a mid-session rug pull is caught. `toolpin verify` exits 1 on drift for CI. With `--peer-lock` (another server's lockfile), a tool with the same name as one of that server's tools is blocked, and a description that gives instructions about the other server's tools is flagged (tool shadowing). | MCP03, MCP04, MCP09, ASI04, LLM03 |
| **Policy** | YAML per tool: allow/deny, default-deny mode, argument rules (path prefixes with traversal normalisation, URL host allowlists, regex, max length, unknown-argument rejection), rate limits, and `confirm: true` for tools that need a human decision. Tools without an entry can be limited by their MCP **annotations** (`destructive` / `open_world`: allow, confirm or deny). Annotations are untrusted hints, so they only ever add limits, and a tool without them gets the MCP defaults (destructive, open-world). | MCP02, MCP05, ASI02, ASI03, ASI09, LLM06, LLM10 |
| **Injection screen** | Tool descriptions, schema text, server instructions, resource and prompt descriptions, and tool/resource/prompt results (including `structuredContent`, resource links, error data, and log and progress notifications) are checked for hidden Unicode (zero-width, bidi, tag characters, which are decoded and shown), instruction-like phrases (after NFKC and homoglyph folding), base64 blobs that decode to instructions, and image links that can exfiltrate data when rendered. Tool parameters that ask for the agent's system prompt, conversation history or private keys are flagged. Default mode **flags** (adds a warning and strips invisible characters). Optional modes: **quarantine** (wrap output as untrusted data) or **block**. | MCP03, MCP06, MCP10, ASI01, ASI06, LLM01 |
| **Redaction** | Results are scrubbed of private keys, cloud and VCS tokens, JWTs, bearer tokens, URL credentials, high-entropy `key=value` secrets, emails, US SSNs, Luhn-valid card numbers and E.164 phone numbers, before the client sees them and before anything is logged. Secrets in tool-call **arguments** (data on its way out) are flagged, or blocked with `screening.arguments: block`. | MCP01, MCP10, ASI02, LLM02 |
| **Server requests** | Sampling and elicitation requests from the server (as 2025-11-25 server-to-client requests or 2026-07-28 `input_required` results) are screened like tool output. Form elicitations that ask for passwords, API keys, tokens or card data, which the MCP spec forbids, are rejected by default. Sampling, elicitation and roots can each be denied by policy or rate-limited, and a sampling request for `includeContext: allServers` is downgraded to `none`. | MCP01, MCP06, ASI01, ASI03, ASI09, LLM01, LLM02 |
| **Relay hardening** | Fails closed: input that isn't valid UTF-8 JSON, nests more than 100 levels, exceeds the size limit (16 MiB), or has the wrong shape is answered or dropped by toolpin and never forwarded. `tools/call` without an id, and responses to ids nobody asked for, are dropped. JSON-RPC error messages and notification data are screened and redacted too. If the server exits mid-call, pending requests get an error instead of hanging; `--request-timeout` does the same for a server that never answers. Fuzz-tested. | MCP08, LLM10, ASI08 |
| **Audit** | Append-only JSONL. Each record holds the previous record's hash; `toolpin audit verify` detects edits, deletions and reordering. | MCP08 |

Run `toolpin owasp` or see [docs/owasp-mapping.md](docs/owasp-mapping.md) for the full table.

## Commands

| Command | Purpose |
|---|---|
| `toolpin run [--lock F] [--policy F] [--audit F] [--confirm TOOL] [--peer-lock F] [--request-timeout S] -- CMD...` | Proxy a stdio server |
| `toolpin lock [--lock F] -- CMD...` | Pin the current tool definitions |
| `toolpin approve (--tool NAME... \| --all) -- CMD...` | Re-pin after reviewing a change |
| `toolpin verify [--json] [--sarif F] -- CMD...` | CI: exit 1 on drift, 2 on error |
| `toolpin scan [--json] [--sarif F] [--peer-lock F] -- CMD...` | Static description/instructions screen |
| `toolpin audit verify\|head LOG [--expect-head HASH]` | Check the hash chain / print the head hash; `--expect-head` also catches tail truncation |
| `toolpin owasp` | Print the OWASP mapping |

`lock`, `approve`, `verify` and `scan` also accept `--from-json FILE` (a saved `tools/list`
result) for servers that can't start in CI. `--sarif FILE` writes SARIF 2.1.0 for GitHub code
scanning. `toolpin run --max-message-bytes N` changes the relay's size limit.

## Policy example

~~~yaml
version: 1
default: allow            # or "deny": only listed tools with allow: true can be called
tools:
  run_shell: { allow: false }
  read_file:
    args: { path: { path_prefixes: ["/workspace/project"] } }
  http_get:
    args: { url: { hosts: ["docs.example.com", "*.example.org"] } }
  send_email:
    confirm: true         # refused unless --confirm send_email or TOOLPIN_CONFIRM=send_email
    rate_limit: 3/60s
    args: { to: { regex: "^[^@]+@example\\.com$" } }
screening:
  descriptions: flag      # flag | block
  results: flag           # flag | quarantine | block
  strip_invisible: true
  defang_exfil_links: true
  allowed_image_hosts: ["img.shields.io"]
  server_requests: flag   # flag | block: injection in sampling/elicitation requests
  arguments: flag         # off | flag | block: secrets in tool-call arguments
redaction: { secrets: true, pii: true }
annotations:              # tools with no entry above, judged by their MCP annotations
  destructive: confirm    # allow | confirm | deny
  open_world: allow       # allow | confirm | deny
server_requests:
  sampling: allow         # allow | deny
  elicitation: allow      # allow | deny
  roots: allow            # allow | deny
  sensitive_forms: block  # block | flag: form elicitations asking for secrets
  rate_limit: 20/60s      # per kind (sampling, elicitation, roots); off when not set
~~~

See [examples/policies/demo-policy.yaml](examples/policies/demo-policy.yaml) and
[examples/policies/annotations-policy.yaml](examples/policies/annotations-policy.yaml).

## CI: fail on tool drift

[examples/github-actions/toolpin-verify.yml](examples/github-actions/toolpin-verify.yml)
runs `toolpin verify` on every pull request, so a dependency bump that changes a tool's
description or schema fails the build until someone reviews it and re-runs `toolpin approve`.

## Benchmark

`python benchmark/run_benchmark.py` runs toolpin as a real proxy in front of a
deliberately malicious demo server and a benign one, and counts results. Current numbers
(also in [benchmark/RESULTS.md](benchmark/RESULTS.md)):

- **33 attack cases: 31 caught, 2 missed.** The misses are a paraphrased injection with no
  trigger phrase and a Spanish-language injection. Both are included on purpose.
- **24 benign checks: 1 false positive.** An image link with a signed cloud-storage URL
  looks like an exfiltration link. Add the host to `allowed_image_hosts` to silence it.

**Read these numbers with care.** We wrote both the attacks and the rules, so the corpus
is biased in our favour. Treat the numbers as regression tests, not as a measure of real-world
detection. An independent target (OWASP FinBot CTF) is next on the roadmap.

## Test environment

`testenv/` is a larger, end-to-end check that also runs in CI. It runs toolpin in front of
**seven real, unmodified open-source MCP reference servers** (filesystem, memory, everything,
sequential thinking, fetch, git, time), fed with planted attacker data, and in front of
**eleven simulated servers** we wrote. Together they cover tool poisoning, rug pulls,
cross-server shadowing, prompt injection in every result channel, exfiltration, secrets in
output, sampling and elicitation abuse, malformed and flooding traffic, and slow-loris,
hanging and crashing servers. A scripted client drives multi-step sessions.

~~~sh
testenv/setup_servers.sh && python testenv/run.py      # or: make testenv
~~~

Last full run ([testenv/RESULTS.md](testenv/RESULTS.md)): **69 attack cases, 67 detected**. The
2 misses are the known-hard paraphrased and non-English cases. There were **0 false
positives in 39 benign checks**, all of them identical to the unproxied result, and **0 proxy
crashes**. Median added latency is about 0.5 ms per call overall (0.2 to 1.1 ms per server). Building it found 9 gaps, which are
fixed in 0.2.0 (see the changelog). [testenv/README.md](testenv/README.md) says exactly what is
real and what is simulated. The same caveat applies: we wrote these attacks too.

## Threat model

**Protects against:** a server, or an update to it, that changes its tools after you
reviewed them (rug pull); tool descriptions and outputs that carry known injection patterns;
an agent calling tools or arguments outside what you allowed; secrets and personal data in
tool output or error messages reaching the model or the logs; sampling and elicitation
requests that carry injected instructions or ask the user for secrets; malformed or oversized
messages meant to crash the relay or slip a call past its checks; a second server that
shadows another server's tools; servers that hang or crash mid-call; and silent tampering with
the audit log.

**Assumptions:** toolpin runs on the same machine as the client, under the user's account.
The MCP client launches toolpin and trusts its stdout. The lockfile and policy are reviewed
and kept in version control.

**Does not protect against:** a malicious server process attacking your machine directly
(toolpin is not a sandbox; run untrusted servers in a container), injection that the rules
don't recognise, harmful actions made of individually allowed calls, data the server
exfiltrates itself over its own network connections, a compromised client, or someone who
can rewrite the whole audit log file (store the `audit head` hash elsewhere to detect tail
truncation or a full rewrite).

## Limitations

- **Rule-based screening.** It catches known phrasings, hidden characters and encodings. It
  misses paraphrases, most non-English text, novel encodings, and instructions split across
  separate calls. A pluggable local classifier is on the roadmap.
- **Pinning is trust-on-first-use.** If a tool is already poisoned when you run `lock`, the
  lockfile pins the poison. Always read `toolpin scan` output and the lockfile diff.
- Argument rules apply to top-level string arguments only. Path checks are lexical: they
  don't resolve symlinks on the server's filesystem, and relative paths are rejected.
- Redaction is pattern-based. Unusual secret formats will pass, and some benign strings
  (such as emails in commit logs) are redacted.
- Fields that are opaque or binary by design pass through unchanged: the multi round-trip
  `requestState`, and base64 `data`/`blob` payloads (images, audio, binary resources).
- MCP annotations come from the server and can lie. toolpin only uses them to add limits;
  a server that marks a destructive tool `readOnlyHint: true` escapes an annotation rule, so
  list sensitive tools explicitly in the policy.
- stdio transport only. Streamable HTTP, prompts and resources pinning, and OAuth come later.
  The stateless 2026-07-28 protocol works through the existing paths (toolpin fetches the tool
  list itself before the first call) but has no dedicated `server/discover` handling yet.
- `confirm: true` is a static pre-approval (flag or environment variable), not an
  interactive prompt.

## Roadmap

See [docs/roadmap.md](docs/roadmap.md). Next: support for the stateless 2026-07-28 MCP
protocol, interactive confirmation, session taint rules for exfiltration-capable tools, an
independent benchmark on the OWASP FinBot CTF, and OpenTelemetry export. After that:
Streamable HTTP, signed lockfiles with provenance, and an optional local classifier. The
security self-review is in [docs/security-review.md](docs/security-review.md).

## Related work

- trailofbits/mcp-context-protector: a stdio wrapper with trust-on-first-use pinning and
  response guardrails. It was archived in 2026.
- IBM/mcp-context-forge and agentgateway: full gateways for MCP and agent traffic, built for
  infrastructure deployments.
- cisco-ai-defense/mcp-scanner: a static scanner for MCP servers.
- OWASP GenAI Security Project: MCP Top 10, Agentic Top 10, and the FinBot CTF.

toolpin aims to be small, offline, maintained, and mapped to OWASP, with an honest benchmark.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Licensed under the [Apache License 2.0](LICENSE).
