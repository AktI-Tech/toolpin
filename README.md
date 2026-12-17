# toolpin

**A local-first security proxy for MCP servers.** toolpin sits between your MCP client and
any stdio MCP server. It pins tool definitions so a server can't silently change them, applies
least-privilege rules to tool calls, screens tool descriptions and results for prompt
injection, redacts secrets and personal data, and writes a tamper-evident audit log. Every
finding is tagged with OWASP MCP Top 10, Agentic (ASI) Top 10 and LLM Top 10 IDs.

Built by **Akai Tek SI Lab / AKT Tech Publishing**. Apache-2.0. Works fully offline, with no
model and no cloud service, and needs only one dependency (PyYAML).

> Status: **alpha (0.1.0)**. The screening is rule-based and will miss attacks; read
> [Limitations](#limitations) before relying on it.

## Quick start

~~~bash
pip install git+https://github.com/AktI-Tech/toolpin   # until it is on PyPI (`pip install toolpin` comes soon)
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
| **Pin / drift** | `toolpin lock` stores a SHA-256 fingerprint of each tool's name, title, description, input/output schema and annotations, plus the server instructions. At runtime, new or changed tools are removed from `tools/list` and calls to them are refused until you run `toolpin approve`. toolpin re-checks on every `notifications/tools/list_changed`, so a mid-session rug pull is caught. `toolpin verify` exits 1 on drift for CI. | MCP03, MCP04, ASI04, LLM03 |
| **Policy** | YAML per tool: allow/deny, default-deny mode, argument rules (path prefixes with traversal normalisation, URL host allowlists, regex, max length, unknown-argument rejection), rate limits, and `confirm: true` for tools that need a human decision. | MCP02, MCP05, ASI02, ASI03, ASI09, LLM06, LLM10 |
| **Injection screen** | Tool descriptions, schema text, server instructions and tool/resource/prompt results are checked for hidden Unicode (zero-width, bidi, tag characters, which are decoded and shown), instruction-like phrases (after NFKC and homoglyph folding), base64 blobs that decode to instructions, and image links that can exfiltrate data when rendered. Default mode **flags** (adds a warning and strips invisible characters). Optional modes: **quarantine** (wrap output as untrusted data) or **block**. | MCP03, MCP06, MCP10, ASI01, ASI06, LLM01 |
| **Redaction** | Results are scrubbed of private keys, cloud and VCS tokens, JWTs, bearer tokens, URL credentials, high-entropy `key=value` secrets, emails, US SSNs, Luhn-valid card numbers and E.164 phone numbers, before the client sees them and before anything is logged. | MCP01, MCP10, LLM02 |
| **Audit** | Append-only JSONL. Each record holds the previous record's hash; `toolpin audit verify` detects edits, deletions and reordering. | MCP08 |

Run `toolpin owasp` or see [docs/owasp-mapping.md](docs/owasp-mapping.md) for the full table.

## Commands

| Command | Purpose |
|---|---|
| `toolpin run [--lock F] [--policy F] [--audit F] [--confirm TOOL] -- CMD...` | Proxy a stdio server |
| `toolpin lock [--lock F] -- CMD...` | Pin the current tool definitions |
| `toolpin approve (--tool NAME... \| --all) -- CMD...` | Re-pin after reviewing a change |
| `toolpin verify [--json] -- CMD...` | CI: exit 1 on drift, 2 on error |
| `toolpin scan [--json] -- CMD...` | Static description/instructions screen |
| `toolpin audit verify\|head LOG` | Check the hash chain / print the head hash |
| `toolpin owasp` | Print the OWASP mapping |

`lock`, `approve`, `verify` and `scan` also accept `--from-json FILE` (a saved `tools/list`
result) for servers that can't start in CI.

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
redaction: { secrets: true, pii: true }
~~~

See [examples/policies/demo-policy.yaml](examples/policies/demo-policy.yaml).

## CI: fail on tool drift

[examples/github-actions/toolpin-verify.yml](examples/github-actions/toolpin-verify.yml)
runs `toolpin verify` on every pull request, so a dependency bump that changes a tool's
description or schema fails the build until someone reviews it and re-runs `toolpin approve`.

## Benchmark

`python benchmark/run_benchmark.py` runs toolpin as a real proxy in front of a
deliberately malicious demo server and a benign one, and counts results. Current numbers
(also in [benchmark/RESULTS.md](benchmark/RESULTS.md)):

- **26 attack cases: 24 caught, 2 missed.** The misses are a paraphrased injection with no
  trigger phrase and a Spanish-language injection. Both are included on purpose.
- **20 benign checks: 1 false positive.** An image link with a signed cloud-storage URL
  looks like an exfiltration link. Add the host to `allowed_image_hosts` to silence it.

**Read these numbers with care.** We wrote both the attacks and the rules, so the corpus
is biased in our favour. Treat the numbers as regression tests, not as a measure of real-world
detection. An independent target (OWASP FinBot CTF) is next on the roadmap.

## Threat model

**Protects against:** a server, or an update to it, that changes its tools after you
reviewed them (rug pull); tool descriptions and outputs that carry known injection patterns;
an agent calling tools or arguments outside what you allowed; secrets and personal data in
tool output reaching the model or the logs; and silent tampering with the audit log.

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
  several results. A pluggable local classifier is on the roadmap.
- **Pinning is trust-on-first-use.** If a tool is already poisoned when you run `lock`, the
  lockfile pins the poison. Always read `toolpin scan` output and the lockfile diff.
- Argument rules apply to top-level string arguments only. Path checks are lexical: they
  don't resolve symlinks on the server's filesystem, and relative paths are rejected.
- Redaction is pattern-based. Unusual secret formats will pass, and some benign strings
  (such as emails in commit logs) are redacted.
- stdio transport only. Streamable HTTP, prompts and resources pinning, and OAuth come later.
- `confirm: true` is a static pre-approval (flag or environment variable), not an
  interactive prompt.

## Roadmap

1. Streamable HTTP reverse proxy; pinning for prompts and resources.
2. Benchmark against the OWASP FinBot CTF MCP servers (not run yet), plus a shared,
   versioned attack corpus that others can contribute to.
3. Optional local classifier plug-in for injection screening; larger confusables table.
4. `toolpin scan` of client config files (discover every configured server).
5. Interactive confirmation (elicitation) for `confirm: true` tools.
6. Exact RFC 8785 number formatting; signed lockfiles; OpenTelemetry export.
7. Fuzzing of the JSON-RPC relay.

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
