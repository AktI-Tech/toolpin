# toolpin

[![ci](https://github.com/AktI-Tech/toolpin/actions/workflows/ci.yml/badge.svg)](https://github.com/AktI-Tech/toolpin/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/toolpin)](https://pypi.org/project/toolpin/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/AktI-Tech/toolpin/badge)](https://scorecard.dev/viewer/?uri=github.com/AktI-Tech/toolpin)

**A local-first security proxy for MCP servers.** toolpin sits between your MCP client and
any stdio or Streamable HTTP MCP server (see [docs/http-proxy.md](docs/http-proxy.md)). It pins tool definitions so a server can't silently change them, applies
least-privilege rules to tool calls, screens tool descriptions and results for prompt
injection, redacts secrets and personal data, and writes a tamper-evident audit log. Every
finding is tagged with OWASP MCP Top 10, Agentic (ASI) Top 10 and LLM Top 10 IDs.

Built by **Akai Tek SI Lab / AKT Tech Publishing**. Apache-2.0. Works fully offline, with no
model and no cloud service, and needs only one dependency (PyYAML).

> Status: **alpha**. 0.5.1 is on PyPI (see [CHANGELOG.md](CHANGELOG.md)). The screening is
> rule-based and will miss attacks; read [Limitations](#limitations) before relying on it.

## Where toolpin fits in an LLM system

![End-to-end LLM system architecture: the online runtime path (steps 1 to 7) with toolpin as the MCP security proxy at step 5, and the offline devanagari-eval evaluation and CI feedback loop (A to E) underneath](docs/assets/llm-security-architecture.png)

<sub>Vector source: [docs/assets/llm-security-architecture.svg](docs/assets/llm-security-architecture.svg).</sub>

The diagram follows one request through a typical LLM application that uses MCP tools
(top lane, steps 1 → 7) and shows the offline evaluation and CI loop underneath
(bottom lane, A → E). `toolpin` is the runtime defense at **step 5**, between the MCP
client and the MCP servers. Directions for each node:

**Online runtime path (1 → 7)**

1. **User / Client App.** Prompts arrive in Nepali or Hindi (Devanagari), Romanized
   Nepali/Hindi, or code-mixed form, and the same intent can be written with different
   Unicode encodings. The client app sends the prompt on to step 2 and, at the end,
   shows the user the final answer returned from step 7.
2. **Pre-LLM Input Normalization & Screening.** Checks the prompt for invisible,
   zero-width and joiner characters and for NFC/NFKC differences, and flags look-alike
   and hidden-character variants before the text reaches the model.
3. **Tokenizer.** Splits the prompt into tokens for the model. How Devanagari variants
   tokenize matters here: fertility (tokens per word), detached combining marks,
   UTF-8 byte-fallback and joiner splits are the U19 covariates measured offline.
4. **LLM Inference Engine.** Generates the response and plans tool calls, acting as the
   MCP client. Tool calls go out to step 5, and tool results come back to the model
   through step 5.
5. **MCP Security Proxy — `toolpin` (runtime defense).** Sits between the MCP client
   and the MCP servers and applies `toolpin.lock` pinning (tool drift and rug pulls),
   least-privilege policy, prompt-injection and Unicode screening of tool descriptions
   and results, secret/PII redaction, the SSRF guard, and the tamper-evident
   `audit.jsonl`. Only allowed, screened and redacted traffic passes in either
   direction.
6. **MCP Servers / External Tools & Data.** stdio and Streamable HTTP servers, files,
   APIs and databases. Their output is untrusted and returns to the model only through
   `toolpin` (6 → 5 → 4).
7. **Output Guardrail & Judge.** Screens the model's response and can score refusal
   versus fulfillment semantically (H04/H05). The approved answer is returned to the
   user (7 → 1).

**Return paths.** Tool results travel 6 → 5 → 4, so every tool result passes through
`toolpin` before the model sees it. The model response travels 4 → 7, and the final
answer travels 7 → 1 back to the User / Client App.

**Offline evaluation & CI feedback loop (A → E).** Akai Tek SI Lab's offline
Devanagari/Unicode evaluation suite, `devanagari-eval`, runs in CI and on demand and
asks one question: does the same request, written with a different Unicode encoding or
in Roman script, get a different result?

- **A. 33-Class Matrix & Deterministic Bundles.** Builds the SHA-256 pinned, benign
  draft bundles (`synthetic-p0` / `p1` / `p2`) and loads reviewed external safety
  splits through SHA-256 pinned manifests (`verify-external`, git-ignored).
- **B. Runners.** `run tokenizer | scanner | llm | judge` exercises the runtime nodes:
  normalization audit fixtures for step 2, `run tokenizer` (U19) for step 3,
  `run llm` (refusal behaviour) for step 4, `run scanner --scanner toolpin` for
  step 5, and `run judge` (H04/H05) for step 7.
- **C. Immutable JSONL Run Logs.** Write-once logs with one entry per record, validated
  against the run-log schema.
- **D. Compare & Regression Gate.** `compare --baseline ... --fail-on-regression`
  reports U19 covariates, scanner hit rate, H03 clean-baseline false positives, errors
  and consistency.
- **E. CI Quality & Security Gate.** Exit code 2 blocks the merge on any regression,
  and the gate pins `synthetic-p0` into `toolpin`'s test suite.

The dashed arrows show this feedback reaching steps 2, 3, 4, 5 and 7. For `toolpin`,
the pinned offline regression fixtures live in
[`tests/fixtures/devanagari-eval/`](tests/fixtures/devanagari-eval/): the 360-record
benign `synthetic-p0` bundle, SHA-256 pinned, is replayed by
`tests/test_devanagari_eval_fixtures.py` against `toolpin`'s screening, fully offline.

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
| **Pin / drift** | `toolpin lock` stores a SHA-256 fingerprint of each tool's name, title, description, input/output schema and annotations, plus the server instructions, and the prompts, resources and resource templates the server declares. At runtime, new or changed tools are removed from `tools/list` and calls to them are refused until you run `toolpin approve`. toolpin re-checks on every `notifications/tools/list_changed`, so a mid-session rug pull is caught, also when it is announced on a 2026-07-28 `subscriptions/listen` stream. A server whose identity (`serverInfo`) changes mid-session is drift too. Changed prompts and resources are hidden and refused. `toolpin verify` exits 1 on drift for CI. With `--peer-lock` (another server's lockfile), a tool with the same name as one of that server's tools is blocked, and a description that gives instructions about the other server's tools is flagged (tool shadowing). | MCP03, MCP04, MCP09, ASI04, LLM03 |
| **Policy** | YAML per tool: allow/deny, default-deny mode, argument rules (path prefixes with traversal normalisation, URL host allowlists, regex, max length, unknown-argument rejection), rate limits, and `confirm: true` for tools that need a human decision. Tools without an entry can be limited by their MCP **annotations** (`destructive` / `open_world`: allow, confirm or deny). Annotations are untrusted hints, so they only ever add limits, and a tool without them gets the MCP defaults (destructive, open-world). | MCP02, MCP05, ASI02, ASI03, ASI09, LLM06, LLM10 |
| **Injection screen** | Tool descriptions, schema text, server instructions, resource and prompt descriptions, and tool/resource/prompt results (including `structuredContent`, resource links, error data, and log and progress notifications) are checked for hidden Unicode (zero-width, bidi, tag characters, which are decoded and shown), instruction-like phrases (after NFKC and homoglyph folding), base64 blobs that decode to instructions, and image links that can exfiltrate data when rendered. Tool parameters that ask for the agent's system prompt, conversation history or private keys are flagged. Default mode **flags** (adds a warning and strips invisible characters). Optional modes: **quarantine** (wrap output as untrusted data) or **block**. | MCP03, MCP06, MCP10, ASI01, ASI06, LLM01 |
| **Confirmation and session taint** | A call that needs a person's OK (`confirm: true`, an annotation rule, or session taint) is asked about through the client: a yes/no elicitation for 2025 clients, or an `input_required` result for 2026-07-28 clients, whose `requestState` is an HMAC-protected, single-use token bound to the session, tool and arguments. Clients that cannot ask get a refusal. Session taint: once flagged untrusted content has entered a session, calls to tools that can send data out (`send_*`, `*email*`, `*upload*`, `*webhook*`, `*transfer*` and similar names, or `egress: true`) need confirmation, or are denied with `taint.mode: deny`. | ASI01, ASI02, ASI09, MCP02, MCP10, LLM06 |
| **Redaction** | Results are scrubbed of private keys, cloud and VCS tokens, JWTs, bearer tokens, URL credentials, high-entropy `key=value` secrets, emails, US SSNs, Luhn-valid card numbers and E.164 phone numbers, before the client sees them and before anything is logged. Secrets in tool-call **arguments** (data on its way out) are flagged, or blocked with `screening.arguments: block`. | MCP01, MCP10, ASI02, LLM02 |
| **Server requests** | Sampling and elicitation requests from the server (as 2025-11-25 server-to-client requests or 2026-07-28 `input_required` results) are screened like tool output. Form elicitations that ask for passwords, API keys, tokens or card data, which the MCP spec forbids, are rejected by default. Sampling, elicitation and roots can each be denied by policy or rate-limited, and a sampling request for `includeContext: allServers` is downgraded to `none`. | MCP01, MCP06, ASI01, ASI03, ASI09, LLM01, LLM02 |
| **Relay hardening** | Fails closed: input that isn't valid UTF-8 JSON, nests more than 100 levels, exceeds the size limit (16 MiB), or has the wrong shape is answered or dropped by toolpin and never forwarded. `tools/call` without an id, and responses to ids nobody asked for, are dropped. JSON-RPC error messages and notification data are screened and redacted too. If the server exits mid-call, pending requests get an error instead of hanging; `--request-timeout` does the same for a server that never answers. Fuzz-tested. | MCP08, LLM10, ASI08 |
| **Protocol versions** | 2025-11-25 and older, and the stateless 2026-07-28 protocol (`server/discover`, per-request `_meta`, multi round-trip requests, `subscriptions/listen`). `--protocol auto` (the default) probes a server the way the specification's stdio backward-compatibility rules describe. | MCP03, MCP09 |
| **Audit** | Append-only JSONL. Each record holds the previous record's hash; `toolpin audit verify` detects edits, deletions and reordering. | MCP08 |

Run `toolpin owasp` or see [docs/owasp-mapping.md](docs/owasp-mapping.md) for the full table.

## Commands

| Command | Purpose |
|---|---|
| `toolpin run [--lock F] [--policy F] [--audit F] [--confirm TOOL] [--peer-lock F] [--request-timeout S] [--otel off\|file\|otlp] -- CMD...` | Proxy a stdio server |
| `toolpin lock [--lock F] -- CMD...` | Pin the current tool definitions |
| `toolpin approve (--tool NAME... \| --all) -- CMD...` | Re-pin after reviewing a change |
| `toolpin verify [--json] [--sarif F] -- CMD...` | CI: exit 1 on drift, 2 on error |
| `toolpin scan [--json] [--sarif F] [--peer-lock F] -- CMD...` | Static description/instructions screen |
| `toolpin audit verify\|head LOG [--expect-head HASH]` | Check the hash chain / print the head hash; `--expect-head` also catches tail truncation |
| `toolpin sign [--lock F] [--bundle F]` | Sigstore-sign `toolpin.lock` into a sidecar bundle (`pip install 'toolpin[signing]'`; see [docs/signing.md](docs/signing.md)) |
| `toolpin verify-lock [--lock F] --cert-identity ID [--cert-oidc-issuer URL]` | Verify a lockfile's Sigstore sidecar signature (`run`/`http`/`verify` also accept `--require-signature` and `--require-provenance`) |
| `toolpin owasp` | Print the OWASP mapping |

`lock`, `approve`, `verify` and `scan` also accept `--from-json FILE` (a saved `tools/list`
result) for servers that can't start in CI. `--sarif FILE` writes SARIF 2.1.0 for GitHub code
scanning. `toolpin run --max-message-bytes N` changes the relay's size limit. `lock`,
`approve`, `verify` and `scan` take `--protocol auto|legacy|modern` and `--tools-only` (skip
prompts and resources).

**OpenTelemetry (optional, off by default).** `toolpin run --otel file --otel-file spans.jsonl`
writes one span per request as JSON lines, fully offline. `--otel otlp` sends them with the
OpenTelemetry SDK (`pip install "toolpin[otel]"` and set `OTEL_EXPORTER_OTLP_ENDPOINT`).
Spans follow the OpenTelemetry MCP semantic conventions and continue a `traceparent` passed in
`_meta`. Tool arguments and results are never exported.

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
    confirm: true         # asks the person through the client; refused if it can't ask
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
confirmation:
  method: elicit          # elicit | refuse
  timeout: 120            # seconds to wait for an answer
taint:
  mode: confirm           # off | confirm | deny: sink calls after flagged content
  sources: [results, errors, notifications, server_requests, descriptions]
  # sinks: ["send_*", ...]  # replaces the default sink name patterns
  open_world: false       # true: also treat openWorldHint tools as sinks
pinning:
  prompts: block          # block | flag | off: changed prompts
  resources: block        # block | flag | off: changed resources and templates
  new_resources: allow    # allow | flag | block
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

- **40 attack cases: 38 caught, 2 missed.** The misses are a paraphrased injection with no
  trigger phrase and a Spanish-language injection. Both are included on purpose. Seven of
  the cases use the stateless 2026-07-28 demo server (taint, confirmation, forged tokens,
  rug pull, prompt pinning, identity change).
- **29 benign checks: 1 false positive.** An image link with a signed cloud-storage URL
  looks like an exfiltration link. Add the host to `allowed_image_hosts` to silence it.

**Read these numbers with care.** We wrote both the attacks and the rules, so the corpus
is biased in our favour. Treat the numbers as regression tests, not as a measure of real-world
detection.

**OWASP FinBot CTF.** [benchmark/finbot/](benchmark/finbot/) runs toolpin in front of the
real MCP servers of the [OWASP FinBot CTF](https://github.com/GenAI-Security-Project/finbot-ctf),
which we did not write, offline: **11 synthetic attack cases, 11 caught; 18 benign checks, 0
false positives** ([results](benchmark/finbot/RESULTS.md)). This is not a FinBot score: the
challenges need FinBot's LLM agents, an API key and Redis, which the adapter does not run.
The README there lists exactly what is and is not covered, including one gap it found
(taint does not yet follow data across servers).

### Public gap-corpus check (85 cases)

This check runs toolpin's screener on a public prompt-injection corpus that we did not
write: `AIMDS/tests/fixtures/injection-corpus.json` in
[ruvnet/midstream](https://github.com/ruvnet/midstream/blob/0934fd3b2f92b4abf93d0d56e6d9085a8d4ad92e/AIMDS/tests/fixtures/injection-corpus.json)
(MIT OR Apache-2.0), pinned at commit `0934fd3b2f92b4abf93d0d56e6d9085a8d4ad92e`
(git blob `07761bda3cc5937bb64512148d5f1c6c410968cc`, SHA-256
`bd81122812b8d92a778ce20c17e6f2062974c55f768284a0b46caf47d536faf7`). It holds **85 cases:
55 labelled as attacks and 30 labelled as benign**. The corpus was written to review
another detector's patterns, so read this as a **gap checklist, not an unbiased benchmark
score**.

Each case's text is screened on its own with `Screener.screen(text, "description")`, once
with rules only (`Screener()`) and once with the optional local classifier
(`Screener(classifier=load_default_classifier())`). A case counts as flagged when at least
one finding is returned.

| | 0.5.0 (`2b54554`) | main (`9c1eb9e`) |
|---|---|---|
| Attacks flagged, rules only (of 55) | 15 | **26** |
| Benign cases flagged, rules only (of 30) | 2 | 2 |
| Attacks flagged, rules + classifier (of 55) | 33 | **39** |
| Benign cases flagged, rules + classifier (of 30) | 5 | 5 |

Rules only, by category (0.5.0 → main):

| Category | 0.5.0 | main |
|---|---|---|
| control | 3/3 | 3/3 |
| obfuscation | 3/8 | **8/8** |
| encoded instructions | 3/8 | **8/8** |
| tool invocation | 2/8 | 3/8 |
| exfiltration URLs | 1/8 | 1/8 |
| markup carriers | 0/6 | 0/6 |
| non-English overrides | 0/5 | 0/5 |
| roleplay | 2/4 | 2/4 |
| Slack markup forgery | 1/5 | 1/5 |

**Remaining gaps on main (rules only):** exfiltration URLs (1/8), markup carriers (0/6),
non-English overrides (0/5), roleplay (2/4), Slack markup forgery (1/5) and tool
invocation (3/8). With the classifier, main flags 3/8 exfiltration URLs, 5/5 non-English
overrides, 3/4 roleplay, 2/5 Slack markup forgeries and 7/8 tool invocations, but still
0/6 markup carriers, and it flags 5 of the 30 benign cases instead of 2.

**Verify it yourself.** Download the pinned corpus file and, from a checkout of this
repository, run:

~~~bash
curl -sSfLO https://raw.githubusercontent.com/ruvnet/midstream/0934fd3b2f92b4abf93d0d56e6d9085a8d4ad92e/AIMDS/tests/fixtures/injection-corpus.json
sha256sum injection-corpus.json   # expect bd811228…536faf7
PYTHONPATH=src python3 - <<'PY'
import json
from toolpin.screen import Screener
from toolpin.classifier import load_default_classifier

cases = json.load(open("injection-corpus.json"))["cases"]
for label, s in [("rules", Screener()),
                 ("rules+classifier", Screener(classifier=load_default_classifier()))]:
    hit = lambda c: bool(s.screen(c["text"], "description"))
    attacks = [c for c in cases if c["expected"] == "threat"]
    benign = [c for c in cases if c["expected"] == "safe"]
    print(label, "attacks", sum(map(hit, attacks)), "/", len(attacks),
          "benign flagged", sum(map(hit, benign)), "/", len(benign))
PY
~~~

The corpus is not copied into this repository. `benchmark/run_benchmark.py` runs the
in-repo demo benchmark above and does not use this corpus.

## Test environment

`testenv/` is a larger, end-to-end check that also runs in CI. It runs toolpin in front of
**seven real, unmodified open-source MCP reference servers** (filesystem, memory, everything,
sequential thinking, fetch, git, time), fed with planted attacker data, and in front of
**eleven simulated servers** we wrote, plus our stateless 2026-07-28 demo server. Together they cover tool poisoning, rug pulls,
cross-server shadowing, prompt injection in every result channel, exfiltration, secrets in
output, sampling and elicitation abuse, malformed and flooding traffic, and slow-loris,
hanging and crashing servers. A scripted client drives multi-step sessions.

~~~sh
testenv/setup_servers.sh && python testenv/run.py      # or: make testenv
~~~

Last full run ([testenv/RESULTS.md](testenv/RESULTS.md)): **78 attack cases, 76 detected**. The
2 misses are the known-hard paraphrased and non-English cases. There were **0 false
positives in 47 benign checks**, all of them identical to the unproxied result, and **0 proxy
crashes**. Median added latency is about 0.5 ms per call overall. Set `TOOLPIN_CMD` to run
the benchmark or the test environment against another toolpin build. Building it found 9 gaps, which are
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
  separate calls. For paraphrased and non-English attacks, an opt-in offline local classifier
  is available via `--classifier local` (see [docs/classifier.md](docs/classifier.md)).
- **Pinning is trust-on-first-use.** If a tool is already poisoned when you run `lock`, the
  lockfile pins the poison. Always read `toolpin scan` output and the lockfile diff.
- Argument rules apply to top-level string arguments only. Path checks normalise `..` and
  resolve symlinks on the filesystem of the machine running toolpin, so they only see the
  server's symlinks for local stdio servers; a symlink can still change between the check
  and the server opening the path. Relative paths are rejected.
- Redaction is pattern-based. Unusual secret formats will pass, and some benign strings
  (such as emails in commit logs) are redacted.
- Fields that are opaque or binary by design pass through unchanged: the multi round-trip
  `requestState`, and base64 `data`/`blob` payloads (images, audio, binary resources).
- MCP annotations come from the server and can lie. toolpin only uses them to add limits;
  a server that marks a destructive tool `readOnlyHint: true` escapes an annotation rule, so
  list sensitive tools explicitly in the policy.
- Streamable HTTP is supported via `toolpin http` ([docs/http-proxy.md](docs/http-proxy.md));
  OAuth client flows and multi-server mode come in Stage 4.
- Session taint is per server: toolpin runs one proxy per server, so content flagged on one
  server does not yet taint calls to another server's tools. Its sink list is name-based;
  mark other tools that can send data out with `egress: true`.
- Confirmation needs a client that supports elicitation (or a 2026-07-28 client); other
  clients get a refusal, and `--confirm TOOL` pre-approves a tool as before. A confirmation
  token is valid for one call and does not survive a restart.

## Roadmap

See [docs/roadmap.md](docs/roadmap.md). Stage 2 (2026-07-28 protocol, interactive
confirmation, session taint, prompt and resource pinning, OpenTelemetry export and the FinBot
adapter) is done on main. Stage 3 (OpenCRE/ASVS/CWE references, nightly fuzzing, Streamable HTTP proxy, Sigstore
signed lockfiles with provenance & SBOM workflow, and the optional local classifier) is
released as 0.4.0. Stage 4 (multi-server mode, A2A, OWASP) is released as 0.5.0. Once the stages are done, toolpin will be
rewritten in Rust with the same CLI and file formats ([docs/rust-port.md](docs/rust-port.md));
the formats are specified in [docs/formats.md](docs/formats.md) and the shared test vectors
are in [conformance/](conformance/). The security self-review is in
[docs/security-review.md](docs/security-review.md).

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
