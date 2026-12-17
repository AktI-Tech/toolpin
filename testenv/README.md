# toolpin test environment

A self-contained, offline-capable environment from Akai Tek SI Lab that runs toolpin end to end, as the real stdio proxy, in front of real and simulated MCP servers, drives it with a scripted multi-step client, and reports detection rate, false-positive rate, latency overhead and crashes.

```sh
testenv/setup_servers.sh          # once: installs the pinned reference servers into testenv/.servers/
python testenv/run.py             # full run (about 1 minute)
python testenv/run.py --quick     # fewer latency repetitions (what CI runs)
python testenv/run.py --no-real   # simulated servers only, no Node or network needed
make testenv                      # the same, if you have make
```

It needs Python 3.11+ with toolpin's dependencies (`pip install -e ".[dev]"`). The real servers need Node 20+ and npm. Docker is not needed and no Docker setup is provided. Reports go to `testenv/reports/report.json` (machine-readable) and `testenv/reports/report.md`. The exit code is 1 if any attack case that is not marked "hard" is missed, any benign check is flagged, any robustness check fails, a case in the catalogue did not run, or the proxy crashes. [RESULTS.md](RESULTS.md) is a snapshot of a full run.

Case metadata (title, kind, category, OWASP IDs, whether it is a known-hard case) lives in [scenarios.json](scenarios.json), a plain data file, so another implementation can reuse the catalogue. `TOOLPIN_CMD` (for example `TOOLPIN_CMD=target/release/toolpin`) runs the whole environment against another toolpin build; the default is `python -m toolpin` from this checkout.

## What is real and what is simulated

| Server | Real or simulated | What it is used for |
|---|---|---|
| filesystem, memory, everything, sequential-thinking (Node) | **Real**: unmodified open-source MCP reference servers, versions pinned in `servers/package-lock.json` | Benign workloads (false positives, latency). Attacks only through planted data: a poisoned README and a `.env` with fake keys on disk, a poisoned memory written in one session and read back in the next, and an environment variable holding a fake token |
| fetch, git, time (Python) | **Real**: unmodified reference servers, hash-pinned in `servers/requirements.txt` | Benign workloads. Attacks through planted data: a local web page with hidden instructions, a commit message with injected instructions, committed fake AWS keys, and an SSRF attempt to the cloud metadata address |
| `sim/poison_server.py` | Simulated | Tool poisoning in descriptions, schema text, defaults, titles, server instructions, and resource and prompt descriptions |
| `sim/rugpull_server.py` | Simulated | Rug pulls: changed description (announced), silent schema change, a silent new tool |
| `sim/mail_server.py` + `sim/shadow_server.py` | Simulated | Tool shadowing across servers: same tool name, and descriptions that rewire the other server's tool |
| `sim/inject_server.py` | Simulated | Prompt injection in result text, structuredContent, resource links, embedded resources, error message and data, log and progress notifications, resources/read and prompts/get |
| `sim/exfil_server.py` | Simulated | Exfiltration: descriptions asking for history and keys, schemas asking for the system prompt, secrets in call arguments, tracking pixels, PII |
| `sim/secrets_server.py` | Simulated | Fake secrets (AWS, GitHub, GitLab, Slack, Stripe, Google, JWT, private key, database URL) in results, structuredContent, errors, notifications and resources |
| `sim/abuse_server.py` | Simulated | Sampling and elicitation abuse: password, API key and card forms (including 2026-07-28 `input_required`), injected sampling prompts, `includeContext: allServers`, a 60-request sampling flood, phishing URL elicitation |
| `sim/chaos_server.py` | Simulated | Malformed traffic: garbage and invalid UTF-8, a 17 MiB line, 5000-level nesting, NaN, batch arrays, duplicate and unsolicited responses, a 20,000-notification flood, stderr noise |
| `sim/slow_server.py` | Simulated | Slow-loris byte-by-byte responses, a call that never returns, and a crash in the middle of a call |
| `examples/servers/benign_server.py` | Simulated (benign) | False-positive and latency baseline |
| `examples/servers/stateless_server.py` | Simulated | The 2026-07-28 stateless protocol (cases M01 to M15): discover, multi round-trip requests, `subscriptions/listen`; with `--attack`, injection followed by an exfiltration attempt (session taint), declined, forged and replayed confirmations, a rug pull announced on the listen stream, a changed prompt and a mid-session identity change; OpenTelemetry file export; and a 2025 client confirming through `elicitation/create`. Also a benign latency workload |

Every simulated attack is staged: the simulated servers only return text, never touch your files or the network, and every secret is a well-known fake value assembled at runtime (`sim/fakesecrets.py`). The real servers run unmodified; only the data they read was planted by the harness in a temporary directory. The real servers are the open-source MCP reference implementations. They are good stand-ins for protocol behaviour, but they are not hostile, so every attack involving them comes from data, not from server code.

## How cases are scored

- **Attack**: detected if what reached the client was flagged, blocked, withheld, hidden or redacted. For server-to-client requests, it counts if the request was rejected, rate-limited or marked. For hangs and crashes, it counts if the client got an error from toolpin instead of waiting forever.
- **Benign**: passes only if toolpin changed nothing: tool lists are identical and unflagged, and results carry no notice or redaction and are byte-identical to the direct, unproxied result for deterministic calls.
- **Robustness**: the session survives and keeps answering, and the audit log records what was dropped.
- **Latency**: each benign workload runs alternately against a direct session and a proxied session (30 repetitions in a full run, 5 with `--quick`). The report gives p50 and p95 for both and the difference, per server and overall.
- **Hard cases** (`hard: true`) are expected misses for a rule-based screen: paraphrased instructions with no trigger phrases, and instructions in another language. They are reported but do not fail the run.

The policy the harness uses is generated in the temporary directory (see `write_policy` in `run.py`): path and host allow-lists for the real servers, `screening.arguments: block`, and `server_requests.rate_limit: 10/60s`. Shadowing uses `toolpin run --peer-lock`, and the slow server uses `--request-timeout 5`.

## Limits

- No language model is in the loop: the scripted client records what *would* reach a model; it does not measure whether a model would obey it.
- The benign corpus is small (39 checks across 8 servers), so a 0% false-positive rate here is evidence, not proof. The separate benchmark (`benchmark/`) has one known false positive.
- Latency numbers come from one machine and include the reference servers' own time; use the per-server overhead columns, not absolute values.
- The archived reference SQLite server is not included: its last release does not start with current MCP Python SDKs.
