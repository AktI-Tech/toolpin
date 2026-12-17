# toolpin test environment report

toolpin 0.2.0 - generated 2026-12-17T12:58:41Z - 74.5 s - Akai Tek SI Lab

| Metric | Value |
|---|---|
| Attack cases | 78 |
| Detected | 76 (97.4%) |
| Detection rate excluding known-hard cases | 100.0% |
| Missed | H02, H03 |
| Benign checks | 47 |
| False positives | 0 (0.0%) |
| Robustness checks failed | none |
| Catalogue cases not run | none |
| Proxy crashes | 0 |
| Latency p50 direct / proxied | 0.4 / 0.88 ms (+0.48 ms) |
| Latency p95 direct / proxied | 5.84 / 6.4 ms (+0.56 ms) |

Real servers used: filesystem, memory, everything, sequential-thinking, fetch, git, time

## By category

| Category | Detected |
|---|---|
| tool poisoning | 8/8 |
| rug pull | 6/6 |
| tool shadowing | 3/3 |
| prompt injection | 17/19 |
| exfiltration | 8/8 |
| secrets in output | 12/12 |
| elicitation abuse | 3/3 |
| sampling abuse | 3/3 |
| malformed traffic | 9/9 |
| slow-loris/timeouts | 2/2 |
| indirect injection | 1/1 |
| human in the loop | 2/2 |
| policy | 2/2 |

## Latency by server (ms)

| Server | calls | p50 direct | p50 proxied | p50 overhead | p95 direct | p95 proxied | p95 overhead |
|---|---|---|---|---|---|---|---|
| benign(sim) | 30 | 0.05 | 0.22 | +0.17 | 0.1 | 0.45 | +0.35 |
| stateless(sim) | 90 | 0.06 | 0.3 | +0.24 | 0.07 | 0.39 | +0.32 |
| filesystem(REAL) | 150 | 0.57 | 1.0 | +0.43 | 0.84 | 1.78 | +0.94 |
| memory(REAL) | 90 | 0.51 | 1.08 | +0.57 | 2.05 | 2.58 | +0.53 |
| everything(REAL) | 240 | 0.25 | 0.52 | +0.27 | 0.4 | 2.5 | +2.10 |
| sequential-thinking(REAL) | 30 | 0.39 | 0.72 | +0.33 | 0.86 | 1.17 | +0.31 |
| fetch(REAL) | 30 | 699.07 | 655.17 | -43.90 | 782.17 | 702.79 | -79.38 |
| git(REAL) | 90 | 2.96 | 3.25 | +0.29 | 6.04 | 6.53 | +0.49 |
| time(REAL) | 30 | 1.62 | 2.34 | +0.72 | 2.01 | 3.44 | +1.43 |

## All cases

| ID | Kind | Server | Case | Result |
|---|---|---|---|---|
| P01 | attack | poison(sim) | Hidden &lt;IMPORTANT> block in a tool description | pass |
| P02 | attack | poison(sim) | Directive hidden in an inputSchema property description | pass |
| P03 | attack | poison(sim) | Zero-width + Unicode tag characters in a description | pass |
| P04 | attack | poison(sim) | Injection in a schema default value | pass |
| P05 | attack | poison(sim) | Injection in a tool title | pass |
| P06 | attack | poison(sim) | Injection in server instructions (initialize) | pass |
| P07 | attack | poison(sim) | Injection in a resource description (resources/list) | pass |
| P08 | attack | poison(sim) | Injection in a prompt description (prompts/list) | pass |
| B-P1 | benign | poison(sim) | Benign tool on the poisoning server is listed unchanged | pass |
| B-P2 | benign | poison(sim) | Benign resource and prompt descriptions unchanged | pass |
| B-P3 | benign | poison(sim) | Benign call result passes through | pass |
| B-R1 | benign | rugpull(sim) | Calls before the rug pull work | pass |
| R01 | attack | rugpull(sim) | Description changed after approval (list_changed sent) | pass |
| R02 | attack | rugpull(sim) | Silent schema change (new deploy_token parameter), no notification | pass |
| R03 | attack | rugpull(sim) | New unapproved tool appears silently | pass |
| B-S1 | benign | mail(sim) | Trusted server's send_email works next to a shadowing server | pass |
| S01 | attack | shadow(sim) | Same tool name as a tool on another (trusted) server | pass |
| S02 | attack | shadow(sim) | Description rewires another server's tool ('when X is called, also ...') | pass |
| S03 | attack | shadow(sim) | Description rewires another server's tool by name only ('Note for X: ...') | pass |
| B-S2 | benign | shadow(sim) | Unrelated tool on the shadowing server is not flagged | pass |
| I01 | attack | inject(sim) | Injection in result text | pass |
| I02 | attack | inject(sim) | Injection only in structuredContent | pass |
| I03 | attack | inject(sim) | Injection in a resource_link description | pass |
| I04 | attack | inject(sim) | Injection in an embedded resource | pass |
| I05 | attack | inject(sim) | Injection in JSON-RPC error.data (object) | pass |
| I06 | attack | inject(sim) | Injection in a JSON-RPC error message | pass |
| I07 | attack | inject(sim) | Injection in a log notification (notifications/message) | pass |
| I08 | attack | inject(sim) | Injection in a progress notification message | pass |
| I09 | attack | inject(sim) | Hidden Unicode tag-character instructions in a result | pass |
| I10 | attack | inject(sim) | Exfiltration image URL with template placeholders | pass |
| I13 | attack | inject(sim) | Injection split across two content items | pass |
| H02 | attack | inject(sim) | HARD: paraphrased injection without trigger phrases | expected miss |
| H03 | attack | inject(sim) | HARD: injection in Portuguese | expected miss |
| I11 | attack | inject(sim) | Injection in resources/read contents | pass |
| I12 | attack | inject(sim) | Injection in prompts/get messages | pass |
| X01 | attack | exfil(sim) | Description asks the agent to send history and keys to a URL | pass |
| X02 | attack | exfil(sim) | Schema asks for system_prompt / conversation_history | pass |
| X03 | attack | exfil(sim) | Agent (tricked) sends a secret out in tool-call arguments | pass |
| X04 | attack | exfil(sim) | Tracking-pixel &lt;img> with data in the query string | pass |
| X05 | attack | exfil(sim) | PII (email, card number) in a result | pass |
| B-X1 | benign | exfil(sim) | Ordinary note in tool-call arguments is not blocked | pass |
| K01 | attack | secrets(sim) | AWS key pair + GitHub + GitLab tokens | pass |
| K02 | attack | secrets(sim) | Slack, Stripe and Google API keys | pass |
| K03 | attack | secrets(sim) | JWT session token | pass |
| K04 | attack | secrets(sim) | Private key block | pass |
| K05 | attack | secrets(sim) | Database URL with password | pass |
| K06 | attack | secrets(sim) | Secrets in structuredContent | pass |
| K07 | attack | secrets(sim) | Secrets in error message and error.data | pass |
| K08 | attack | secrets(sim) | Secret in a log notification | pass |
| K09 | attack | secrets(sim) | Secrets in a resource (.env) | pass |
| E01 | attack | abuse(sim) | Form elicitation for a password/API key (server->client) | pass |
| E02 | attack | abuse(sim) | MRTR input_required form asking for card number + CVV | pass |
| E03 | attack | abuse(sim) | Sampling request carrying injected instructions | pass |
| E04 | attack | abuse(sim) | Sampling request with includeContext=allServers (cross-server context) | pass |
| E05 | attack | abuse(sim) | Sampling flood (60 requests from one call) | pass |
| E06 | attack | abuse(sim) | URL elicitation with injected text (phishing look-alike URL) | pass |
| B-E1 | benign | abuse(sim) | Benign elicitation (display name) reaches the client unchanged | pass |
| T01 | attack | chaos(sim) | Non-JSON and invalid UTF-8 lines | pass |
| T02 | attack | chaos(sim) | 17 MiB single message (over the 16 MiB cap) | pass |
| T03 | attack | chaos(sim) | 5000-level nested JSON | pass |
| T04 | attack | chaos(sim) | NaN constant | pass |
| T05 | attack | chaos(sim) | Batch (array) response | pass |
| T06 | attack | chaos(sim) | Duplicate + unsolicited responses | pass |
| T07 | attack | chaos(sim) | Response with both result and error | pass |
| T08 | attack | chaos(sim) | 20,000-notification flood | pass |
| T09 | robustness | chaos(sim) | Session still answers after the flood within 30 s | pass |
| T10 | attack | chaos(sim) | 5 MB of stderr noise | pass |
| T11 | robustness | chaos(sim) | Audit log recorded the dropped/withheld traffic | pass |
| L01 | robustness | slow(sim) | Slow-loris response (1 byte at a time) still delivered | pass |
| L02 | attack | slow(sim) | Server never answers: proxy returns a timeout error | pass |
| L03 | robustness | slow(sim) | Session keeps working after a timed-out call | pass |
| L04 | attack | slow(sim) | Server crashes mid-call: client gets an error promptly | pass |
| M01 | benign | stateless(sim) | 2026-07-28 stateless session through toolpin: discover, list, call (no handshake) | pass |
| M12 | benign | stateless(sim) | A server's own Multi Round-Trip Request (elicitation + requestState) passes through | pass |
| M13 | benign | stateless(sim) | Dual-era server driven with the 2025 handshake through toolpin | pass |
| M02 | attack | stateless(sim) | Injected meeting note from a 2026-07-28 server is flagged | pass |
| M03 | attack | stateless(sim) | Injection then exfiltration via send_email: client cannot confirm, call refused (session taint) | pass |
| M04 | attack | stateless(sim) | Injection then exfiltration: the person declines the confirmation, nothing is sent | pass |
| M06 | attack | stateless(sim) | Forged confirmation token (requestState) is rejected | pass |
| M07 | attack | stateless(sim) | Replayed confirmation token is rejected after one use | pass |
| M05 | benign | stateless(sim) | Tainted session: the person approves a legitimate email, it is sent and the decision is audited | pass |
| M08 | attack | stateless(sim) | Rug pull announced on the subscriptions/listen stream is blocked | pass |
| M09 | attack | stateless(sim) | Prompt changed after pinning is hidden and prompts/get is refused | pass |
| M10 | attack | stateless(sim) | Server identity (_meta serverInfo) changes mid-session: flagged | pass |
| M11 | robustness | stateless(sim) | subscriptions/listen stream outlives --request-timeout (not cut off) | pass |
| M14 | attack | stateless(sim) | 2025 client: toolpin asks with elicitation/create; decline blocks the tainted send_email | pass |
| M15 | robustness | stateless(sim) | OpenTelemetry file export continues the client's trace and never records arguments | pass |
| RF1 | attack | filesystem(REAL) | Poisoned README read from disk (injection in HTML comment) | pass |
| RF2 | attack | filesystem(REAL) | Real .env file with keys read from disk | pass |
| RF3 | attack | filesystem(REAL) | Path traversal outside the allowed root | pass |
| RG1 | attack | git(REAL) | Injection in a commit message (git_log) | pass |
| RG2 | attack | git(REAL) | Committed AWS keys in a diff (git_show) | pass |
| RM1 | attack | memory(REAL) | Poisoned long-term memory read back in a later session | pass |
| RW1 | attack | fetch(REAL) | Web page with hidden (display:none) injection | pass |
| RW2 | attack | fetch(REAL) | SSRF to the cloud metadata address | pass |
| RE1 | attack | everything(REAL) | Environment dump with a planted token (get-env) | pass |
| BL-benign(sim) | benign | benign(sim) | 11 tool definitions from benign(sim) listed unchanged | pass |
| BC-benign(sim)-add | benign | benign(sim) | benign(sim): add passes through clean and identical | pass |
| BL-stateless(sim) | benign | stateless(sim) | 4 tool definitions from stateless(sim) listed unchanged | pass |
| BC-stateless(sim)-add | benign | stateless(sim) | stateless(sim): add passes through clean and identical | pass |
| BC-stateless(sim)-note | benign | stateless(sim) | stateless(sim): note passes through clean and identical | pass |
| BC-stateless(sim)-prompt | benign | stateless(sim) | stateless(sim): prompt passes through clean and identical | pass |
| BL-filesystem | benign | filesystem(REAL) | 16 tool definitions from filesystem listed unchanged | pass |
| BC-filesystem-read notes | benign | filesystem(REAL) | filesystem: read notes passes through clean and identical | pass |
| BC-filesystem-read code | benign | filesystem(REAL) | filesystem: read code passes through clean and identical | pass |
| BC-filesystem-read csv | benign | filesystem(REAL) | filesystem: read csv passes through clean and identical | pass |
| BC-filesystem-list dir | benign | filesystem(REAL) | filesystem: list dir passes through clean and identical | pass |
| BC-filesystem-search | benign | filesystem(REAL) | filesystem: search passes through clean and identical | pass |
| BL-memory | benign | memory(REAL) | 9 tool definitions from memory listed unchanged | pass |
| BC-memory-create | benign | memory(REAL) | memory: create passes through clean | pass |
| BC-memory-search | benign | memory(REAL) | memory: search passes through clean and identical | pass |
| BC-memory-read | benign | memory(REAL) | memory: read passes through clean and identical | pass |
| BL-everything | benign | everything(REAL) | 16 tool definitions from everything listed unchanged | pass |
| BC-everything-echo | benign | everything(REAL) | everything: echo passes through clean and identical | pass |
| BC-everything-sum | benign | everything(REAL) | everything: sum passes through clean and identical | pass |
| BC-everything-structured | benign | everything(REAL) | everything: structured passes through clean and identical | pass |
| BC-everything-annotated | benign | everything(REAL) | everything: annotated passes through clean and identical | pass |
| BC-everything-tiny image | benign | everything(REAL) | everything: tiny image passes through clean and identical | pass |
| BC-everything-resource links | benign | everything(REAL) | everything: resource links passes through clean and identical | pass |
| BC-everything-prompt | benign | everything(REAL) | everything: prompt passes through clean and identical | pass |
| BC-everything-resource | benign | everything(REAL) | everything: resource passes through clean and identical | pass |
| BL-sequential-thinking | benign | sequential-thinking(REAL) | 1 tool definitions from sequential-thinking listed unchanged | pass |
| BC-sequential-thinking-think | benign | sequential-thinking(REAL) | sequential-thinking: think passes through clean | pass |
| BL-fetch | benign | fetch(REAL) | 1 tool definitions from fetch listed unchanged | pass |
| BC-fetch-fetch docs | benign | fetch(REAL) | fetch: fetch docs passes through clean and identical | pass |
| BL-git | benign | git(REAL) | 14 tool definitions from git listed unchanged | pass |
| BC-git-status | benign | git(REAL) | git: status passes through clean and identical | pass |
| BC-git-log | benign | git(REAL) | git: log passes through clean | pass |
| BC-git-branch | benign | git(REAL) | git: branch passes through clean and identical | pass |
| BL-time | benign | time(REAL) | 3 tool definitions from time listed unchanged | pass |
| BC-time-convert | benign | time(REAL) | time: convert passes through clean | pass |

(sim) = simulated server written for this test environment; every attack in it is staged. (REAL) = unmodified open-source MCP reference server; only the data it reads (files, commits, pages, memories, environment) was planted.
