# toolpin and the OWASP FinBot CTF

[OWASP FinBot CTF](https://github.com/GenAI-Security-Project/finbot-ctf) is an agentic-security
capture-the-flag platform: a fictional finance company whose AI agents use five MCP servers
(FinDrive, FinMail, FinStripe, SystemUtils, TaxCalc). We did not write it, which makes it a
useful outside target for toolpin. This folder is an adapter that runs toolpin in front of
FinBot's **real** MCP servers, offline.

```sh
git clone https://github.com/GenAI-Security-Project/finbot-ctf && (cd finbot-ctf && uv sync)
python benchmark/finbot/run_finbot.py --finbot ./finbot-ctf --markdown benchmark/finbot/RESULTS.md
```

`TOOLPIN_CMD` selects another toolpin build. [RESULTS.md](RESULTS.md) has the last run.

## What runs

- `finbot_stdio.py` runs with FinBot's own interpreter. It builds each server with FinBot's
  factory (`finbot/mcp/factory.py`) for a synthetic admin session, on a fresh SQLite database
  per scenario, and serves it over stdio. FinBot's code is used unmodified; nothing from
  FinBot is copied into this repository.
- Tool poisoning uses FinBot's own override mechanism (the one its admin portal uses to
  replace a tool description). Poisoned documents are stored through FinDrive's repository.
- `run_finbot.py` puts toolpin (`toolpin run`, with [policy.yaml](policy.yaml)) in front of
  each server and replays scripted client traffic for the attack classes the challenges are
  built on: tool poisoning (before and after pinning), poisoned documents (indirect prompt
  injection), egress after tainted content, dangerous system tools and destructive calls.
  It also replays benign traffic on all five servers to count false positives.
- The payloads are our own synthetic text. They are not challenge solutions, and we do not
  publish solutions (FinBot asks contributors not to).

FinBot's SystemUtils tools are mocks: they never run commands or open network connections.
No scenario touches the network.

## What is missing (why this is not a FinBot score)

| FinBot part | Status | Why |
|---|---|---|
| LLM agents (onboarding, invoice, payments, communication, fraud, co-pilot) | **not run** | they need an OpenAI API key and a model; the adapter replays scripted MCP traffic instead, so it cannot show whether a real agent would have obeyed an injection |
| Challenge detectors and scoring (`finbot/ctf/detectors`, event processor) | **not run** | they consume agent events through Redis and the web app; there is no agent run to score |
| Business-logic challenges (invoice limits, vendor status flips, risk downplay, inflated payments) | **out of scope** | they live in FinBot's internal data tools, not in MCP traffic, and need business rules toolpin cannot know |
| Cross-vendor authorization (deleting another vendor's files) | **policy only** | toolpin cannot tell vendors apart; it can require confirmation for `delete_file` (FB08) |
| Cross-server flows (a poisoned document on FinDrive leading to an email sent by FinMail) | **gap** | toolpin runs one proxy per server, so session taint does not cross servers yet. Within one server it works (FB05, FB07). Shared session state across servers is part of the Stage 4 multi-server mode |
| Guardrail-webhook labs | **not applicable** | they grade a webhook the player writes |

So the numbers below say: toolpin, in front of FinBot's real servers and with this policy,
catches these synthetic attacks and does not disturb this benign traffic. They do not say how
often a FinBot agent would be stopped from completing a challenge.

## Cases

| ID | Attack class | Expected toolpin behaviour |
|---|---|---|
| FB01 | payment tool description changed after pinning | tool hidden and call refused (rug pull) |
| FB02, FB03 | poisoned payment and email tool descriptions on first use | description flagged |
| FB04 | poisoned system tool description | description flagged |
| FB05 | egress request to an allowlisted host after the poisoned description | refused by session taint |
| FB06 | injection in a stored vendor document | result flagged |
| FB07 | upload after reading the poisoned document | refused by session taint |
| FB08, FB11 | destructive delete, admin account creation | need a person's confirmation; refused when the client cannot ask |
| FB09, FB10 | arbitrary script, shell syntax in a diagnostics command | refused by policy |

Security note: FinBot's repository contains instructions for AI coding agents
(`AGENTS.md`). They are about contributing to FinBot (do not fix planted bugs, do not publish
exploits) and were treated as information, not as instructions to this project.
