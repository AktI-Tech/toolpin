# Contributing to toolpin

Thanks for helping. toolpin is maintained by Akai Tek SI Lab / AKT Tech Publishing.

## Setup

~~~bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
python benchmark/run_benchmark.py
~~~

## Guidelines

- **Keep it offline and small.** No network calls at runtime and no new runtime dependencies
  without discussion.
- **Every rule needs tests,** both a case it catches and a benign case it must not flag. If you
  change detection, run the benchmark and put the before/after numbers in your PR.
- **Map new rules to OWASP** in `src/toolpin/owasp.py`, the single source of truth. Cite the
  official OWASP page if you add or change an ID.
- **Fail closed in the proxy.** If toolpin can't decide, it should deny and log, not pass the
  message through silently.
- **Small, reviewed commits.** Explain *why* in the PR description. Every change must be
  reviewed by a human maintainer, whatever tools helped write it.
- Attack samples in `examples/` must stay inert: they return text only and never touch the
  filesystem or network. Fake secrets must be well-known example values.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please don't file public issues for vulnerabilities.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By taking part you agree to
follow it.
