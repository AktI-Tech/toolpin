## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Why

<!-- If it relates to an OWASP MCP Top 10 / ASI / LLM Top 10 item, name it. -->

## Checklist

- [ ] Tests added or updated (`pytest`), and `ruff check . && ruff format --check .` pass
- [ ] `python benchmark/run_benchmark.py` run; new attack or benign cases added if detection changed
- [ ] New finding rules are mapped in `src/toolpin/owasp.py` and `docs/owasp-mapping.md`
- [ ] README / CHANGELOG ("Unreleased") updated for user-visible changes
- [ ] No real secrets or personal data in code, tests or fixtures
