# Akai Tek SI Lab - toolpin developer shortcuts. Every target also works without make.
PYTHON ?= python3

.PHONY: test lint bench testenv testenv-quick testenv-servers

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check src tests testenv

bench:
	$(PYTHON) benchmark/run_benchmark.py

testenv-servers:
	PYTHON=$(PYTHON) testenv/setup_servers.sh

# Full simulated test environment: real reference servers + simulated attackers.
testenv: testenv-servers
	$(PYTHON) testenv/run.py

# Same scenarios, fewer latency repetitions (what CI runs).
testenv-quick: testenv-servers
	$(PYTHON) testenv/run.py --quick
