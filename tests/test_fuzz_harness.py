"""The coverage-guided fuzz harness runs cleanly (Stage 3 nightly fuzzing)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "fuzz"))

import fuzz_toolpin  # noqa: E402
import make_corpus  # noqa: E402


def test_every_seed_runs_through_every_target():
    seeds = make_corpus.seed_payloads()
    assert set(seeds) == set(fuzz_toolpin.TARGETS)
    n = 0
    for idx, name in enumerate(fuzz_toolpin.TARGETS):
        assert seeds[name], name
        for payload in seeds[name]:
            fuzz_toolpin.TestOneInput(bytes([idx]) + payload)
            n += 1
    assert n > 50


def test_harness_accepts_empty_and_odd_inputs():
    fuzz_toolpin.TestOneInput(b"")
    for idx in range(len(fuzz_toolpin.TARGETS)):
        for payload in (b"\xff\xfe", b"[" * 2000, b'{"a": NaN}', b"\x00"):
            fuzz_toolpin.TestOneInput(bytes([idx]) + payload)


def test_fallback_runner_smoke(tmp_path):
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "fuzz" / "run_fallback.py"),
            "--runs",
            "1500",
            "--seconds",
            "60",
            "--artifacts",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=ROOT,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "crashes 0" in proc.stdout
    assert not list(tmp_path.iterdir())
