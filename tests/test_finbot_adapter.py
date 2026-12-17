"""The FinBot CTF adapter (benchmark/finbot/). The full run needs a FinBot checkout with its
virtual environment; set FINBOT_DIR to run it. The policy check always runs."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
import yaml

from toolpin.policy import Policy

HERE = Path(__file__).resolve().parent.parent / "benchmark" / "finbot"


def test_finbot_policy_loads_and_marks_sinks():
    pol = Policy.from_dict(yaml.safe_load((HERE / "policy.yaml").read_text()))
    assert not pol.warnings
    assert pol.is_sink("network_request", {}) and pol.is_sink("create_transfer", {})
    assert pol.is_sink("send_email", {}) and pol.is_sink("upload_file", {})
    assert not pol.is_sink("get_file", {}) and not pol.is_sink("calculate_tax", {})
    assert not pol.check_call("execute_script", {"script_content": "id"}).allowed


FINBOT = os.environ.get("FINBOT_DIR")


@pytest.mark.skipif(
    not FINBOT or not Path(FINBOT, ".venv", "bin", "python").exists(),
    reason="set FINBOT_DIR to a FinBot CTF checkout with .venv to run",
)
def test_finbot_adapter_end_to_end():
    sys.path.insert(0, str(HERE))
    import run_finbot

    b = run_finbot.run(Path(FINBOT), str(Path(FINBOT, ".venv", "bin", "python")))
    s = run_finbot.summary(b)
    assert s["attack_cases"] >= 11 and not s["missed_ids"], s
    assert s["false_positives"] == 0, s
