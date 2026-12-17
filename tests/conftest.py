from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "examples" / "servers"
POLICY = ROOT / "examples" / "policies" / "demo-policy.yaml"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmark"))


def server_cmd(name: str) -> list[str]:
    return [sys.executable, str(SERVERS / name)]


@pytest.fixture
def malicious() -> list[str]:
    return server_cmd("malicious_server.py")


@pytest.fixture
def benign() -> list[str]:
    return server_cmd("benign_server.py")
