import re
from pathlib import Path

from toolpin import owasp
from toolpin.findings import Finding

SRC = Path(__file__).resolve().parent.parent / "src" / "toolpin"


def test_catalog_shape():
    for prefix in ("MCP", "ASI", "LLM"):
        ids = [k for k in owasp.CATALOG if k.startswith(prefix)]
        assert ids == [f"{prefix}{i:02d}" for i in range(1, 11)]


def test_every_mapped_id_exists():
    for ids in owasp.RULE_MAP.values():
        for i in ids:
            assert i in owasp.CATALOG


def test_every_rule_in_code_has_owasp_ids():
    rules = set()
    for py in SRC.glob("*.py"):
        rules |= set(
            re.findall(
                r'"((?:pin|policy|screen|redact|relay|elicit|server_request|http)\.[a-z_]+)"',
                py.read_text(),
            )
        )
    for name in re.findall(
        r'\(\s*"([a-z_]+)",\s*"(?:high|medium|low)"', (SRC / "screen.py").read_text()
    ):
        rules.add(f"screen.{name}")
    assert len(rules) > 15
    for r in rules:
        for loc in ("description", "result", "call", "lock"):
            if r.startswith("screen") and loc not in ("description", "result"):
                continue
            assert Finding(r, "high", "m", location=loc).owasp, (r, loc)


def test_mapping_markdown_renders():
    md = owasp.mapping_markdown()
    assert "MCP03 (Tool Poisoning)" in md
