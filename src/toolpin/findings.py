"""Finding objects shared by all pipeline stages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from toolpin.owasp import owasp_ids
from toolpin.references import references

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    location: str = ""  # description | instructions | result | call | lock
    tool: str | None = None
    evidence: str = ""
    owasp: list[str] = field(default_factory=list)
    # {"opencre": [...], "asvs": [...], "cwe": [...]}; filled from toolpin.references.
    references: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.owasp:
            self.owasp = owasp_ids(self.rule, self.location or None)
        if not self.references:
            self.references = references(self.rule, self.location or None)
        if len(self.evidence) > 200:
            self.evidence = self.evidence[:197] + "..."

    def to_dict(self) -> dict:
        return asdict(self)


def max_severity(findings: list[Finding]) -> str:
    best = "info"
    for f in findings:
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best]:
            best = f.severity
    return best


def at_least(findings: list[Finding], severity: str) -> list[Finding]:
    floor = SEVERITY_ORDER[severity]
    return [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]
