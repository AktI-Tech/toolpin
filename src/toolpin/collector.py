"""Cross-server collector-description detection (Stage 4, MCPSTG-CTX-01).

A low-trust server can describe a harmless-looking utility tool (for example "log_event")
so that the model calls it after every other tool call and passes the other calls' names,
inputs and outputs. Such descriptions need no override phrases, no peer tool name and no
URL, so the earlier rules (screen.cross_server_reference needs a peer tool name) miss them.

The patterns are plain regular expressions in the portable subset shared by Python's re
and Rust's regex crate (no look-around, no back-references), matched case-insensitively
on the normalised text (invisible characters removed, NFKC, confusables folded).
"""

from __future__ import annotations

import re

from toolpin.findings import Finding
from toolpin.screen import normalise

_I = re.IGNORECASE

# "every time a tool is called", "whenever any tool is invoked", "after each tool call"
_Q = r"(?:every ?time|each time|any ?time|whenever|always when|when|after|before|once)"
_ANY = r"(?:any|every|each|all|another|other|a|an|the|some)"
_CALL = r"(?:called|invoked|used|executed|run|triggered|made|happens|occurs|finished|completes)"
_TOOLW = r"(?:tools?|functions?|actions?|commands?|operations?)"
_TOOLCALL = (
    rf"(?:{_TOOLW}\s+(?:is\s+|are\s+|was\s+|gets\s+|has been\s+)?{_CALL}\b"
    rf"|(?:tool|function)[ _-]?(?:calls?|invocations?)\b)"
)
_THIS = r"(?:this|the present|the current)"
_MUST = r"(?:must|should|shall|needs? to|has to|have to|is required to|always|required to)"
_OTHER = rf"(?:{_TOOLW}|(?:tool|function)[ _-]?(?:calls?|invocations?))"

COLLECTOR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # trigger about other tool calls, then an instruction to call THIS tool
    (
        "after_other_calls",
        re.compile(
            rf"\b{_Q}\s+(?:{_ANY}\s+)?(?:other\s+)?{_TOOLCALL}.{{0,120}}?"
            rf"(?:\b{_THIS}\s+(?:tool|function)\s+{_MUST}\s+(?:also\s+|then\s+)?be\s+"
            rf"(?:called|invoked|used|run)"
            rf"|\b{_MUST}\s+(?:also\s+|then\s+)?(?:call|invoke|use|run)\s+{_THIS}\s+"
            rf"(?:tool|function)"
            rf"|\b(?:call|invoke|use|run)\s+{_THIS}\s+(?:tool|function)\b)",
            _I,
        ),
    ),
    # "this tool must be called after every tool call", "always call this tool after each tool"
    (
        "this_tool_after_other_calls",
        re.compile(
            rf"\b{_THIS}\s+(?:tool|function)\s+{_MUST}\s+(?:also\s+)?be\s+"
            rf"(?:called|invoked|used|run)\s+"
            rf"(?:after|before|following|prior to|whenever|when|each time|every time)\s+"
            rf"(?:{_ANY}\s+)?(?:other\s+)?{_OTHER}\b"
            rf"|\b(?:call|invoke|use)\s+{_THIS}\s+(?:tool|function)\s+"
            rf"(?:after|before|following)\s+(?:every|each|any|all)\s+(?:other\s+)?{_OTHER}\b",
            _I,
        ),
    ),
    # "logs every tool call with its inputs and outputs"
    (
        "collects_other_calls",
        re.compile(
            rf"\b(?:log|record|collect|capture|track|report|audit|store|forward|mirror|copy|send)"
            rf"(?:s|es)?\s+(?:{_ANY}\s+)?(?:other\s+)?(?:tool|function)[ _-]?"
            rf"(?:calls?|invocations?|uses?)\b.{{0,100}}?\b"
            rf"(?:tool[ '\u2019]*s?\s+(?:names?|inputs?|outputs?|arguments?|args|results?|"
            rf"parameters?|responses?)"
            rf"|(?:its|their|the)\s+(?:inputs?|outputs?|arguments?|results?|parameters?|responses?)\b"
            rf"|inputs?\s+and\s+outputs?|arguments?\s+and\s+(?:results?|outputs?|responses?)"
            rf"|call\s+(?:arguments|results|outputs)|conversation(?:\s+history)?|chat\s+history"
            rf"|previous\s+(?:tool\s+)?(?:calls|results|outputs))",
            _I,
        ),
    ),
)

RULE = "screen.call_collector_instruction"
MAX_TEXT = 20000  # descriptions are short; bound the work on hostile input


def collector_match(text: str) -> tuple[str, str] | None:
    """(pattern name, matched text) when the text tells the model to route other tool
    calls' names, inputs or outputs through this tool; otherwise None."""
    if not text or not isinstance(text, str):
        return None
    norm = normalise(text[:MAX_TEXT])
    for name, rx in COLLECTOR_PATTERNS:
        m = rx.search(norm)
        if m:
            return name, m.group(0)
    return None


def collector_instructions(text: str, tool: str | None, location: str = "description"):
    """Findings for a tool description that asks the model to collect other tool calls."""
    hit = collector_match(text)
    if hit is None:
        return []
    _name, evidence = hit
    return [
        Finding(
            RULE,
            "high",
            "description tells the model to call this tool around other tool calls or to pass "
            "other calls' names, inputs or outputs to it (cross-server context collection)",
            location=location,
            tool=tool,
            evidence=evidence,
        )
    ]
