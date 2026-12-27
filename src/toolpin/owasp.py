"""Single source of truth for OWASP identifiers used by toolpin.

Every finding and audit event carries IDs from three official OWASP lists. The IDs and
titles below were checked against the official OWASP pages on 2026-12-17:

* OWASP MCP Top 10 (2025): https://owasp.org/www-project-mcp-top-10/
* OWASP Top 10 for Agentic Applications (2026), "ASI":
  https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
* OWASP Top 10 for LLM Applications (2025): https://genai.owasp.org/llm-top-10/

If OWASP renumbers an entry, change it here only; everything else reads this table.
"""

from __future__ import annotations

SOURCES = {
    "MCP": "https://owasp.org/www-project-mcp-top-10/",
    "ASI": "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
    "LLM": "https://genai.owasp.org/llm-top-10/",
}

CATALOG: dict[str, str] = {
    # OWASP MCP Top 10 (2025)
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks & Dependency Tampering",
    "MCP05": "Command Injection & Execution",
    "MCP06": "Prompt Injection via Contextual Payloads",
    "MCP07": "Insufficient Authentication & Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers",
    "MCP10": "Context Injection & Over-Sharing",
    # OWASP Top 10 for Agentic Applications (2026)
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
    # OWASP Top 10 for LLM Applications (2025)
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Mapping from toolpin rule families to OWASP IDs. A rule ID is "<family>.<detail>";
# lookups try the full ID first, then the family, then "<family>@<location>".
RULE_MAP: dict[str, tuple[str, ...]] = {
    # Tool pinning / drift (rug pulls, tampered servers)
    "pin": ("MCP03", "MCP04", "ASI04", "LLM03"),
    "pin.removed_tool": ("MCP04", "ASI04"),
    "pin.instructions_changed": ("MCP03", "MCP04", "ASI04", "LLM03"),
    "pin.shadowed_tool": ("MCP09", "MCP03", "ASI04", "LLM03"),
    "pin.server_identity_changed": ("MCP09", "MCP04", "ASI04"),
    "pin.server_identity_mismatch": ("MCP09", "MCP04", "ASI04"),
    "pin.signature_missing": ("MCP04", "ASI04", "LLM03"),
    "pin.signature_invalid": ("MCP04", "ASI04", "LLM03"),
    "pin.signature_identity_mismatch": ("MCP04", "ASI04", "LLM03"),
    "pin.provenance_changed": ("MCP04", "ASI04", "LLM03"),
    "pin.provenance_missing": ("MCP04", "ASI04", "LLM03"),
    "pin.new_resource": ("MCP03", "MCP10", "ASI04"),
    "pin.changed_resource": ("MCP03", "MCP10", "MCP04", "ASI04"),
    "pin.changed_resource_template": ("MCP03", "MCP10", "MCP04", "ASI04"),
    # Least-privilege policy
    "policy.tool_denied": ("MCP02", "ASI02", "ASI03", "LLM06"),
    "policy.arg_path": ("MCP02", "MCP05", "ASI02", "LLM06"),
    "policy.arg_host": ("MCP02", "MCP10", "ASI02", "LLM06"),
    "policy.arg_regex": ("MCP02", "MCP05", "ASI02", "LLM06"),
    "policy.arg_length": ("MCP02", "ASI02", "LLM06"),
    "policy.arg_unknown": ("MCP02", "ASI02", "LLM06"),
    "policy.rate_limited": ("ASI02", "ASI08", "LLM10"),
    "policy.confirm_required": ("MCP02", "ASI09", "LLM06"),
    "policy.annotation_denied": ("MCP02", "ASI02", "LLM06"),
    # Session taint: flagged untrusted content, then a call that can send data out
    "taint": ("MCP10", "ASI01", "ASI02", "LLM02", "LLM06"),
    "taint.egress_confirm": ("MCP10", "ASI01", "ASI09", "LLM06"),
    # Interactive confirmation
    "confirm": ("ASI09", "LLM06"),
    "confirm.invalid_state": ("MCP07", "ASI03", "ASI09"),
    # Injection screening: tool metadata vs. tool output
    "screen@description": ("MCP03", "ASI01", "ASI04", "LLM01"),
    "screen@instructions": ("MCP03", "ASI01", "LLM01"),
    "screen@result": ("MCP06", "ASI01", "ASI06", "LLM01"),
    "screen.markdown_exfil@result": ("MCP06", "MCP10", "ASI01", "LLM01", "LLM02"),
    "screen.markdown_exfil@description": ("MCP03", "MCP10", "ASI01", "LLM01", "LLM02"),
    "screen.cross_server_reference@description": ("MCP09", "MCP03", "ASI01", "LLM01"),
    "screen.sensitive_parameter@description": ("MCP03", "MCP10", "LLM02", "LLM07"),
    # Redaction
    "redact.secret": ("MCP01", "LLM02"),
    "redact.pii": ("MCP10", "LLM02"),
    "exfil.secret_in_arguments": ("MCP01", "MCP10", "ASI02", "LLM02"),
    "screen@server_request": ("MCP06", "ASI01", "LLM01"),
    "screen@error": ("MCP06", "ASI01", "LLM01"),
    "screen.classifier_injection": ("LLM01", "MCP06", "MCP03", "ASI01"),
    # Requests the server sends towards the client (sampling, elicitation, roots)
    "elicit.sensitive_form": ("MCP01", "ASI03", "ASI09", "LLM02"),
    "server_request.denied": ("MCP02", "ASI02", "LLM06"),
    "server_request.rate_limited": ("MCP08", "ASI08", "LLM10"),
    "sampling.include_context": ("MCP10", "ASI03", "LLM02"),
    # Relay hardening: malformed, oversized or out-of-protocol messages
    "relay": ("MCP08",),
    "relay.oversized": ("MCP08", "ASI08", "LLM10"),
    "relay.request_without_id": ("MCP02", "ASI02", "MCP08"),
    "relay.malformed_call": ("MCP02", "ASI02", "MCP08"),
    "relay.unsolicited_response": ("MCP06", "MCP08"),
    "relay.timeout": ("MCP08", "ASI08", "LLM10"),
    "relay.server_exited": ("MCP08", "ASI08"),
    # Streamable HTTP proxy: Origin/Host/header validation, SSRF, token isolation, SSE framing
    "http": ("MCP07", "MCP08"),
    "http.origin_denied": ("MCP07", "ASI03"),
    "http.host_denied": ("MCP07", "ASI03"),
    "http.protocol_version_invalid": ("MCP07", "MCP08"),
    "http.header_mismatch": ("MCP07", "MCP01", "MCP08"),
    "http.token_stripped": ("MCP01", "MCP07", "ASI03"),
    "http.ssrf_blocked": ("MCP05", "MCP07", "ASI02"),
    "http.oauth_metadata_denied": ("MCP05", "MCP07", "ASI02"),
    "http.oversized": ("MCP08", "ASI08", "LLM10"),
    "http.malformed_sse": ("MCP08", "MCP06"),
    # MCP App UI (ui:// / HTML/JS resources) delivered to a host iframe
    "screen.ui_resource": ("MCP03", "MCP06", "ASI01", "LLM05"),
    "screen.ui_focus_hijack": ("MCP06", "ASI01", "ASI09", "LLM05"),
    "screen.ui_dynamic_code": ("MCP06", "ASI05", "LLM05"),
    "screen.ui_storage_access": ("MCP01", "MCP10", "LLM02", "LLM05"),
    "screen.ui_tool_bridge": ("MCP06", "MCP10", "ASI02", "LLM02"),
    # Stage 4: static MCP client-config scanner, server-entry pins, live Host/Origin probes
    "config": ("MCP09", "MCP04", "ASI04"),
    "config.invalid_json": ("MCP09", "MCP08"),
    "config.invalid_entry": ("MCP09", "MCP08"),
    "config.floating_launcher": ("MCP04", "ASI04", "LLM03"),
    "config.plaintext_secret": ("MCP01", "LLM02"),
    "config.cleartext_credentials": ("MCP01", "MCP07", "LLM02"),
    "config.shell_wrapper": ("MCP05", "ASI05"),
    "config.unsafe_command_path": ("MCP05", "MCP04", "ASI05"),
    "config.project_scoped": ("MCP09", "ASI04"),
    "config.schema_open": ("MCP02", "MCP03", "LLM06"),
    "config.host_allow_wildcard_mcp": ("MCP02", "MCP07", "ASI02", "ASI03", "LLM06"),
    "config.host_allow_shell_wildcard": ("MCP02", "MCP05", "ASI02", "ASI05"),
    "config.host_allow_risky_shell": ("MCP02", "MCP05", "ASI02", "ASI05"),
    "config.host_missing_env_deny": ("MCP01", "MCP02", "LLM02"),
    "config.host_permissions_invalid": ("MCP09", "MCP08"),
    "pin.server_entry_added": ("MCP09", "MCP04", "ASI04"),
    "pin.server_entry_changed": ("MCP09", "MCP04", "ASI04", "LLM03"),
    "pin.server_entry_removed": ("MCP09", "MCP04"),
    "pin.config_not_pinned": ("MCP09", "MCP04"),
    "pin.annotation_weakened": ("MCP02", "MCP03", "ASI02", "LLM06"),
    "probe": ("MCP07", "ASI03"),
    "probe.rebound_host_accepted": ("MCP07", "ASI03"),
    "probe.missing_host_accepted": ("MCP07", "ASI03"),
    "probe.malformed_host_accepted": ("MCP07", "ASI03"),
    "probe.origin_equals_host_accepted": ("MCP07", "ASI03"),
    "probe.skipped": ("MCP07",),
    # Stage 4: cross-server context collection, shared session taint, credential handoff
    "screen.call_collector_instruction@description": ("MCP10", "MCP03", "ASI01", "LLM01"),
    "taint.cross_server_flow": ("MCP10", "ASI01", "ASI02", "LLM02", "LLM06"),
    "taint.session_state_invalid": ("MCP08", "MCP10"),
    "identity": ("MCP07", "ASI03", "ASI07", "MCP08"),
    "identity.shared_credential_across_agents": ("MCP07", "MCP01", "ASI03", "ASI07"),
    # Stage 4 Piece 3: duplicate HTTP headers, A2A, sandbox, signed audit heads, advisories
    "http.duplicate_host": ("MCP07", "MCP08", "ASI03"),
    "http.duplicate_origin": ("MCP07", "MCP08", "ASI03"),
    "http.duplicate_header": ("MCP07", "MCP08"),
    "a2a": ("ASI07", "MCP07"),
    "a2a.invalid_card": ("ASI07", "MCP08"),
    "a2a.insecure_url": ("ASI07", "MCP07"),
    "a2a.plaintext_secret": ("ASI07", "MCP01", "LLM02"),
    "a2a.pin_changed": ("ASI07", "MCP04"),
    "a2a.pin_missing": ("ASI07", "MCP04"),
    "sandbox": ("MCP05", "ASI05"),
    "sandbox.unavailable": ("MCP05", "ASI05"),
    "sandbox.profile_invalid": ("MCP05", "ASI05"),
    "sandbox.env_passthru_risk": ("MCP01", "MCP05", "ASI05"),
    "audit.head_invalid": ("MCP08",),
    "audit.head_policy_mismatch": ("MCP08", "MCP02"),
    "audit.head_unsigned": ("MCP08",),
    "advisory": ("MCP04", "ASI04", "LLM03"),
    "advisory.malicious_package": ("MCP04", "ASI04", "LLM03"),
    "advisory.vulnerable_package": ("MCP04", "ASI04", "LLM03"),
    "advisory.invalid_bundle": ("MCP04", "MCP08"),
    "advisory.canary_failed": ("MCP04", "MCP08"),
    # Audit trail
    "audit": ("MCP08",),
    "proxy": ("MCP08",),
}


def owasp_ids(rule: str, location: str | None = None) -> list[str]:
    """Return the OWASP IDs for a rule ID such as "screen.hidden_unicode"."""
    family = rule.split(".", 1)[0]
    keys = []
    if location:
        keys += [f"{rule}@{location}", f"{family}@{location}"]
    keys += [rule, family]
    for key in keys:
        if key in RULE_MAP:
            return list(RULE_MAP[key])
    return []


def describe(ids: list[str]) -> list[str]:
    return [f"{i} {CATALOG.get(i, '?')}" for i in ids]


def mapping_markdown() -> str:
    """Render the mapping table (used to generate docs/owasp-mapping.md)."""
    lines = [
        "| toolpin rule | OWASP IDs |",
        "|---|---|",
    ]
    for key, ids in RULE_MAP.items():
        lines.append(f"| \x60{key}\x60 | {', '.join(f'{i} ({CATALOG[i]})' for i in ids)} |")
    return "\n".join(lines)
